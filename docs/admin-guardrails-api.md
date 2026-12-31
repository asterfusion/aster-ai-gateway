# Admin API: Guardrails & Guardrail Attachments

In standalone file mode (`resources_file`), the Admin API supports creating, replacing, and deleting guardrails and guardrail attachments, with immediate hot-reload of the live guardrail index (no manual `SIGHUP` required). In etcd mode, write requests return `409 Conflict` while `GET` endpoints remain available and redact secrets.

## Endpoints

| Method | Path | Behavior |
|---|---|---|
| `GET` | `/admin/v1/guardrails` | List guardrails (credential fields redacted) |
| `GET` | `/admin/v1/guardrails/{id}` | Get guardrail by ID (`ETag` header, credential fields redacted) |
| `POST` | `/admin/v1/guardrails` | Create guardrail (`201 Created` + `Location`) |
| `PUT` | `/admin/v1/guardrails/{id}` | Replace guardrail (`200 OK` + `ETag`, optional `If-Match`) |
| `DELETE` | `/admin/v1/guardrails/{id}` | Delete guardrail (optional `If-Match`; `409` if still attached) |
| `GET` | `/admin/v1/guardrail_attachments` | List attachments (optional `?guardrail_id=` filter) |
| `GET` | `/admin/v1/guardrail_attachments/{id}` | Get attachment by ID (`ETag` header) |
| `POST` | `/admin/v1/guardrail_attachments` | Create attachment (`201 Created` + `Location`) |
| `PUT` | `/admin/v1/guardrail_attachments/{id}` | Replace attachment (`200 OK` + `ETag`, optional `If-Match`) |
| `DELETE` | `/admin/v1/guardrail_attachments/{id}` | Delete attachment (optional `If-Match`) |

## Binding Behavior

Creating a guardrail alone does **not** screen traffic. Attach it to a scope (`env`, `model`, `mcp_server`, `api_key`, `team`, or `passthrough_route`) via `POST /admin/v1/guardrail_attachments`.

```bash
# 1. Create a keyword guardrail
curl -X POST http://127.0.0.1:3001/admin/v1/guardrails \
  -H "Authorization: Bearer $ADMIN_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "id": "00000000-0000-4000-8000-000000000001",
    "name": "block-sensitive-words",
    "kind": "keyword",
    "hook_point": "both",
    "patterns": [{"kind": "literal", "value": "internal-only"}]
  }'

# 2. Bind it globally (takes effect immediately)
curl -X POST http://127.0.0.1:3001/admin/v1/guardrail_attachments \
  -H "Authorization: Bearer $ADMIN_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "guardrail_id": "00000000-0000-4000-8000-000000000001",
    "scope_type": "env",
    "scope_id": null,
    "priority": 0
  }'
```

Deleting a guardrail while any attachment (enabled, disabled, or exclusion) still references it returns `409 Conflict`. Delete the attachment(s) first, or `PUT` the guardrail with `"enabled": false` to pause enforcement while keeping bindings.

## Secret Redaction & Round-Trip `PUT`

- Every guardrail `GET`, `POST`, and `PUT` response redacts credential fields (`api_key`, `access_key_secret`, Bedrock `secret_access_key` / `session_token` / `api_key` / `external_id`, and `custom.secrets.*`) to `***`.
- When the on-disk value is a single `${VAR}` reference, the response returns `${VAR}` verbatim. A single `$secret://<store>/<name>[#<key>]` secret store reference is also returned verbatim. Mixed strings (e.g. `prefix-${VAR}` or `Bearer $secret://file/key`) are redacted to `***`.
- `POST` rejects `***` as a secret value (`400 Bad Request`).
- `PUT` with `***` preserves the existing on-disk secret (including `${VAR}` and `$secret://` references) when `kind` (and Bedrock `aws_credentials.kind`) is unchanged. Changing `kind` never inherits old secrets.
- `GET` responses can be submitted back to `PUT` directly: `PUT` strips `id`, normalizes nullable optional `endpoint: null` and empty `semantic.embedding_model` when `embedding_model_id` is set, and preserves omitted `created_at`.
- Note on `$` escaping: `resources.yaml` interpolates `${VAR}` on load and unescapes `$$` to `$`. To store a literal `${...}` inside a regex or custom script, write `$${...}`.

## Validation Rules

Writes run strict schema validation, environment variable interpolation, URL/SSRF checks (`http`/`https` only, host required, no userinfo, link-local IPs rejected), enum checks (`enforcement_mode`, `stream_processing_mode`, `on_buffer_exceeded`, `service_level`), `semantic` embedding model checks, and runtime build preflight (regex, PII rules, OpenAI thresholds, QuickJS script compilation, and compiled-in feature flags) even when `enabled: false`. Any validation error leaves `resources.yaml` and the live snapshot unchanged.
