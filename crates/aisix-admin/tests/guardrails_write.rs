//! File-mode Admin API write coverage for `/admin/v1/guardrails` and
//! `/admin/v1/guardrail_attachments`: all 13 kinds CRUD & GET->PUT round-trip,
//! secret redaction & preservation, strict validation, reference integrity,
//! concurrency, and failure atomicity.

use std::sync::Arc;

use aisix_admin::{build_router, AdminState, ConfigStore, FileManagedStore, FileWriteBackend};
use aisix_core::snapshot::SnapshotHandle;
use aisix_core::AdminConfig;
use aisix_etcd::{build_snapshot, file_source};
use aisix_guardrails::{EmbedError, Embedded, GuardrailEmbedder, GuardrailEmbedderSlot};
use async_trait::async_trait;
use axum::body::{to_bytes, Body};
use axum::http::{header, Request, StatusCode};
use serde_json::{json, Value};
use tower::ServiceExt;

const ADMIN_KEY: &str = "admin-secret";
const PK_ID: &str = "0b6f3c1e-2f0a-4c5e-9d55-7d1a8b0c2e11";
const CHAT_MODEL_ID: &str = "6efd592d-a73b-573d-8e2c-e9e103692f92";
const EMBED_MODEL_ID: &str = "00000000-0000-4000-8000-000000000102";
const TEAM_ID: &str = "00000000-0000-4000-8000-000000000103";
const API_KEY_ID: &str = "00000000-0000-4000-8000-000000000104";

struct StubEmbedder;

#[async_trait]
impl GuardrailEmbedder for StubEmbedder {
    async fn embed(
        &self,
        model_alias: &str,
        _model_id: Option<&str>,
        texts: &[String],
        _cacheable: bool,
        _timeout: std::time::Duration,
        _open: &tokio::sync::Semaphore,
    ) -> Result<Embedded, EmbedError> {
        Ok(Embedded {
            model: model_alias.to_string(),
            vectors: texts.iter().map(|_| Ok(vec![1.0, 0.0])).collect(),
        })
    }
}

fn cfg() -> AdminConfig {
    AdminConfig {
        enabled: true,
        addr: "127.0.0.1:0".into(),
        admin_keys: vec![ADMIN_KEY.into()],
        tls: None,
    }
}

fn seed_yaml() -> String {
    format!(
        r#"_format_version: "2"
provider_keys:
  - id: {PK_ID}
    display_name: openai-prod
    provider: openai
    api_key: ${{TEST_GUARDRAILS_OPENAI_KEY}}
models:
  - id: {CHAT_MODEL_ID}
    display_name: gpt-4o
    provider: openai
    model_name: gpt-4o
    provider_key_id: {PK_ID}
  - id: {EMBED_MODEL_ID}
    display_name: text-embedding-3-small
    provider: openai
    model_name: text-embedding-3-small
    provider_key_id: {PK_ID}
    embedding:
      dimensions: 1536
teams:
  - id: {TEAM_ID}
    name: platform
api_keys:
  - id: {API_KEY_ID}
    key_hash: "0000000000000000000000000000000000000000000000000000000000000001"
    allowed_models:
      - "*"
    team_id: {TEAM_ID}
"#
    )
}

struct Fixture {
    _dir: tempfile::TempDir,
    path: std::path::PathBuf,
    state: AdminState,
}

impl Fixture {
    fn new() -> Self {
        Self::with_options(
            &seed_yaml(),
            GuardrailEmbedderSlot::new(Arc::new(StubEmbedder)),
        )
    }

    fn without_embedder() -> Self {
        Self::with_options(&seed_yaml(), GuardrailEmbedderSlot::none())
    }

    fn with_yaml(yaml: &str) -> Self {
        Self::with_options(yaml, GuardrailEmbedderSlot::new(Arc::new(StubEmbedder)))
    }

    fn with_options(yaml: &str, embedder: GuardrailEmbedderSlot) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("resources.yaml");
        std::fs::write(&path, yaml).unwrap();
        std::env::set_var("TEST_GUARDRAILS_OPENAI_KEY", "sk-test-placeholder");
        std::env::set_var("TEST_GUARDRAILS_LAKERA_KEY", "lakera-env-placeholder");
        let entries = file_source::read_file(&path, 1).unwrap();
        let (snapshot, stats) = build_snapshot(&file_source::prefixes(), &entries);
        assert!(stats.rejections.is_empty(), "{:?}", stats.rejections);
        let handle = SnapshotHandle::new(snapshot);
        let store: Arc<dyn ConfigStore> = Arc::new(FileManagedStore::new(handle.clone()));
        let backend = Arc::new(
            FileWriteBackend::new(&path, handle.clone()).with_guardrail_embedder(embedder),
        );
        let state = AdminState::new(handle, store, &cfg()).with_write_backend(backend);
        Self {
            _dir: dir,
            path,
            state,
        }
    }

    fn disk_bytes(&self) -> Vec<u8> {
        std::fs::read(&self.path).unwrap()
    }

    fn disk(&self) -> String {
        std::fs::read_to_string(&self.path).unwrap()
    }
}

fn auth_req(method: &str, uri: &str, body: Option<Value>) -> Request<Body> {
    auth_req_with_headers(method, uri, body, &[])
}

fn auth_req_with_headers(
    method: &str,
    uri: &str,
    body: Option<Value>,
    extra_headers: &[(&str, &str)],
) -> Request<Body> {
    let body = match body {
        Some(v) => Body::from(serde_json::to_vec(&v).unwrap()),
        None => Body::empty(),
    };
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", format!("Bearer {ADMIN_KEY}"))
        .header("content-type", "application/json");
    for (k, v) in extra_headers {
        builder = builder.header(*k, *v);
    }
    builder.body(body).unwrap()
}

async fn send(
    state: &AdminState,
    req: Request<Body>,
) -> (StatusCode, axum::http::HeaderMap, Value) {
    let resp = build_router(state.clone()).oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = to_bytes(resp.into_body(), 2 * 1024 * 1024).await.unwrap();
    let json = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()))
    };
    (status, headers, json)
}

fn all_13_kinds_payloads() -> Vec<(&'static str, Value, Vec<&'static str>)> {
    vec![
        (
            "keyword",
            json!({
                "name": "g-keyword",
                "kind": "keyword",
                "hook_point": "both",
                "patterns": [
                    {"kind": "literal", "value": "internal-only"},
                    {"kind": "regex", "value": "CONFIDENTIAL-[0-9]+"}
                ]
            }),
            vec![],
        ),
        (
            "bedrock_static",
            json!({
                "name": "g-bedrock-static",
                "kind": "bedrock",
                "region": "us-east-1",
                "guardrail_id": "example-guardrail",
                "guardrail_version": "DRAFT",
                "latency_mode": {"kind": "timed", "timeout_ms": 1000},
                "aws_credentials": {
                    "kind": "static",
                    "access_key_id": "AKIAEXAMPLE123",
                    "secret_access_key": "PLACEHOLDER_AWS_SECRET",
                    "session_token": "PLACEHOLDER_AWS_TOKEN",
                    "role_arn": "arn:aws:iam::123456789012:role/example",
                    "external_id": "PLACEHOLDER_EXTERNAL_ID"
                }
            }),
            vec![
                "PLACEHOLDER_AWS_SECRET",
                "PLACEHOLDER_AWS_TOKEN",
                "PLACEHOLDER_EXTERNAL_ID",
            ],
        ),
        (
            "bedrock_api_key",
            json!({
                "name": "g-bedrock-apikey",
                "kind": "bedrock",
                "region": "us-east-1",
                "guardrail_id": "example-guardrail",
                "guardrail_version": "1",
                "latency_mode": {"kind": "serial"},
                "aws_credentials": {
                    "kind": "api_key",
                    "api_key": "PLACEHOLDER_BEDROCK_API_KEY"
                }
            }),
            vec!["PLACEHOLDER_BEDROCK_API_KEY"],
        ),
        (
            "bedrock_default_chain",
            json!({
                "name": "g-bedrock-default",
                "kind": "bedrock",
                "region": "us-east-1",
                "guardrail_id": "example-guardrail",
                "guardrail_version": "1",
                "latency_mode": {"kind": "serial"},
                "aws_credentials": {
                    "kind": "default_chain",
                    "role_arn": "arn:aws:iam::123456789012:role/example",
                    "external_id": "PLACEHOLDER_DEFAULT_EXT"
                }
            }),
            vec!["PLACEHOLDER_DEFAULT_EXT"],
        ),
        (
            "azure_content_safety",
            json!({
                "name": "g-azure-ps",
                "kind": "azure_content_safety",
                "hook_point": "input",
                "endpoint": "https://example.cognitiveservices.azure.com",
                "api_key": "PLACEHOLDER_AZURE_PS_KEY"
            }),
            vec!["PLACEHOLDER_AZURE_PS_KEY"],
        ),
        (
            "azure_content_safety_text_moderation",
            json!({
                "name": "g-azure-tm",
                "kind": "azure_content_safety_text_moderation",
                "endpoint": "https://example.cognitiveservices.azure.com",
                "api_key": "PLACEHOLDER_AZURE_TM_KEY"
            }),
            vec!["PLACEHOLDER_AZURE_TM_KEY"],
        ),
        (
            "aliyun_text_moderation",
            json!({
                "name": "g-aliyun-tm",
                "kind": "aliyun_text_moderation",
                "region": "cn-shanghai",
                "access_key_id": "LTAIEXAMPLE",
                "access_key_secret": "PLACEHOLDER_ALIYUN_TM_SECRET"
            }),
            vec!["PLACEHOLDER_ALIYUN_TM_SECRET"],
        ),
        (
            "aliyun_ai_guardrail",
            json!({
                "name": "g-aliyun-ai",
                "kind": "aliyun_ai_guardrail",
                "region": "cn-shanghai",
                "access_key_id": "LTAIEXAMPLE",
                "access_key_secret": "PLACEHOLDER_ALIYUN_AI_SECRET"
            }),
            vec!["PLACEHOLDER_ALIYUN_AI_SECRET"],
        ),
        (
            "pii",
            json!({
                "name": "g-pii",
                "kind": "pii",
                "hook_point": "input",
                "default_action": "mask",
                "detectors": [{"type": "email"}, {"type": "china_mobile"}],
                "custom_patterns": [{"name": "EMP", "regex": "EMP-[0-9]{6}", "action": "mask"}]
            }),
            vec![],
        ),
        (
            "lakera",
            json!({
                "name": "g-lakera",
                "kind": "lakera",
                "api_key": "PLACEHOLDER_LAKERA_KEY"
            }),
            vec!["PLACEHOLDER_LAKERA_KEY"],
        ),
        (
            "openai_moderation",
            json!({
                "name": "g-openai-mod",
                "kind": "openai_moderation",
                "api_key": "PLACEHOLDER_OPENAI_MOD_KEY"
            }),
            vec!["PLACEHOLDER_OPENAI_MOD_KEY"],
        ),
        (
            "presidio",
            json!({
                "name": "g-presidio",
                "kind": "presidio",
                "analyzer_url": "http://presidio-analyzer:3000",
                "anonymizer_url": "http://presidio-anonymizer:3000",
                "default_action": "mask"
            }),
            vec![],
        ),
        (
            "semantic",
            json!({
                "name": "g-semantic",
                "kind": "semantic",
                "embedding_model_id": EMBED_MODEL_ID,
                "deny_examples": ["how to steal credentials"],
                "deny_threshold": 0.8
            }),
            vec![],
        ),
        (
            "custom",
            json!({
                "name": "g-custom",
                "kind": "custom",
                "hook_point": "input",
                "script": "export async function checkInput(ctx) { return { action: \"none\" }; }",
                "secrets": {"TOKEN": "PLACEHOLDER_CUSTOM_TOKEN"}
            }),
            vec!["PLACEHOLDER_CUSTOM_TOKEN"],
        ),
        (
            "headroom",
            json!({
                "name": "g-headroom",
                "kind": "headroom",
                "hook_point": "input",
                "api_base": "http://headroom:8080",
                "api_key": "PLACEHOLDER_HEADROOM_KEY"
            }),
            vec!["PLACEHOLDER_HEADROOM_KEY"],
        ),
    ]
}

#[tokio::test]
async fn all_13_guardrail_kinds_crud_redaction_and_get_to_put_round_trip() {
    let fx = Fixture::new();
    for (label, payload, secrets) in all_13_kinds_payloads() {
        // POST create
        let (status, headers, created) = send(
            &fx.state,
            auth_req("POST", "/admin/v1/guardrails", Some(payload)),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{label}: {created}");
        let id = created["id"].as_str().unwrap().to_string();
        assert_eq!(
            headers.get(header::LOCATION).unwrap().to_str().unwrap(),
            format!("/admin/v1/guardrails/{id}")
        );
        let created_str = serde_json::to_string(&created).unwrap();
        for secret in &secrets {
            assert!(!created_str.contains(secret), "{label}: POST leaked secret");
        }

        // GET by id returns ETag and redacted secrets
        let (status, headers, fetched) = send(
            &fx.state,
            auth_req("GET", &format!("/admin/v1/guardrails/{id}"), None),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{label}");
        let etag = headers
            .get(header::ETAG)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        let fetched_str = serde_json::to_string(&fetched).unwrap();
        for secret in &secrets {
            assert!(!fetched_str.contains(secret), "{label}: GET leaked secret");
        }

        // PUT directly with GET's value (round-trip with *** preservation + null/empty normalization)
        let (status, put_headers, updated) = send(
            &fx.state,
            auth_req_with_headers(
                "PUT",
                &format!("/admin/v1/guardrails/{id}"),
                Some(fetched["value"].clone()),
                &[("if-match", &etag)],
            ),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "{label}: PUT round-trip failed: {updated}"
        );
        assert!(
            put_headers.get(header::ETAG).is_some(),
            "{label}: PUT missing ETag"
        );
        let updated_str = serde_json::to_string(&updated).unwrap();
        for secret in &secrets {
            assert!(!updated_str.contains(secret), "{label}: PUT leaked secret");
            assert!(
                fx.disk().contains(secret),
                "{label}: secret was lost on disk after *** PUT"
            );
        }

        // DELETE
        let (status, _, deleted) = send(
            &fx.state,
            auth_req("DELETE", &format!("/admin/v1/guardrails/{id}"), None),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{label}: {deleted}");
        assert_eq!(deleted["deleted"], true);
        assert_eq!(deleted["id"], id);

        // Second DELETE -> 404
        let (status, _, _) = send(
            &fx.state,
            auth_req("DELETE", &format!("/admin/v1/guardrails/{id}"), None),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{label}");
    }
}

#[tokio::test]
async fn guardrail_validation_errors_leave_file_unchanged() {
    let fx = Fixture::new();
    let before_bytes = fx.disk_bytes();

    let bad_payloads: Vec<(&str, Value)> = vec![
        ("non-object", json!([1, 2, 3])),
        (
            "unknown field",
            json!({"name": "bad", "kind": "keyword", "patterns": [], "extra_field": 1}),
        ),
        (
            "missing required secret",
            json!({"name": "bad-lakera", "kind": "lakera"}),
        ),
        (
            "masked secret on create",
            json!({"name": "bad-mask", "kind": "lakera", "api_key": "***"}),
        ),
        (
            "invalid keyword regex",
            json!({"name": "bad-re", "kind": "keyword", "patterns": [{"kind": "regex", "value": "[unclosed"}]}),
        ),
        (
            "disabled invalid keyword regex",
            json!({"name": "bad-re-dis", "enabled": false, "kind": "keyword", "patterns": [{"kind": "regex", "value": "[unclosed"}]}),
        ),
        (
            "invalid pii regex",
            json!({"name": "bad-pii-re", "kind": "pii", "custom_patterns": [{"name": "P", "regex": "(unclosed", "action": "mask"}]}),
        ),
        (
            "pii replacement on block",
            json!({"name": "bad-pii-rep", "kind": "pii", "custom_patterns": [{"name": "P", "regex": "foo", "action": "block", "replacement": "[X]"}]}),
        ),
        (
            "openai threshold out of range",
            json!({"name": "bad-oai", "kind": "openai_moderation", "api_key": "k", "category_thresholds": {"hate": 1.5}}),
        ),
        (
            "custom script syntax error",
            json!({"name": "bad-js", "kind": "custom", "hook_point": "input", "script": "export function ( {"}),
        ),
        (
            "custom whitespace script",
            json!({"name": "bad-js-ws", "kind": "custom", "hook_point": "input", "script": "   "}),
        ),
        (
            "ftp url",
            json!({"name": "bad-ftp", "kind": "presidio", "analyzer_url": "ftp://a:3000", "anonymizer_url": "http://b:3000"}),
        ),
        (
            "userinfo url",
            json!({"name": "bad-ui", "kind": "headroom", "hook_point": "input", "api_base": "http://user:pass@headroom:8080"}),
        ),
        (
            "ipv4 link-local url",
            json!({"name": "bad-imds", "kind": "headroom", "hook_point": "input", "api_base": "http://169.254.169.254/latest"}),
        ),
        (
            "ipv6 link-local url",
            json!({"name": "bad-v6ll", "kind": "headroom", "hook_point": "input", "api_base": "http://[fe80::1]:8080"}),
        ),
        (
            "ipv4-mapped link-local url",
            json!({"name": "bad-v4map", "kind": "headroom", "hook_point": "input", "api_base": "http://[::ffff:169.254.169.254]:8080"}),
        ),
        (
            "unknown enforcement_mode",
            json!({"name": "bad-enf", "kind": "keyword", "patterns": [], "enforcement_mode": "audit"}),
        ),
        (
            "unknown stream_processing_mode",
            json!({"name": "bad-spm", "kind": "pii", "stream_processing_mode": "chunked"}),
        ),
        (
            "unknown on_buffer_exceeded",
            json!({"name": "bad-obe", "kind": "pii", "on_buffer_exceeded": "drop"}),
        ),
        (
            "unknown service_level",
            json!({"name": "bad-sl", "kind": "aliyun_ai_guardrail", "region": "cn-shanghai", "access_key_id": "id", "access_key_secret": "sec", "service_level": "ultra"}),
        ),
        (
            "semantic nonexistent model",
            json!({"name": "bad-sem-missing", "kind": "semantic", "embedding_model_id": "00000000-0000-4000-8000-999999999999", "deny_examples": ["x"], "deny_threshold": 0.8}),
        ),
        (
            "semantic non-embedding model",
            json!({"name": "bad-sem-chat", "kind": "semantic", "embedding_model_id": CHAT_MODEL_ID, "deny_examples": ["x"], "deny_threshold": 0.8}),
        ),
        (
            "unset env var",
            json!({"name": "bad-env", "kind": "lakera", "api_key": "${UNSET_VAR_FOR_AD15_TEST}"}),
        ),
        (
            "invalid uuid id",
            json!({"id": "not-a-uuid", "name": "bad-id", "kind": "keyword", "patterns": []}),
        ),
    ];

    for (label, payload) in bad_payloads {
        let (status, _, body) = send(
            &fx.state,
            auth_req("POST", "/admin/v1/guardrails", Some(payload)),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "{label}: got {status} {body}"
        );
        assert_eq!(
            fx.disk_bytes(),
            before_bytes,
            "{label}: file mutated on 400"
        );
    }

    // Invalid raw JSON
    let req = Request::builder()
        .method("POST")
        .uri("/admin/v1/guardrails")
        .header("authorization", format!("Bearer {ADMIN_KEY}"))
        .body(Body::from("{broken"))
        .unwrap();
    let (status, _, _) = send(&fx.state, req).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(fx.disk_bytes(), before_bytes);

    // Semantic guardrail with no embedder returns 500 and leaves file unchanged
    let fx_no_emb = Fixture::without_embedder();
    let before_no_emb = fx_no_emb.disk_bytes();
    let (status, _, body) = send(
        &fx_no_emb.state,
        auth_req(
            "POST",
            "/admin/v1/guardrails",
            Some(json!({
                "name": "sem-no-embedder",
                "kind": "semantic",
                "embedding_model_id": EMBED_MODEL_ID,
                "deny_examples": ["bad"],
                "deny_threshold": 0.8
            })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert_eq!(fx_no_emb.disk_bytes(), before_no_emb);
}

#[tokio::test]
async fn secret_env_ref_redaction_kind_change_and_created_at_preservation() {
    let fx = Fixture::new();

    // 1. Exact ${VAR} is returned verbatim; mixed prefix-${VAR} is redacted to ***
    let (status, _, env_g) = send(
        &fx.state,
        auth_req(
            "POST",
            "/admin/v1/guardrails",
            Some(json!({
                "name": "lakera-env",
                "kind": "lakera",
                "api_key": "${TEST_GUARDRAILS_LAKERA_KEY}",
                "created_at": "2026-01-01T00:00:00Z"
            })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{env_g}");
    assert_eq!(env_g["value"]["api_key"], "${TEST_GUARDRAILS_LAKERA_KEY}");
    let id = env_g["id"].as_str().unwrap().to_string();

    // PUT with *** keeps ${TEST_GUARDRAILS_LAKERA_KEY} and omitting created_at preserves it
    let (status, _, updated) = send(
        &fx.state,
        auth_req(
            "PUT",
            &format!("/admin/v1/guardrails/{id}"),
            Some(json!({
                "name": "lakera-env",
                "kind": "lakera",
                "api_key": "***",
                "enabled": false
            })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{updated}");
    assert_eq!(updated["value"]["api_key"], "${TEST_GUARDRAILS_LAKERA_KEY}");
    assert_eq!(updated["value"]["created_at"], "2026-01-01T00:00:00Z");
    assert_eq!(updated["value"]["enabled"], false);

    // Changing kind with *** must return 400 (no secret inheritance across kinds)
    let (status, _, _) = send(
        &fx.state,
        auth_req(
            "PUT",
            &format!("/admin/v1/guardrails/{id}"),
            Some(json!({
                "name": "lakera-env",
                "kind": "openai_moderation",
                "api_key": "***"
            })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Mixed literal + ${VAR} is redacted to *** (not leaked)
    let (status, _, mixed) = send(
        &fx.state,
        auth_req(
            "POST",
            "/admin/v1/guardrails",
            Some(json!({
                "name": "lakera-mixed",
                "kind": "lakera",
                "api_key": "prefix-${TEST_GUARDRAILS_LAKERA_KEY}"
            })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{mixed}");
    assert_eq!(mixed["value"]["api_key"], "***");

    // Optional secret omitted on PUT removes it (headroom.api_key)
    let (status, _, hr) = send(
        &fx.state,
        auth_req(
            "POST",
            "/admin/v1/guardrails",
            Some(json!({
                "name": "hr-opt",
                "kind": "headroom",
                "hook_point": "input",
                "api_base": "http://headroom:8080",
                "api_key": "PLACEHOLDER_HR_SECRET"
            })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(hr["value"]["api_key"], "***");
    let hr_id = hr["id"].as_str().unwrap().to_string();
    let (status, _, hr2) = send(
        &fx.state,
        auth_req(
            "PUT",
            &format!("/admin/v1/guardrails/{hr_id}"),
            Some(json!({
                "name": "hr-opt",
                "kind": "headroom",
                "hook_point": "input",
                "api_base": "http://headroom:8080"
            })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{hr2}");
    assert!(hr2["value"].get("api_key").is_none());
}

#[tokio::test]
async fn attachments_crud_filtering_and_referential_integrity() {
    let fx = Fixture::new();

    // Create two guardrails
    let g1_id = "00000000-0000-4000-8000-000000000501";
    let g2_id = "00000000-0000-4000-8000-000000000502";
    for (gid, name) in [(g1_id, "rule-one"), (g2_id, "rule-two")] {
        let (status, _, body) = send(
            &fx.state,
            auth_req(
                "POST",
                "/admin/v1/guardrails",
                Some(json!({"id": gid, "name": name, "kind": "keyword", "patterns": []})),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
    }

    // Duplicate name -> 409; duplicate id -> 409
    let (status, _, _) = send(
        &fx.state,
        auth_req(
            "POST",
            "/admin/v1/guardrails",
            Some(json!({"name": "rule-one", "kind": "keyword", "patterns": []})),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, _, _) = send(
        &fx.state,
        auth_req(
            "POST",
            "/admin/v1/guardrails",
            Some(json!({"id": g1_id, "name": "unique-name", "kind": "keyword", "patterns": []})),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // Invalid attachment targets -> 400
    for bad_att in [
        json!({"guardrail_id": "00000000-0000-4000-8000-999999999999", "scope_type": "env", "scope_id": null, "priority": 0}),
        json!({"guardrail_id": g1_id, "scope_type": "env", "scope_id": CHAT_MODEL_ID, "priority": 0}),
        json!({"guardrail_id": g1_id, "scope_type": "model", "scope_id": "00000000-0000-4000-8000-999999999999", "priority": 0}),
        json!({"guardrail_id": g1_id, "scope_type": "team", "scope_id": "00000000-0000-4000-8000-999999999999", "priority": 0}),
        json!({"guardrail_id": g1_id, "scope_type": "api_key", "scope_id": "00000000-0000-4000-8000-999999999999", "priority": 0}),
        json!({"guardrail_id": g1_id, "scope_type": "env", "scope_id": null, "priority": 0, "enabled": false, "exclusion": {"scope_type": "api_key", "scope_id": "00000000-0000-4000-8000-999999999999", "enabled": true}}),
    ] {
        let (status, _, body) = send(
            &fx.state,
            auth_req("POST", "/admin/v1/guardrail_attachments", Some(bad_att)),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    }

    // Create env, team, and exclusion attachments
    let (status, headers, att_env) = send(
        &fx.state,
        auth_req("POST", "/admin/v1/guardrail_attachments", Some(json!({"guardrail_id": g1_id, "scope_type": "env", "scope_id": null, "priority": 10}))),
    ).await;
    assert_eq!(status, StatusCode::CREATED, "{att_env}");
    let att_env_id = att_env["id"].as_str().unwrap().to_string();
    assert_eq!(
        headers.get(header::LOCATION).unwrap().to_str().unwrap(),
        format!("/admin/v1/guardrail_attachments/{att_env_id}")
    );

    let (status, _, att_team) = send(
        &fx.state,
        auth_req("POST", "/admin/v1/guardrail_attachments", Some(json!({"guardrail_id": g1_id, "scope_type": "team", "scope_id": TEAM_ID, "priority": 5}))),
    ).await;
    assert_eq!(status, StatusCode::CREATED, "{att_team}");
    let att_team_id = att_team["id"].as_str().unwrap().to_string();

    let (status, _, att_excl) = send(
        &fx.state,
        auth_req(
            "POST",
            "/admin/v1/guardrail_attachments",
            Some(json!({
                "guardrail_id": g2_id,
                "scope_type": "env",
                "scope_id": null,
                "priority": 0,
                "enabled": false,
                "exclusion": {"scope_type": "api_key", "scope_id": API_KEY_ID, "enabled": true}
            })),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{att_excl}");
    let att_excl_id = att_excl["id"].as_str().unwrap().to_string();

    // List all vs filter by ?guardrail_id=
    let (status, _, all_atts) = send(
        &fx.state,
        auth_req("GET", "/admin/v1/guardrail_attachments", None),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(all_atts.as_array().unwrap().len(), 3);

    let (status, _, g1_atts) = send(
        &fx.state,
        auth_req(
            "GET",
            &format!("/admin/v1/guardrail_attachments?guardrail_id={g1_id}"),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(g1_atts.as_array().unwrap().len(), 2);

    // GET single attachment returns ETag; PUT with stale If-Match -> 409; matching If-Match -> 200
    let (status, headers, _) = send(
        &fx.state,
        auth_req(
            "GET",
            &format!("/admin/v1/guardrail_attachments/{att_env_id}"),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let etag = headers
        .get(header::ETAG)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();

    let (status, _, _) = send(
        &fx.state,
        auth_req_with_headers(
            "PUT",
            &format!("/admin/v1/guardrail_attachments/{att_env_id}"),
            Some(json!({"guardrail_id": g1_id, "scope_type": "env", "scope_id": null, "priority": 20, "enabled": false})),
            &[("if-match", "\"wrong-etag\"")],
        ),
    ).await;
    assert_eq!(status, StatusCode::CONFLICT);

    let (status, _, updated_att) = send(
        &fx.state,
        auth_req_with_headers(
            "PUT",
            &format!("/admin/v1/guardrail_attachments/{att_env_id}"),
            Some(json!({"guardrail_id": g1_id, "scope_type": "env", "scope_id": null, "priority": 20, "enabled": false})),
            &[("if-match", &etag)],
        ),
    ).await;
    assert_eq!(status, StatusCode::OK, "{updated_att}");
    assert_eq!(updated_att["value"]["priority"], 20);
    assert_eq!(updated_att["value"]["enabled"], false);

    // Deleting guardrails while still referenced (disabled or exclusion) -> 409
    let (status, _, _) = send(
        &fx.state,
        auth_req("DELETE", &format!("/admin/v1/guardrails/{g1_id}"), None),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, _, _) = send(
        &fx.state,
        auth_req("DELETE", &format!("/admin/v1/guardrails/{g2_id}"), None),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // Deleting team referenced by team-scoped attachment -> 409
    // First delete API key? Wait: api_key is referenced by exclusion attachment too -> 409!
    let (status, _, _) = send(
        &fx.state,
        auth_req("DELETE", &format!("/admin/v1/api_keys/{API_KEY_ID}"), None),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // Delete exclusion attachment -> now g2 and api_key can be deleted
    let (status, _, _) = send(
        &fx.state,
        auth_req(
            "DELETE",
            &format!("/admin/v1/guardrail_attachments/{att_excl_id}"),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = send(
        &fx.state,
        auth_req("DELETE", &format!("/admin/v1/guardrails/{g2_id}"), None),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = send(
        &fx.state,
        auth_req("DELETE", &format!("/admin/v1/api_keys/{API_KEY_ID}"), None),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Team is still referenced by att_team -> DELETE team returns 409!
    let (status, _, _) = send(
        &fx.state,
        auth_req("DELETE", &format!("/admin/v1/teams/{TEAM_ID}"), None),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // Delete remaining attachments -> now team and g1 can be deleted
    let (status, _, _) = send(
        &fx.state,
        auth_req(
            "DELETE",
            &format!("/admin/v1/guardrail_attachments/{att_team_id}"),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = send(
        &fx.state,
        auth_req("DELETE", &format!("/admin/v1/teams/{TEAM_ID}"), None),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = send(
        &fx.state,
        auth_req(
            "DELETE",
            &format!("/admin/v1/guardrail_attachments/{att_env_id}"),
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = send(
        &fx.state,
        auth_req("DELETE", &format!("/admin/v1/guardrails/{g1_id}"), None),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn concurrency_dangling_attachment_and_auth_checks() {
    // Dangling attachment in YAML prevents POST creating guardrail with that id (409)
    let dangling_gid = "00000000-0000-4000-8000-000000000777";
    let yaml = format!(
        "{}guardrail_attachments:\n  - id: 00000000-0000-4000-8000-000000000778\n    guardrail_id: {dangling_gid}\n    scope_type: env\n    scope_id: null\n    priority: 0\n",
        seed_yaml()
    );
    let fx = Fixture::with_yaml(&yaml);
    let (status, _, _) = send(
        &fx.state,
        auth_req(
            "POST",
            "/admin/v1/guardrails",
            Some(
                json!({"id": dangling_gid, "name": "dangling", "kind": "keyword", "patterns": []}),
            ),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // Two concurrent POSTs with same name: exactly one 201 and one 409
    let req1 = auth_req(
        "POST",
        "/admin/v1/guardrails",
        Some(json!({"name": "race-name", "kind": "keyword", "patterns": []})),
    );
    let req2 = auth_req(
        "POST",
        "/admin/v1/guardrails",
        Some(json!({"name": "race-name", "kind": "keyword", "patterns": []})),
    );
    let ((s1, _, _), (s2, _, _)) = tokio::join!(send(&fx.state, req1), send(&fx.state, req2));
    let mut statuses = [s1, s2];
    statuses.sort();
    assert_eq!(statuses, [StatusCode::CREATED, StatusCode::CONFLICT]);

    // Unauthenticated -> 401; PATCH -> 405
    let req_no_auth = Request::builder()
        .method("GET")
        .uri("/admin/v1/guardrails")
        .body(Body::empty())
        .unwrap();
    let (status, _, _) = send(&fx.state, req_no_auth).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, _, _) = send(
        &fx.state,
        auth_req("PATCH", "/admin/v1/guardrails/some-id", Some(json!({}))),
    )
    .await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
}

#[tokio::test]
async fn guardrail_crud_returns_and_preserves_secret_store_refs() {
    let seeded_id = "00000000-0000-4000-8000-000000000201";
    let seeded = format!(
        concat!(
            "{}",
            "guardrails:\n",
            "  - id: {}\n",
            "    name: seeded-lakera\n",
            "    kind: lakera\n",
            "    api_key: \"$secret://file/seeded\"\n"
        ),
        seed_yaml(),
        seeded_id
    );
    let fx = Fixture::with_yaml(&seeded);
    let stored = |id: &str| {
        fx.state
            .write_backend
            .as_ref()
            .unwrap()
            .raw_guardrail(id)
            .unwrap()
    };

    fn map_secrets(value: &Value, secrets: &[&str], to: &str) -> Value {
        match value {
            Value::String(s) if secrets.contains(&s.as_str()) => Value::String(to.to_string()),
            Value::Array(items) => {
                Value::Array(items.iter().map(|v| map_secrets(v, secrets, to)).collect())
            }
            Value::Object(map) => Value::Object(
                map.iter()
                    .map(|(k, v)| (k.clone(), map_secrets(v, secrets, to)))
                    .collect(),
            ),
            other => other.clone(),
        }
    }

    fn check(doc: &Value, original: &Value, secrets: &[&str], expected: &str, ctx: &str) {
        match original {
            Value::String(s) if secrets.contains(&s.as_str()) => {
                assert_eq!(doc, expected, "{ctx}");
            }
            Value::Object(map) => {
                for (k, v) in map {
                    check(&doc[k], v, secrets, expected, ctx);
                }
            }
            Value::Array(items) => {
                for (i, v) in items.iter().enumerate() {
                    check(&doc[i], v, secrets, expected, ctx);
                }
            }
            _ => {}
        }
    }

    let mut count = 0;
    for (label, payload, mut secrets) in all_13_kinds_payloads() {
        // Bedrock external_id does not accept secret store references; keep it
        // literal to cover a literal credential beside referenced ones.
        secrets.retain(|s| !matches!(*s, "PLACEHOLDER_EXTERNAL_ID" | "PLACEHOLDER_DEFAULT_EXT"));

        if secrets.is_empty() {
            continue;
        }
        count += 1;
        let with = |secret: &str| map_secrets(&payload, &secrets, secret);
        let (status, _, created) = send(
            &fx.state,
            auth_req(
                "POST",
                "/admin/v1/guardrails",
                Some(with("$secret://file/guardrail")),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{label}: {created}");
        let id = created["id"].as_str().unwrap().to_string();
        let uri = format!("/admin/v1/guardrails/{id}");
        check(
            &created["value"],
            &payload,
            &secrets,
            "$secret://file/guardrail",
            label,
        );
        check(
            &stored(&id),
            &payload,
            &secrets,
            "$secret://file/guardrail",
            label,
        );

        for (sent, expected_stored, expected_shown) in [
            (
                "$secret://file/team/other",
                "$secret://file/team/other",
                "$secret://file/team/other",
            ),
            (
                "***",
                "$secret://file/team/other",
                "$secret://file/team/other",
            ),
            (
                "PLACEHOLDER_LITERAL_VALUE",
                "PLACEHOLDER_LITERAL_VALUE",
                "***",
            ),
            ("***", "PLACEHOLDER_LITERAL_VALUE", "***"),
            (
                "$secret://file/guardrail",
                "$secret://file/guardrail",
                "$secret://file/guardrail",
            ),
        ] {
            let ctx = format!("{label}: PUT {sent}");
            let (status, _, updated) =
                send(&fx.state, auth_req("PUT", &uri, Some(with(sent)))).await;
            assert_eq!(status, StatusCode::OK, "{ctx}: {updated}");
            check(&updated["value"], &payload, &secrets, expected_shown, &ctx);
            check(&stored(&id), &payload, &secrets, expected_stored, &ctx);

            let (status, _, got) = send(&fx.state, auth_req("GET", &uri, None)).await;
            assert_eq!(status, StatusCode::OK, "{ctx}: {got}");
            check(&got["value"], &payload, &secrets, expected_shown, &ctx);
        }
    }
    assert!(count >= 5, "only {count} guardrail kinds with secrets");

    let (status, _, listed) = send(&fx.state, auth_req("GET", "/admin/v1/guardrails", None)).await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    let seeded = listed
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["id"] == seeded_id)
        .unwrap();
    assert_eq!(seeded["value"]["api_key"], "$secret://file/seeded");
}

#[tokio::test]
async fn guardrail_vault_secret_refs_with_keys_are_returned_verbatim() {
    let yaml = format!(
        "{}{}",
        seed_yaml(),
        r#"secret_stores:
  - id: 00000000-0000-4000-8000-000000000202
    name: vault
    type: vault
    vault: {address: "https://vault:8200", auth: {type: token, token: "$secret://file/token"}}
"#
    );
    let fx = Fixture::with_yaml(&yaml);
    let reference = "$secret://vault/team/guardrail#key";
    let (status, _, created) = send(
        &fx.state,
        auth_req(
            "POST",
            "/admin/v1/guardrails",
            Some(json!({"name": "vault-lakera", "kind": "lakera", "api_key": reference})),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["value"]["api_key"], reference);
    let id = created["id"].as_str().unwrap();
    let stored = fx
        .state
        .write_backend
        .as_ref()
        .unwrap()
        .raw_guardrail(id)
        .unwrap();
    assert_eq!(stored["api_key"], reference);
}
