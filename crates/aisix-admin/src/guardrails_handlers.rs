//! Handlers for `/admin/v1/guardrails`: list, get, create, replace,
//! and delete. All responses redact credential fields to `***` unless the
//! on-disk value is a valid secret store reference or a single `${VAR}` reference.

use aisix_core::models::{BedrockAWSCredentials, GuardrailKind};
use aisix_core::resource::ResourceEntry;
use aisix_core::Guardrail;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::response::Response;
use axum::Json;
use serde_json::{Map, Value};

use crate::auth::AdminAuth;
use crate::error::AdminError;
use crate::state::AdminState;
use crate::write_backend::ResourceChange;
use crate::write_ops::{
    created_response, etag_for, json_with_etag, parse_body, take_request_id, write_backend,
    MASKED_SECRET,
};

/// True only when `value` is a single `${VAR}` reference with no surrounding
/// literal text, so mixed strings like `prefix-${VAR}` are masked to `***`.
pub(crate) fn is_exact_env_ref(value: &str) -> bool {
    if !(value.starts_with("${") && value.ends_with('}')) {
        return false;
    }
    let inner = &value[2..value.len() - 1];
    !inner.is_empty() && !inner.contains('{') && !inner.contains('}') && !inner.contains('$')
}

fn mask_guardrail_secret(raw: Option<&str>) -> String {
    match raw {
        Some(s) if is_exact_env_ref(s) || crate::write_ops::is_secret_ref(s) => s.to_string(),
        _ => MASKED_SECRET.to_string(),
    }
}

fn raw_matching_kind<'a>(
    raw: Option<&'a Value>,
    expected_kind: &str,
) -> Option<&'a Map<String, Value>> {
    let obj = raw?.as_object()?;
    (obj.get("kind").and_then(Value::as_str) == Some(expected_kind)).then_some(obj)
}

fn raw_str<'a>(obj: Option<&'a Map<String, Value>>, field: &str) -> Option<&'a str> {
    obj?.get(field)?.as_str()
}

/// Redact every secret field on `entry` in place, preserving secret store references and exact `${VAR}`
/// references when `raw` holds the on-disk document for the same kind.
pub(crate) fn redact_guardrail_entry(
    mut entry: ResourceEntry<Guardrail>,
    raw: Option<&Value>,
) -> ResourceEntry<Guardrail> {
    let kind = entry.value.config.kind_str();
    let raw_obj = raw_matching_kind(raw, kind);
    match &mut entry.value.config {
        GuardrailKind::Keyword(_)
        | GuardrailKind::Pii(_)
        | GuardrailKind::Presidio(_)
        | GuardrailKind::Semantic(_) => {}
        GuardrailKind::AzureContentSafety(cfg) => {
            cfg.api_key = mask_guardrail_secret(raw_str(raw_obj, "api_key"));
        }
        GuardrailKind::AzureContentSafetyTextModeration(cfg) => {
            cfg.api_key = mask_guardrail_secret(raw_str(raw_obj, "api_key"));
        }
        GuardrailKind::AliyunTextModeration(cfg) => {
            cfg.access_key_secret = mask_guardrail_secret(raw_str(raw_obj, "access_key_secret"));
        }
        GuardrailKind::AliyunAiGuardrail(cfg) => {
            cfg.access_key_secret = mask_guardrail_secret(raw_str(raw_obj, "access_key_secret"));
        }
        GuardrailKind::Lakera(cfg) => {
            cfg.api_key = mask_guardrail_secret(raw_str(raw_obj, "api_key"));
        }
        GuardrailKind::OpenaiModeration(cfg) => {
            cfg.api_key = mask_guardrail_secret(raw_str(raw_obj, "api_key"));
        }
        GuardrailKind::Headroom(cfg) => {
            if cfg.api_key.is_some() {
                cfg.api_key = Some(mask_guardrail_secret(raw_str(raw_obj, "api_key")));
            }
        }
        GuardrailKind::Bedrock(cfg) => {
            let raw_creds = raw_obj
                .and_then(|o| o.get("aws_credentials"))
                .and_then(Value::as_object);
            match &mut cfg.aws_credentials {
                BedrockAWSCredentials::Static {
                    secret_access_key,
                    session_token,
                    external_id,
                    ..
                } => {
                    let matching = raw_creds
                        .filter(|c| c.get("kind").and_then(Value::as_str) == Some("static"));
                    *secret_access_key =
                        mask_guardrail_secret(raw_str(matching, "secret_access_key"));
                    if session_token.is_some() {
                        *session_token =
                            Some(mask_guardrail_secret(raw_str(matching, "session_token")));
                    }
                    if external_id.is_some() {
                        *external_id =
                            Some(mask_guardrail_secret(raw_str(matching, "external_id")));
                    }
                }
                BedrockAWSCredentials::ApiKey { api_key } => {
                    let matching = raw_creds
                        .filter(|c| c.get("kind").and_then(Value::as_str) == Some("api_key"));
                    *api_key = mask_guardrail_secret(raw_str(matching, "api_key"));
                }
                BedrockAWSCredentials::DefaultChain { external_id, .. } => {
                    let matching = raw_creds
                        .filter(|c| c.get("kind").and_then(Value::as_str) == Some("default_chain"));
                    if external_id.is_some() {
                        *external_id =
                            Some(mask_guardrail_secret(raw_str(matching, "external_id")));
                    }
                }
            }
        }
        GuardrailKind::Custom(cfg) => {
            let raw_secrets = raw_obj
                .and_then(|o| o.get("secrets"))
                .and_then(Value::as_object);
            for (key, val) in cfg.secrets.iter_mut() {
                let raw_val = raw_secrets.and_then(|m| m.get(key)).and_then(Value::as_str);
                *val = mask_guardrail_secret(raw_val);
            }
        }
    }
    entry
}

/// Reject masked placeholder `***` in any secret field on POST create.
pub(crate) fn reject_masked_secrets_on_create(value: &Value) -> Result<(), AdminError> {
    let Some(obj) = value.as_object() else {
        return Ok(());
    };
    let kind = obj.get("kind").and_then(Value::as_str).unwrap_or("");
    let check_field = |field: &str| -> Result<(), AdminError> {
        if obj.get(field).and_then(Value::as_str) == Some(MASKED_SECRET) {
            return Err(AdminError::BadRequest(format!(
                "{field} cannot be set to masked placeholder `***` on create"
            )));
        }
        Ok(())
    };
    match kind {
        "azure_content_safety"
        | "azure_content_safety_text_moderation"
        | "lakera"
        | "openai_moderation"
        | "headroom" => {
            check_field("api_key")?;
        }
        "aliyun_text_moderation" | "aliyun_ai_guardrail" => {
            check_field("access_key_secret")?;
        }
        "bedrock" => {
            if let Some(creds) = obj.get("aws_credentials").and_then(Value::as_object) {
                for field in [
                    "secret_access_key",
                    "session_token",
                    "api_key",
                    "external_id",
                ] {
                    if creds.get(field).and_then(Value::as_str) == Some(MASKED_SECRET) {
                        return Err(AdminError::BadRequest(format!(
                            "aws_credentials.{field} cannot be set to masked placeholder `***` on create"
                        )));
                    }
                }
            }
        }
        "custom" => {
            if let Some(secrets) = obj.get("secrets").and_then(Value::as_object) {
                for (k, v) in secrets {
                    if v.as_str() == Some(MASKED_SECRET) {
                        return Err(AdminError::BadRequest(format!(
                            "secrets.{k} cannot be set to masked placeholder `***` on create"
                        )));
                    }
                }
            }
        }
        _ => {}
    }
    Ok(())
}

/// Limited normalization on PUT so a GET response can be sent straight back:
/// - removes top-level `id` (path id wins);
/// - removes `endpoint: null` for kinds with optional endpoint;
/// - removes empty `embedding_model: ""` when `embedding_model_id` is present.
pub(crate) fn normalize_guardrail_put_body(value: &mut Value) {
    let Some(obj) = value.as_object_mut() else {
        return;
    };
    obj.shift_remove("id");
    let kind = obj
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if matches!(
        kind.as_str(),
        "aliyun_text_moderation" | "aliyun_ai_guardrail" | "lakera" | "openai_moderation"
    ) && matches!(obj.get("endpoint"), Some(Value::Null))
    {
        obj.shift_remove("endpoint");
    }
    if kind == "semantic" {
        let has_id = obj
            .get("embedding_model_id")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty());
        let empty_name = obj.get("embedding_model").and_then(Value::as_str) == Some("");
        if has_id && empty_name {
            obj.shift_remove("embedding_model");
        }
    }
}

/// Restore `***` secret placeholders on PUT from the current on-disk document.
/// Changing `kind` (or Bedrock `aws_credentials.kind`) never inherits old secrets.
pub(crate) fn restore_guardrail_secrets_for_put(
    value: &mut Value,
    current_disk_doc: &Value,
) -> Result<(), AdminError> {
    let Some(obj) = value.as_object_mut() else {
        return Ok(());
    };
    let incoming_kind = obj
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let disk_obj = current_disk_doc.as_object();
    let same_kind = disk_obj.and_then(|d| d.get("kind")).and_then(Value::as_str)
        == Some(incoming_kind.as_str());

    let restore_top_level = |obj: &mut Map<String, Value>, field: &str| -> Result<(), AdminError> {
        if obj.get(field).and_then(Value::as_str) == Some(MASKED_SECRET) {
            if !same_kind {
                return Err(AdminError::BadRequest(format!(
                    "cannot preserve masked {field} when changing guardrail kind"
                )));
            }
            let Some(prev) = disk_obj.and_then(|d| d.get(field)).and_then(Value::as_str) else {
                return Err(AdminError::BadRequest(format!(
                    "cannot preserve masked {field}: no existing value on disk"
                )));
            };
            obj.insert(field.into(), Value::String(prev.to_string()));
        }
        Ok(())
    };

    match incoming_kind.as_str() {
        "azure_content_safety"
        | "azure_content_safety_text_moderation"
        | "lakera"
        | "openai_moderation"
        | "headroom" => {
            restore_top_level(obj, "api_key")?;
        }
        "aliyun_text_moderation" | "aliyun_ai_guardrail" => {
            restore_top_level(obj, "access_key_secret")?;
        }
        "bedrock" => {
            if let Some(creds) = obj
                .get_mut("aws_credentials")
                .and_then(Value::as_object_mut)
            {
                let creds_kind = creds
                    .get("kind")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let disk_creds = disk_obj
                    .and_then(|d| d.get("aws_credentials"))
                    .and_then(Value::as_object);
                let same_creds_kind = same_kind
                    && disk_creds
                        .and_then(|c| c.get("kind"))
                        .and_then(Value::as_str)
                        == Some(creds_kind.as_str());
                let fields: &[&str] = match creds_kind.as_str() {
                    "static" => &["secret_access_key", "session_token", "external_id"],
                    "api_key" => &["api_key"],
                    "default_chain" => &["external_id"],
                    _ => &[],
                };
                for field in fields {
                    if creds.get(*field).and_then(Value::as_str) == Some(MASKED_SECRET) {
                        if !same_creds_kind {
                            return Err(AdminError::BadRequest(format!(
                                "cannot preserve masked aws_credentials.{field} when changing guardrail or credential kind"
                            )));
                        }
                        let Some(prev) = disk_creds
                            .and_then(|c| c.get(*field))
                            .and_then(Value::as_str)
                        else {
                            return Err(AdminError::BadRequest(format!(
                                "cannot preserve masked aws_credentials.{field}: no existing value on disk"
                            )));
                        };
                        creds.insert((*field).into(), Value::String(prev.to_string()));
                    }
                }
            }
        }
        "custom" => {
            if let Some(secrets) = obj.get_mut("secrets").and_then(Value::as_object_mut) {
                let disk_secrets = if same_kind {
                    disk_obj
                        .and_then(|d| d.get("secrets"))
                        .and_then(Value::as_object)
                } else {
                    None
                };
                let keys: Vec<String> = secrets.keys().cloned().collect();
                for key in keys {
                    if secrets.get(&key).and_then(Value::as_str) == Some(MASKED_SECRET) {
                        if !same_kind {
                            return Err(AdminError::BadRequest(format!(
                                "cannot preserve masked secrets.{key} when changing guardrail kind"
                            )));
                        }
                        let Some(prev) = disk_secrets
                            .and_then(|m| m.get(&key))
                            .and_then(Value::as_str)
                        else {
                            return Err(AdminError::BadRequest(format!(
                                "cannot preserve masked secrets.{key}: key does not exist on disk"
                            )));
                        };
                        secrets.insert(key, Value::String(prev.to_string()));
                    }
                }
            }
        }
        _ => {}
    }
    Ok(())
}

fn extract_if_match(headers: &HeaderMap) -> Option<String> {
    headers
        .get(axum::http::header::IF_MATCH)
        .map(|raw| raw.to_str().unwrap_or("").to_string())
}

pub async fn list_guardrails(
    _auth: AdminAuth,
    State(state): State<AdminState>,
) -> Result<Json<Vec<ResourceEntry<Guardrail>>>, AdminError> {
    let entries = state.store.list_guardrails().await?;
    let raw_map = state
        .write_backend
        .as_ref()
        .and_then(|b| b.raw_guardrails_map());
    let masked = entries
        .into_iter()
        .map(|entry| {
            let raw = raw_map.as_ref().and_then(|m| m.get(&entry.id));
            redact_guardrail_entry(entry, raw)
        })
        .collect();
    Ok(Json(masked))
}

pub async fn get_guardrail(
    _auth: AdminAuth,
    Path(id): Path<String>,
    State(state): State<AdminState>,
) -> Result<Response, AdminError> {
    let entry = state
        .store
        .get_guardrail(&id)
        .await?
        .ok_or(AdminError::NotFound)?;
    let etag = etag_for(&entry.value);
    let raw = state
        .write_backend
        .as_ref()
        .and_then(|b| b.raw_guardrail(&id));
    let masked = redact_guardrail_entry(entry, raw.as_ref());
    Ok(json_with_etag(masked, etag))
}

pub async fn create_guardrail(
    _auth: AdminAuth,
    State(state): State<AdminState>,
    body: Bytes,
) -> Result<Response, AdminError> {
    let backend = write_backend(&state)?;
    let mut value = parse_body(&body)?;
    if !value.is_object() {
        return Err(AdminError::BadRequest(
            "request body must be a JSON object".into(),
        ));
    }
    let id = take_request_id(&mut value)?;
    let applied = backend
        .apply(ResourceChange::PutGuardrail {
            id: id.clone(),
            value,
            create: true,
            if_match: None,
        })
        .await?;
    let entry = applied
        .snapshot
        .guardrails
        .get_by_id(&id)
        .map(|e| (*e).clone())
        .ok_or_else(|| AdminError::Store("created guardrail missing from snapshot".into()))?;
    let raw = backend.raw_guardrail(&id);
    let masked = redact_guardrail_entry(entry, raw.as_ref());
    Ok(created_response(
        format!("/admin/v1/guardrails/{id}"),
        masked,
    ))
}

pub async fn update_guardrail(
    _auth: AdminAuth,
    Path(id): Path<String>,
    State(state): State<AdminState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, AdminError> {
    let backend = write_backend(&state)?;
    let value = parse_body(&body)?;
    if !value.is_object() {
        return Err(AdminError::BadRequest(
            "request body must be a JSON object".into(),
        ));
    }
    let if_match = extract_if_match(&headers);
    let applied = backend
        .apply(ResourceChange::PutGuardrail {
            id: id.clone(),
            value,
            create: false,
            if_match,
        })
        .await?;
    let entry = applied
        .snapshot
        .guardrails
        .get_by_id(&id)
        .map(|e| (*e).clone())
        .ok_or(AdminError::NotFound)?;
    let etag = etag_for(&entry.value);
    let raw = backend.raw_guardrail(&id);
    let masked = redact_guardrail_entry(entry, raw.as_ref());
    Ok(json_with_etag(masked, etag))
}

pub async fn delete_guardrail(
    _auth: AdminAuth,
    Path(id): Path<String>,
    State(state): State<AdminState>,
    headers: HeaderMap,
) -> Result<Json<Value>, AdminError> {
    let backend = write_backend(&state)?;
    let if_match = extract_if_match(&headers);
    backend
        .apply(ResourceChange::DeleteGuardrail {
            id: id.clone(),
            if_match,
        })
        .await?;
    Ok(Json(serde_json::json!({"deleted": true, "id": id})))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guardrail_masking_returns_whole_references_verbatim() {
        for reference in [
            "${VAR}",
            "$secret://file/guardrail",
            "$secret://vault/team/guardrail#key",
        ] {
            assert_eq!(mask_guardrail_secret(Some(reference)), reference);
        }
        for value in [
            "",
            "literal-secret",
            "prefix-${VAR}",
            "Bearer $secret://file/guardrail",
            "$secret://",
            "$secret://file/",
            "$secret://vault/guardrail#",
            "$secret://file/guardrail\n",
        ] {
            assert_eq!(
                mask_guardrail_secret(Some(value)),
                MASKED_SECRET,
                "{value:?}"
            );
        }
        assert_eq!(mask_guardrail_secret(None), MASKED_SECRET);
    }
}
