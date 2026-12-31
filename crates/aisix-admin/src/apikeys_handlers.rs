//! Handlers for `/admin/v1/api_keys`.
//!
//! Responses project through [`PublicApiKey`]: an explicit read-safe
//! allowlist of fields, so a field newly added to `ApiKey` never leaks
//! here by default. `display_name`, `team_id`, `user_id`, and
//! `user_name` are non-sensitive and included so operators can see
//! team / caller attribution.

use aisix_core::models::validate_apikey;
use aisix_core::resource::ResourceEntry;
use aisix_core::ApiKey;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::auth::AdminAuth;
use crate::error::AdminError;
use crate::references::missing_api_key_targets;
use crate::state::AdminState;
use crate::write_ops::{
    apply_delete, apply_put, check_if_match, generate_plaintext_key, parse_body, take_request_id,
};

#[derive(Debug, Clone, Serialize)]
pub struct PublicApiKey {
    pub key_hash: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    pub allowed_models: Vec<String>,
    /// Shown whenever the stored key carries it, because an array here —
    /// `[]` included — decides access on its own and `allowed_models` is
    /// ignored, so an operator reading only the names would misread the
    /// key's ACL.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allowed_model_ids: Option<Vec<String>>,
    /// Shown whenever it is set, because it overrides both lists above.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub allow_all_models: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rate_limit: Option<aisix_core::models::RateLimit>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub team_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_name: Option<String>,
    #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub tags: aisix_core::models::Tags,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jwt_subject: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jwt_provider: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mcp_access: Option<aisix_core::models::McpAccess>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mcp_rate_limits:
        Option<std::collections::BTreeMap<String, aisix_core::models::McpRateLimit>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mcp_rate_limits_by_id:
        Option<std::collections::BTreeMap<String, aisix_core::models::McpRateLimit>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allowed_agents: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allowed_routes: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub disabled: bool,
}

impl From<ApiKey> for PublicApiKey {
    fn from(value: ApiKey) -> Self {
        Self {
            key_hash: value.key_hash,
            display_name: value.display_name,
            allowed_models: value.allowed_models,
            allowed_model_ids: value.allowed_model_ids,
            allow_all_models: value.allow_all_models,
            rate_limit: value.rate_limit,
            team_id: value.team_id,
            user_id: value.user_id,
            user_name: value.user_name,
            tags: value.tags,
            jwt_subject: value.jwt_subject,
            jwt_provider: value.jwt_provider,
            mcp_access: value.mcp_access,
            mcp_rate_limits: value.mcp_rate_limits,
            mcp_rate_limits_by_id: value.mcp_rate_limits_by_id,
            allowed_agents: value.allowed_agents,
            allowed_routes: value.allowed_routes,
            expires_at: value.expires_at,
            disabled: value.disabled,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct PublicApiKeyEntry {
    pub id: String,
    pub value: PublicApiKey,
    pub revision: i64,
}

impl From<ResourceEntry<ApiKey>> for PublicApiKeyEntry {
    fn from(value: ResourceEntry<ApiKey>) -> Self {
        Self {
            id: value.id,
            value: PublicApiKey::from(value.value),
            revision: value.revision,
        }
    }
}

pub fn public_entry(entry: ResourceEntry<ApiKey>) -> PublicApiKeyEntry {
    entry.into()
}

#[derive(Debug, Default, Deserialize)]
pub struct ApiKeyListQuery {
    pub team_id: Option<String>,
    pub user_id: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ApiKeyCreatedResponse {
    pub id: String,
    pub plaintext_key: String,
    pub key_prefix: String,
    pub value: PublicApiKey,
    pub revision: i64,
}

pub async fn list_apikeys(
    _auth: AdminAuth,
    Query(query): Query<ApiKeyListQuery>,
    State(state): State<AdminState>,
) -> Result<Json<Vec<PublicApiKeyEntry>>, AdminError> {
    let mut entries = state.store.list_apikeys().await?;
    if let Some(team_id) = query.team_id.as_deref() {
        entries.retain(|e| e.value.team_id.as_deref() == Some(team_id));
    }
    if let Some(user_id) = query.user_id.as_deref() {
        entries.retain(|e| e.value.user_id.as_deref() == Some(user_id));
    }
    Ok(Json(entries.into_iter().map(public_entry).collect()))
}

pub async fn get_apikey(
    _auth: AdminAuth,
    Path(id): Path<String>,
    State(state): State<AdminState>,
) -> Result<Json<PublicApiKeyEntry>, AdminError> {
    let entry = state
        .store
        .get_apikey(&id)
        .await?
        .ok_or(AdminError::NotFound)?;
    Ok(Json(public_entry(entry)))
}

fn require_model_grant(value: &Value) -> Result<(), AdminError> {
    let allow_all = value
        .get("allow_all_models")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let has_models = value
        .get("allowed_models")
        .and_then(Value::as_array)
        .is_some_and(|a| !a.is_empty());
    let has_ids = value.get("allowed_model_ids").is_some();
    if allow_all || has_models || has_ids {
        Ok(())
    } else {
        Err(AdminError::BadRequest(
            "api key must grant models via allow_all_models, allowed_models, or allowed_model_ids"
                .into(),
        ))
    }
}

fn reject_client_secrets(value: &Value) -> Result<(), AdminError> {
    if value.get("key_hash").is_some()
        || value.get("plaintext_key").is_some()
        || value.get("key").is_some()
    {
        return Err(AdminError::BadRequest(
            "request body must not include key_hash or a plaintext key; the server generates both"
                .into(),
        ));
    }
    Ok(())
}

pub async fn create_apikey(
    auth: AdminAuth,
    State(state): State<AdminState>,
    body: Bytes,
) -> Result<Response, AdminError> {
    create_apikey_for_team(auth, state, body, None).await
}

pub async fn create_apikey_for_team(
    _auth: AdminAuth,
    state: AdminState,
    body: Bytes,
    team_id: Option<String>,
) -> Result<Response, AdminError> {
    crate::write_ops::write_backend(&state)?;
    let mut value = parse_body(&body)?;
    reject_client_secrets(&value)?;
    let id = take_request_id(&mut value)?;
    if let Some(team_id) = team_id {
        let obj = value
            .as_object_mut()
            .ok_or_else(|| AdminError::BadRequest("request body must be a JSON object".into()))?;
        obj.insert("team_id".into(), Value::String(team_id));
    }
    require_model_grant(&value)?;
    let missing = missing_api_key_targets(&state.snapshot.load(), &value);
    if !missing.is_empty() {
        return Err(AdminError::BadRequest(missing.join("; ")));
    }

    let plaintext = generate_plaintext_key();
    let key_hash = ApiKey::hash_bearer(&plaintext);
    let obj = value
        .as_object_mut()
        .ok_or_else(|| AdminError::BadRequest("request body must be a JSON object".into()))?;
    obj.insert("key_hash".into(), Value::String(key_hash.clone()));

    validate_apikey(&value).map_err(|e| AdminError::Schema(e.to_string()))?;
    let existing = state.store.list_apikeys().await?;
    if existing.iter().any(|e| e.id == id) {
        return Err(AdminError::Conflict(format!(
            "api_keys id {id} already exists"
        )));
    }
    if existing.iter().any(|e| e.value.key_hash == key_hash) {
        return Err(AdminError::Conflict("generated key_hash collided".into()));
    }

    let applied = apply_put(&state, "api_keys", id.clone(), value, true).await?;
    let entry = applied
        .snapshot
        .apikeys
        .get_by_id(&id)
        .map(|e| (*e).clone())
        .ok_or_else(|| AdminError::Store("created api key missing from snapshot".into()))?;
    let prefix: String = plaintext.chars().take(6).collect();
    let body = ApiKeyCreatedResponse {
        id: id.clone(),
        plaintext_key: plaintext,
        key_prefix: prefix,
        value: PublicApiKey::from(entry.value),
        revision: entry.revision,
    };
    let mut response = (StatusCode::CREATED, Json(body)).into_response();
    if let Ok(location) = HeaderValue::from_str(&format!("/admin/v1/api_keys/{id}")) {
        response
            .headers_mut()
            .insert(axum::http::header::LOCATION, location);
    }
    response.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    Ok(response)
}

pub async fn update_apikey(
    _auth: AdminAuth,
    Path(id): Path<String>,
    State(state): State<AdminState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<PublicApiKeyEntry>, AdminError> {
    crate::write_ops::write_backend(&state)?;
    let current = state
        .store
        .get_apikey(&id)
        .await?
        .ok_or(AdminError::NotFound)?;
    check_if_match(&headers, &current.value)?;
    let mut value = parse_body(&body)?;
    if let Some(obj) = value.as_object_mut() {
        obj.shift_remove("id");
        if let Some(hash) = obj.get("key_hash").and_then(Value::as_str) {
            if hash != current.value.key_hash {
                return Err(AdminError::BadRequest(
                    "PUT cannot change key_hash; rotate the key instead".into(),
                ));
            }
        }
        obj.insert(
            "key_hash".into(),
            Value::String(current.value.key_hash.clone()),
        );
    }
    require_model_grant(&value)?;
    let missing = missing_api_key_targets(&state.snapshot.load(), &value);
    if !missing.is_empty() {
        return Err(AdminError::BadRequest(missing.join("; ")));
    }
    validate_apikey(&value).map_err(|e| AdminError::Schema(e.to_string()))?;
    let applied = apply_put(&state, "api_keys", id.clone(), value, false).await?;
    let entry = applied
        .snapshot
        .apikeys
        .get_by_id(&id)
        .map(|e| (*e).clone())
        .ok_or(AdminError::NotFound)?;
    Ok(Json(public_entry(entry)))
}

pub async fn delete_apikey(
    _auth: AdminAuth,
    Path(id): Path<String>,
    State(state): State<AdminState>,
    headers: HeaderMap,
) -> Result<Json<Value>, AdminError> {
    crate::write_ops::write_backend(&state)?;
    let current = state
        .store
        .get_apikey(&id)
        .await?
        .ok_or(AdminError::NotFound)?;
    check_if_match(&headers, &current.value)?;
    apply_delete(&state, "api_keys", id.clone()).await?;
    Ok(Json(serde_json::json!({"deleted": true, "id": id})))
}

pub async fn rotate_apikey(
    _auth: AdminAuth,
    Path(id): Path<String>,
    State(state): State<AdminState>,
) -> Result<Response, AdminError> {
    crate::write_ops::write_backend(&state)?;
    let current = state
        .store
        .get_apikey(&id)
        .await?
        .ok_or(AdminError::NotFound)?;
    let plaintext = generate_plaintext_key();
    let key_hash = ApiKey::hash_bearer(&plaintext);
    let mut value = serde_json::to_value(&current.value)
        .map_err(|e| AdminError::Store(format!("serialize api key: {e}")))?;
    if let Some(obj) = value.as_object_mut() {
        obj.insert("key_hash".into(), Value::String(key_hash));
    }
    let applied = apply_put(&state, "api_keys", id.clone(), value, false).await?;
    let entry = applied
        .snapshot
        .apikeys
        .get_by_id(&id)
        .map(|e| (*e).clone())
        .ok_or(AdminError::NotFound)?;
    let prefix: String = plaintext.chars().take(6).collect();
    let body = ApiKeyCreatedResponse {
        id,
        plaintext_key: plaintext,
        key_prefix: prefix,
        value: PublicApiKey::from(entry.value),
        revision: entry.revision,
    };
    let mut response = (StatusCode::OK, Json(body)).into_response();
    response.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn public(doc: serde_json::Value) -> serde_json::Value {
        let key: ApiKey = serde_json::from_value(doc).unwrap();
        serde_json::to_value(PublicApiKey::from(key)).unwrap()
    }

    /// Everything an operator needs to read a key's permissions, compared
    /// against the published schema so a field added to `ApiKey` has to be
    /// shown here or excluded by name.
    #[test]
    fn every_field_of_a_stored_key_is_shown() {
        let doc = serde_json::json!({
            "key_hash": "h",
            "display_name": "n",
            "allowed_models": ["m"],
            "allowed_model_ids": ["i"],
            "allow_all_models": true,
            "rate_limit": {"rpm": 1},
            "mcp_access": {"allow": ["*"]},
            "mcp_rate_limits": {"s": {"rpm": 1}},
            "mcp_rate_limits_by_id": {"i": {"rpm": 1}},
            "allowed_agents": ["a"],
            "allowed_routes": ["*"],
            "team_id": "t",
            "user_id": "u",
            "user_name": "un",
            "tags": {"department": "rnd"},
            "jwt_provider": "p",
            "jwt_subject": "s",
            "expires_at": "2030-01-01T00:00:00Z",
            "disabled": true,
        });
        let fields = |v: &serde_json::Value| -> std::collections::BTreeSet<String> {
            v.as_object().unwrap().keys().cloned().collect()
        };
        assert_eq!(public(doc.clone()), doc);

        let openapi: serde_json::Value =
            serde_json::from_str(crate::openapi::merged_openapi()).unwrap();
        let schemas = &openapi["components"]["schemas"];
        assert_eq!(fields(&schemas["ApiKey"]["properties"]), fields(&doc));
        assert_eq!(fields(&schemas["PublicApiKey"]["properties"]), fields(&doc));
    }

    #[test]
    fn allow_all_models_is_shown_when_set() {
        let v = public(serde_json::json!({
            "key_hash": "h", "allow_all_models": true, "allowed_model_ids": []
        }));
        assert_eq!(v["allow_all_models"], true);
        assert_eq!(v["allowed_model_ids"], serde_json::json!([]));
        assert!(public(serde_json::json!({"key_hash": "h"}))
            .get("allow_all_models")
            .is_none());
    }

    #[test]
    fn attribution_fields_are_projected_when_present() {
        let v = public(serde_json::json!({
            "key_hash": "h",
            "display_name": "cursor-agent",
            "team_id": "2c4e6a80-1b3d-4f59-9a7b-0c1d2e3f4a5b",
            "user_id": "marvin",
            "user_name": "Marvin"
        }));
        assert_eq!(v["display_name"], "cursor-agent");
        assert_eq!(v["team_id"], "2c4e6a80-1b3d-4f59-9a7b-0c1d2e3f4a5b");
        assert_eq!(v["user_id"], "marvin");
        assert_eq!(v["user_name"], "Marvin");
    }
}
