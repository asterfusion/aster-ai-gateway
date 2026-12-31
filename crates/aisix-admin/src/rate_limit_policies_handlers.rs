//! Handlers for `/admin/v1/rate_limit_policies`.

use aisix_core::models::validate_rate_limit_policy;
use aisix_core::resource::ResourceEntry;
use aisix_core::RateLimitPolicy;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::response::Response;
use axum::Json;
use serde::Deserialize;
use serde_json::Value;

use crate::auth::AdminAuth;
use crate::error::AdminError;
use crate::references::missing_policy_targets;
use crate::state::AdminState;
use crate::write_ops::{
    apply_delete, apply_put, check_if_match, created_response, parse_body, take_request_id,
    with_etag,
};

#[derive(Debug, Default, Deserialize)]
pub struct PolicyListQuery {
    pub scope: Option<String>,
    pub scope_ref: Option<String>,
}

pub async fn list_rate_limit_policies(
    _auth: AdminAuth,
    Query(query): Query<PolicyListQuery>,
    State(state): State<AdminState>,
) -> Result<Json<Vec<ResourceEntry<RateLimitPolicy>>>, AdminError> {
    let mut entries = state.store.list_rate_limit_policies().await?;
    if let Some(scope) = query.scope.as_deref() {
        entries.retain(|e| e.value.scope.map(|s| s.as_str()) == Some(scope));
    }
    if let Some(scope_ref) = query.scope_ref.as_deref() {
        entries.retain(|e| e.value.scope_ref.as_deref() == Some(scope_ref));
    }
    Ok(Json(entries))
}

pub async fn get_rate_limit_policy(
    _auth: AdminAuth,
    Path(id): Path<String>,
    State(state): State<AdminState>,
) -> Result<Response, AdminError> {
    let entry = state
        .store
        .get_rate_limit_policy(&id)
        .await?
        .ok_or(AdminError::NotFound)?;
    Ok(with_etag(&entry))
}

fn validate_policy(state: &AdminState, value: &Value) -> Result<(), AdminError> {
    validate_rate_limit_policy(value).map_err(|e| AdminError::Schema(e.to_string()))?;
    let policy: RateLimitPolicy =
        serde_json::from_value(value.clone()).map_err(|e| AdminError::Schema(e.to_string()))?;
    policy
        .validate_semantics()
        .map_err(AdminError::BadRequest)?;
    let missing = missing_policy_targets(&state.snapshot.load(), value);
    if missing.is_empty() {
        Ok(())
    } else {
        Err(AdminError::BadRequest(missing.join("; ")))
    }
}

pub async fn create_rate_limit_policy(
    _auth: AdminAuth,
    State(state): State<AdminState>,
    body: Bytes,
) -> Result<Response, AdminError> {
    crate::write_ops::write_backend(&state)?;
    let mut value = parse_body(&body)?;
    let id = take_request_id(&mut value)?;
    validate_policy(&state, &value)?;
    let existing = state.store.list_rate_limit_policies().await?;
    if existing.iter().any(|e| e.id == id) {
        return Err(AdminError::Conflict(format!(
            "rate_limit_policies id {id} already exists"
        )));
    }
    let applied = apply_put(&state, "rate_limit_policies", id.clone(), value, true).await?;
    let entry = applied
        .snapshot
        .rate_limit_policies
        .get_by_id(&id)
        .map(|e| (*e).clone())
        .ok_or_else(|| {
            AdminError::Store("created rate limit policy missing from snapshot".into())
        })?;
    Ok(created_response(
        format!("/admin/v1/rate_limit_policies/{id}"),
        entry,
    ))
}

pub async fn update_rate_limit_policy(
    _auth: AdminAuth,
    Path(id): Path<String>,
    State(state): State<AdminState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, AdminError> {
    crate::write_ops::write_backend(&state)?;
    let current = state
        .store
        .get_rate_limit_policy(&id)
        .await?
        .ok_or(AdminError::NotFound)?;
    check_if_match(&headers, &current.value)?;
    let mut value = parse_body(&body)?;
    if let Some(obj) = value.as_object_mut() {
        obj.shift_remove("id");
    }
    validate_policy(&state, &value)?;
    let applied = apply_put(&state, "rate_limit_policies", id.clone(), value, false).await?;
    let entry = applied
        .snapshot
        .rate_limit_policies
        .get_by_id(&id)
        .map(|e| (*e).clone())
        .ok_or(AdminError::NotFound)?;
    Ok(with_etag(&entry))
}

pub async fn delete_rate_limit_policy(
    _auth: AdminAuth,
    Path(id): Path<String>,
    State(state): State<AdminState>,
    headers: HeaderMap,
) -> Result<Json<Value>, AdminError> {
    crate::write_ops::write_backend(&state)?;
    let current = state
        .store
        .get_rate_limit_policy(&id)
        .await?
        .ok_or(AdminError::NotFound)?;
    check_if_match(&headers, &current.value)?;
    apply_delete(&state, "rate_limit_policies", id.clone()).await?;
    Ok(Json(serde_json::json!({"deleted": true, "id": id})))
}
