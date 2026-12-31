//! Handlers for `/admin/v1/models`: list, get, create, replace, delete.

use aisix_core::models::validate_model;
use aisix_core::resource::ResourceEntry;
use aisix_core::Model;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::response::Response;
use axum::Json;
use serde_json::Value;

use crate::auth::AdminAuth;
use crate::error::AdminError;
use crate::references::missing_model_targets;
use crate::state::AdminState;
use crate::write_ops::{
    apply_delete, apply_put, check_if_match, created_response, parse_body, take_request_id,
    with_etag,
};

pub async fn list_models(
    _auth: AdminAuth,
    State(state): State<AdminState>,
) -> Result<Json<Vec<ResourceEntry<Model>>>, AdminError> {
    let entries = state.store.list_models().await?;
    Ok(Json(entries))
}

pub async fn get_model(
    _auth: AdminAuth,
    Path(id): Path<String>,
    State(state): State<AdminState>,
) -> Result<Response, AdminError> {
    let entry = state
        .store
        .get_model(&id)
        .await?
        .ok_or(AdminError::NotFound)?;
    Ok(with_etag(&entry))
}

fn display_name_taken(entries: &[ResourceEntry<Model>], name: &str, self_id: Option<&str>) -> bool {
    entries
        .iter()
        .any(|e| e.value.display_name == name && self_id != Some(e.id.as_str()))
}

fn check_model_refs(state: &AdminState, value: &Value) -> Result<(), AdminError> {
    let missing = missing_model_targets(&state.snapshot.load(), value);
    if missing.is_empty() {
        Ok(())
    } else {
        Err(AdminError::BadRequest(missing.join("; ")))
    }
}

pub async fn create_model(
    _auth: AdminAuth,
    State(state): State<AdminState>,
    body: Bytes,
) -> Result<Response, AdminError> {
    crate::write_ops::write_backend(&state)?;
    let mut value = parse_body(&body)?;
    let id = take_request_id(&mut value)?;
    validate_model(&value).map_err(|e| AdminError::Schema(e.to_string()))?;
    check_model_refs(&state, &value)?;
    let existing = state.store.list_models().await?;
    if existing.iter().any(|e| e.id == id) {
        return Err(AdminError::Conflict(format!(
            "models id {id} already exists"
        )));
    }
    let name = value
        .get("display_name")
        .and_then(Value::as_str)
        .unwrap_or("");
    if display_name_taken(&existing, name, None) {
        return Err(AdminError::Conflict(format!(
            "models display_name {name:?} already exists"
        )));
    }
    let applied = apply_put(&state, "models", id.clone(), value, true).await?;
    let entry = applied
        .snapshot
        .models
        .get_by_id(&id)
        .map(|e| (*e).clone())
        .ok_or_else(|| AdminError::Store("created model missing from snapshot".into()))?;
    Ok(created_response(format!("/admin/v1/models/{id}"), entry))
}

pub async fn update_model(
    _auth: AdminAuth,
    Path(id): Path<String>,
    State(state): State<AdminState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, AdminError> {
    crate::write_ops::write_backend(&state)?;
    let current = state
        .store
        .get_model(&id)
        .await?
        .ok_or(AdminError::NotFound)?;
    check_if_match(&headers, &current.value)?;
    let mut value = parse_body(&body)?;
    if let Some(obj) = value.as_object_mut() {
        obj.shift_remove("id");
    }
    validate_model(&value).map_err(|e| AdminError::Schema(e.to_string()))?;
    check_model_refs(&state, &value)?;
    let existing = state.store.list_models().await?;
    let name = value
        .get("display_name")
        .and_then(Value::as_str)
        .unwrap_or("");
    if display_name_taken(&existing, name, Some(&id)) {
        return Err(AdminError::Conflict(format!(
            "models display_name {name:?} already exists"
        )));
    }
    let applied = apply_put(&state, "models", id.clone(), value, false).await?;
    let entry = applied
        .snapshot
        .models
        .get_by_id(&id)
        .map(|e| (*e).clone())
        .ok_or(AdminError::NotFound)?;
    Ok(with_etag(&entry))
}

pub async fn delete_model(
    _auth: AdminAuth,
    Path(id): Path<String>,
    State(state): State<AdminState>,
    headers: HeaderMap,
) -> Result<Json<Value>, AdminError> {
    crate::write_ops::write_backend(&state)?;
    let current = state
        .store
        .get_model(&id)
        .await?
        .ok_or(AdminError::NotFound)?;
    check_if_match(&headers, &current.value)?;
    apply_delete(&state, "models", id.clone()).await?;
    Ok(Json(serde_json::json!({"deleted": true, "id": id})))
}
