//! Handlers for `/admin/v1/provider_keys`: list, get, create, replace,
//! and delete. GET responses mask `api_key` unless the on-disk value is
//! a `${VAR}` or `$secret://<store>/<name>[#<key>]` reference.

use aisix_core::models::validate_provider_key;
use aisix_core::resource::ResourceEntry;
use aisix_core::ProviderKey;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::response::Response;
use axum::Json;
use serde_json::Value;

use crate::auth::AdminAuth;
use crate::error::AdminError;
use crate::state::AdminState;
use crate::write_ops::{
    apply_delete, apply_put, check_if_match, created_response, mask_secret, parse_body,
    take_request_id, MASKED_SECRET,
};

fn mask_entry(
    state: &AdminState,
    mut entry: ResourceEntry<ProviderKey>,
) -> ResourceEntry<ProviderKey> {
    if let Some(raw) = state
        .write_backend
        .as_ref()
        .and_then(|b| b.raw_provider_api_key(&entry.id))
    {
        entry.value.api_key = mask_secret(&raw);
    } else {
        entry.value.api_key = mask_secret(&entry.value.api_key);
    }
    entry
}

pub async fn list_provider_keys(
    _auth: AdminAuth,
    State(state): State<AdminState>,
) -> Result<Json<Vec<ResourceEntry<ProviderKey>>>, AdminError> {
    let entries = state.store.list_provider_keys().await?;
    Ok(Json(
        entries.into_iter().map(|e| mask_entry(&state, e)).collect(),
    ))
}

pub async fn get_provider_key(
    _auth: AdminAuth,
    Path(id): Path<String>,
    State(state): State<AdminState>,
) -> Result<Response, AdminError> {
    let entry = state
        .store
        .get_provider_key(&id)
        .await?
        .ok_or(AdminError::NotFound)?;
    let etag = crate::write_ops::etag_for(&entry.value);
    let masked = mask_entry(&state, entry);
    Ok(crate::write_ops::json_with_etag(masked, etag))
}

fn display_name_taken(
    state_entries: &[ResourceEntry<ProviderKey>],
    name: &str,
    self_id: Option<&str>,
) -> bool {
    state_entries
        .iter()
        .any(|e| e.value.display_name == name && self_id != Some(e.id.as_str()))
}

pub async fn create_provider_key(
    _auth: AdminAuth,
    State(state): State<AdminState>,
    body: Bytes,
) -> Result<Response, AdminError> {
    crate::write_ops::write_backend(&state)?;
    let mut value = parse_body(&body)?;
    let id = take_request_id(&mut value)?;
    validate_provider_key(&value).map_err(|e| AdminError::Schema(e.to_string()))?;
    let existing = state.store.list_provider_keys().await?;
    if existing.iter().any(|e| e.id == id) {
        return Err(AdminError::Conflict(format!(
            "provider_keys id {id} already exists"
        )));
    }
    let name = value
        .get("display_name")
        .and_then(Value::as_str)
        .unwrap_or("");
    if display_name_taken(&existing, name, None) {
        return Err(AdminError::Conflict(format!(
            "provider_keys display_name {name:?} already exists"
        )));
    }
    let applied = apply_put(&state, "provider_keys", id.clone(), value, true).await?;
    let entry = applied
        .snapshot
        .provider_keys
        .get_by_id(&id)
        .map(|e| mask_entry(&state, (*e).clone()))
        .ok_or_else(|| AdminError::Store("created provider key missing from snapshot".into()))?;
    Ok(created_response(
        format!("/admin/v1/provider_keys/{id}"),
        entry,
    ))
}

pub async fn update_provider_key(
    _auth: AdminAuth,
    Path(id): Path<String>,
    State(state): State<AdminState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, AdminError> {
    crate::write_ops::write_backend(&state)?;
    let current = state
        .store
        .get_provider_key(&id)
        .await?
        .ok_or(AdminError::NotFound)?;
    check_if_match(&headers, &current.value)?;
    let mut value = parse_body(&body)?;
    if let Some(obj) = value.as_object_mut() {
        obj.shift_remove("id");
        if obj.get("api_key").and_then(Value::as_str) == Some(MASKED_SECRET) {
            let original = state
                .write_backend
                .as_ref()
                .and_then(|b| b.raw_provider_api_key(&id))
                .unwrap_or_else(|| current.value.api_key.clone());
            obj.insert("api_key".into(), Value::String(original));
        }
    }
    validate_provider_key(&value).map_err(|e| AdminError::Schema(e.to_string()))?;
    let existing = state.store.list_provider_keys().await?;
    let name = value
        .get("display_name")
        .and_then(Value::as_str)
        .unwrap_or("");
    if display_name_taken(&existing, name, Some(&id)) {
        return Err(AdminError::Conflict(format!(
            "provider_keys display_name {name:?} already exists"
        )));
    }
    let applied = apply_put(&state, "provider_keys", id.clone(), value, false).await?;
    let entry = applied
        .snapshot
        .provider_keys
        .get_by_id(&id)
        .map(|e| (*e).clone())
        .ok_or(AdminError::NotFound)?;
    let etag = crate::write_ops::etag_for(&entry.value);
    Ok(crate::write_ops::json_with_etag(
        mask_entry(&state, entry),
        etag,
    ))
}

pub async fn delete_provider_key(
    _auth: AdminAuth,
    Path(id): Path<String>,
    State(state): State<AdminState>,
    headers: HeaderMap,
) -> Result<Json<Value>, AdminError> {
    crate::write_ops::write_backend(&state)?;
    let current = state
        .store
        .get_provider_key(&id)
        .await?
        .ok_or(AdminError::NotFound)?;
    check_if_match(&headers, &current.value)?;
    apply_delete(&state, "provider_keys", id.clone()).await?;
    Ok(Json(serde_json::json!({"deleted": true, "id": id})))
}
