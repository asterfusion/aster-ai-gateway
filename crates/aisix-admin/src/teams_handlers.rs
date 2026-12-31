//! Handlers for `/admin/v1/teams` and `/admin/v1/teams/{id}/api_keys`.

use aisix_core::models::validate_team;
use aisix_core::resource::ResourceEntry;
use aisix_core::Team;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::response::Response;
use axum::Json;
use serde_json::Value;

use crate::apikeys_handlers::{create_apikey_for_team, public_entry, PublicApiKeyEntry};
use crate::auth::AdminAuth;
use crate::error::AdminError;
use crate::state::AdminState;
use crate::write_ops::{
    apply_delete, apply_put, check_if_match, created_response, parse_body, take_request_id,
    with_etag,
};

pub async fn list_teams(
    _auth: AdminAuth,
    State(state): State<AdminState>,
) -> Result<Json<Vec<ResourceEntry<Team>>>, AdminError> {
    Ok(Json(state.store.list_teams().await?))
}

pub async fn get_team(
    _auth: AdminAuth,
    Path(id): Path<String>,
    State(state): State<AdminState>,
) -> Result<Response, AdminError> {
    let entry = state
        .store
        .get_team(&id)
        .await?
        .ok_or(AdminError::NotFound)?;
    Ok(with_etag(&entry))
}

pub async fn create_team(
    _auth: AdminAuth,
    State(state): State<AdminState>,
    body: Bytes,
) -> Result<Response, AdminError> {
    crate::write_ops::write_backend(&state)?;
    let mut value = parse_body(&body)?;
    let id = take_request_id(&mut value)?;
    validate_team(&value).map_err(|e| AdminError::Schema(e.to_string()))?;
    let existing = state.store.list_teams().await?;
    if existing.iter().any(|e| e.id == id) {
        return Err(AdminError::Conflict(format!(
            "teams id {id} already exists"
        )));
    }
    let applied = apply_put(&state, "teams", id.clone(), value, true).await?;
    let entry = applied
        .snapshot
        .teams
        .get_by_id(&id)
        .map(|e| (*e).clone())
        .ok_or_else(|| AdminError::Store("created team missing from snapshot".into()))?;
    Ok(created_response(format!("/admin/v1/teams/{id}"), entry))
}

pub async fn update_team(
    _auth: AdminAuth,
    Path(id): Path<String>,
    State(state): State<AdminState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, AdminError> {
    crate::write_ops::write_backend(&state)?;
    let current = state
        .store
        .get_team(&id)
        .await?
        .ok_or(AdminError::NotFound)?;
    check_if_match(&headers, &current.value)?;
    let mut value = parse_body(&body)?;
    if let Some(obj) = value.as_object_mut() {
        obj.shift_remove("id");
    }
    validate_team(&value).map_err(|e| AdminError::Schema(e.to_string()))?;
    let applied = apply_put(&state, "teams", id.clone(), value, false).await?;
    let entry = applied
        .snapshot
        .teams
        .get_by_id(&id)
        .map(|e| (*e).clone())
        .ok_or(AdminError::NotFound)?;
    Ok(with_etag(&entry))
}

pub async fn delete_team(
    _auth: AdminAuth,
    Path(id): Path<String>,
    State(state): State<AdminState>,
    headers: HeaderMap,
) -> Result<Json<Value>, AdminError> {
    crate::write_ops::write_backend(&state)?;
    let current = state
        .store
        .get_team(&id)
        .await?
        .ok_or(AdminError::NotFound)?;
    check_if_match(&headers, &current.value)?;
    apply_delete(&state, "teams", id.clone()).await?;
    Ok(Json(serde_json::json!({"deleted": true, "id": id})))
}

pub async fn list_team_api_keys(
    _auth: AdminAuth,
    Path(id): Path<String>,
    State(state): State<AdminState>,
) -> Result<Json<Vec<PublicApiKeyEntry>>, AdminError> {
    state
        .store
        .get_team(&id)
        .await?
        .ok_or(AdminError::NotFound)?;
    let entries = state.store.list_apikeys().await?;
    Ok(Json(
        entries
            .into_iter()
            .filter(|e| e.value.team_id.as_deref() == Some(id.as_str()))
            .map(public_entry)
            .collect(),
    ))
}

pub async fn create_team_api_key(
    auth: AdminAuth,
    Path(id): Path<String>,
    State(state): State<AdminState>,
    body: Bytes,
) -> Result<Response, AdminError> {
    state
        .store
        .get_team(&id)
        .await?
        .ok_or(AdminError::NotFound)?;
    create_apikey_for_team(auth, state, body, Some(id)).await
}
