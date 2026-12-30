//! Handlers for `/admin/v1/guardrail_attachments`: list (with optional
//! `?guardrail_id=` filter), get, create, replace, and delete.

use aisix_core::models::GuardrailAttachment;
use aisix_core::resource::ResourceEntry;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::response::Response;
use axum::Json;
use serde::Deserialize;
use serde_json::Value;

use crate::auth::AdminAuth;
use crate::error::AdminError;
use crate::state::AdminState;
use crate::write_backend::ResourceChange;
use crate::write_ops::{created_response, parse_body, take_request_id, with_etag, write_backend};

#[derive(Debug, Default, Deserialize)]
pub struct ListGuardrailAttachmentsQuery {
    pub guardrail_id: Option<String>,
}

fn extract_if_match(headers: &HeaderMap) -> Option<String> {
    headers
        .get(axum::http::header::IF_MATCH)
        .map(|raw| raw.to_str().unwrap_or("").to_string())
}

pub async fn list_guardrail_attachments(
    _auth: AdminAuth,
    Query(query): Query<ListGuardrailAttachmentsQuery>,
    State(state): State<AdminState>,
) -> Result<Json<Vec<ResourceEntry<GuardrailAttachment>>>, AdminError> {
    let mut entries = state.store.list_guardrail_attachments().await?;
    if let Some(guardrail_id) = query.guardrail_id {
        entries.retain(|e| e.value.guardrail_id == guardrail_id);
    }
    Ok(Json(entries))
}

pub async fn get_guardrail_attachment(
    _auth: AdminAuth,
    Path(id): Path<String>,
    State(state): State<AdminState>,
) -> Result<Response, AdminError> {
    let entry = state
        .store
        .get_guardrail_attachment(&id)
        .await?
        .ok_or(AdminError::NotFound)?;
    Ok(with_etag(&entry))
}

pub async fn create_guardrail_attachment(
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
        .apply(ResourceChange::PutGuardrailAttachment {
            id: id.clone(),
            value,
            create: true,
            if_match: None,
        })
        .await?;
    let entry = applied
        .snapshot
        .guardrail_attachments
        .get_by_id(&id)
        .map(|e| (*e).clone())
        .ok_or_else(|| {
            AdminError::Store("created guardrail attachment missing from snapshot".into())
        })?;
    Ok(created_response(
        format!("/admin/v1/guardrail_attachments/{id}"),
        entry,
    ))
}

pub async fn update_guardrail_attachment(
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
        .apply(ResourceChange::PutGuardrailAttachment {
            id: id.clone(),
            value,
            create: false,
            if_match,
        })
        .await?;
    let entry = applied
        .snapshot
        .guardrail_attachments
        .get_by_id(&id)
        .map(|e| (*e).clone())
        .ok_or(AdminError::NotFound)?;
    Ok(with_etag(&entry))
}

pub async fn delete_guardrail_attachment(
    _auth: AdminAuth,
    Path(id): Path<String>,
    State(state): State<AdminState>,
    headers: HeaderMap,
) -> Result<Json<Value>, AdminError> {
    let backend = write_backend(&state)?;
    let if_match = extract_if_match(&headers);
    backend
        .apply(ResourceChange::DeleteGuardrailAttachment {
            id: id.clone(),
            if_match,
        })
        .await?;
    Ok(Json(serde_json::json!({"deleted": true, "id": id})))
}
