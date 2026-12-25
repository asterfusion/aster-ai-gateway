//! Shared helpers for Admin API write handlers.

use aisix_core::resource::ResourceEntry;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Serialize;
use serde_json::Value;
use uuid::Uuid;

use crate::error::AdminError;
use crate::state::AdminState;
use crate::write_backend::{AdminWriteBackend, ResourceChange};
use crate::yaml_file::sha256_hex;

pub const MASKED_SECRET: &str = "***";

pub fn write_backend(state: &AdminState) -> Result<&dyn AdminWriteBackend, AdminError> {
    state.write_backend.as_deref().ok_or_else(|| {
        AdminError::Conflict(
            "admin writes are only supported in standalone file mode; this deployment loads resources from etcd"
                .into(),
        )
    })
}

pub fn parse_body(bytes: &[u8]) -> Result<Value, AdminError> {
    serde_json::from_slice(bytes).map_err(|e| AdminError::BadRequest(format!("invalid JSON: {e}")))
}

pub fn canonical_uuid(id: &str) -> Result<String, AdminError> {
    let parsed = Uuid::parse_str(id)
        .map_err(|_| AdminError::BadRequest(format!("id {id:?} must be a UUID")))?;
    let canonical = parsed.hyphenated().to_string();
    if canonical != id {
        return Err(AdminError::BadRequest(
            "id must be a lowercase hyphenated UUID".into(),
        ));
    }
    Ok(canonical)
}

pub fn new_id() -> String {
    Uuid::new_v4().hyphenated().to_string()
}

pub fn take_request_id(body: &mut Value) -> Result<String, AdminError> {
    match body.as_object_mut().and_then(|o| o.remove("id")) {
        Some(Value::String(id)) => canonical_uuid(&id),
        Some(_) => Err(AdminError::BadRequest(
            "id must be a lowercase hyphenated UUID".into(),
        )),
        None => Ok(new_id()),
    }
}

pub fn etag_for(value: &impl Serialize) -> String {
    let bytes = serde_json::to_vec(value).unwrap_or_default();
    format!("\"{}\"", sha256_hex(&bytes))
}

pub fn check_if_match(headers: &HeaderMap, current: &impl Serialize) -> Result<(), AdminError> {
    let Some(raw) = headers.get(axum::http::header::IF_MATCH) else {
        return Ok(());
    };
    let expected = etag_for(current);
    let got = raw.to_str().unwrap_or("");
    if got == expected || got.trim_matches('"') == expected.trim_matches('"') {
        Ok(())
    } else {
        Err(AdminError::Conflict(
            "If-Match does not match the current resource ETag".into(),
        ))
    }
}

pub fn created_response<T: Serialize>(location: String, body: T) -> Response {
    let mut response = (StatusCode::CREATED, Json(body)).into_response();
    if let Ok(value) = HeaderValue::from_str(&location) {
        response
            .headers_mut()
            .insert(axum::http::header::LOCATION, value);
    }
    response
}

pub fn with_etag<T: Serialize>(entry: &ResourceEntry<T>) -> Response {
    let etag = etag_for(&entry.value);
    json_with_etag(entry, etag)
}

pub fn json_with_etag<T: Serialize>(body: T, etag: String) -> Response {
    let mut response = Json(body).into_response();
    if let Ok(value) = HeaderValue::from_str(&etag) {
        response
            .headers_mut()
            .insert(axum::http::header::ETAG, value);
    }
    response
}

pub async fn apply_put(
    state: &AdminState,
    kind: &'static str,
    id: String,
    value: Value,
    create: bool,
) -> Result<crate::write_backend::AppliedChange, AdminError> {
    write_backend(state)?
        .apply(ResourceChange::Put {
            kind,
            id,
            value,
            create,
        })
        .await
}

pub async fn apply_delete(
    state: &AdminState,
    kind: &'static str,
    id: String,
) -> Result<crate::write_backend::AppliedChange, AdminError> {
    write_backend(state)?
        .apply(ResourceChange::Delete { kind, id })
        .await
}

pub fn generate_plaintext_key() -> String {
    use base64::Engine;
    use rand::RngCore;
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
    format!("sk-{encoded}")
}

pub fn mask_secret(value: &str) -> String {
    if crate::yaml_file::is_env_ref(value) {
        value.to_string()
    } else {
        MASKED_SECRET.to_string()
    }
}
