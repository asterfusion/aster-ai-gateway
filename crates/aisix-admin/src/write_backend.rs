//! Write-side counterpart to the read-only [`crate::ConfigStore`].
//!
//! Handlers validate a request, then ask the backend to apply one
//! resource change. The only production implementation in this phase is
//! [`crate::file_write_backend::FileWriteBackend`].

use std::collections::HashMap;

use aisix_core::AisixSnapshot;
use serde_json::Value;

use crate::error::AdminError;

/// One create/replace or delete against a single resource kind.
#[derive(Debug, Clone)]
pub enum ResourceChange {
    Put {
        kind: &'static str,
        id: String,
        value: Value,
        create: bool,
    },
    Delete {
        kind: &'static str,
        id: String,
    },
    PutGuardrail {
        id: String,
        value: Value,
        create: bool,
        if_match: Option<String>,
    },
    DeleteGuardrail {
        id: String,
        if_match: Option<String>,
    },
    PutGuardrailAttachment {
        id: String,
        value: Value,
        create: bool,
        if_match: Option<String>,
    },
    DeleteGuardrailAttachment {
        id: String,
        if_match: Option<String>,
    },
}

/// Result of a successful write: the live snapshot after the change
/// took effect, plus the file-load generation stamped on every entry.
#[derive(Debug, Clone)]
pub struct AppliedChange {
    pub snapshot: AisixSnapshot,
    pub revision: i64,
}

/// Serialized read-modify-validate-write of the configuration source.
#[async_trait::async_trait]
pub trait AdminWriteBackend: Send + Sync + 'static {
    async fn apply(&self, change: ResourceChange) -> Result<AppliedChange, AdminError>;

    /// Uninterpolated `api_key` of a provider key, when the source still
    /// holds the on-disk form (`${VAR}` or a literal secret).
    fn raw_provider_api_key(&self, _id: &str) -> Option<String> {
        None
    }

    /// Uninterpolated on-disk guardrail documents keyed by id, read in one pass.
    fn raw_guardrails_map(&self) -> Option<HashMap<String, Value>> {
        None
    }

    /// Uninterpolated on-disk guardrail document for one id.
    fn raw_guardrail(&self, id: &str) -> Option<Value> {
        self.raw_guardrails_map()?.remove(id)
    }
}

/// Writes are not available: etcd-backed standalone mode, or a test
/// store with no file backend.
pub struct UnsupportedWriteBackend {
    pub reason: &'static str,
}

#[async_trait::async_trait]
impl AdminWriteBackend for UnsupportedWriteBackend {
    async fn apply(&self, _change: ResourceChange) -> Result<AppliedChange, AdminError> {
        Err(AdminError::Conflict(self.reason.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn unsupported_backend_rejects_writes_and_has_no_raw_secret() {
        let backend = UnsupportedWriteBackend {
            reason: "etcd mode",
        };
        let err = backend
            .apply(ResourceChange::Delete {
                kind: "models",
                id: "m".into(),
            })
            .await
            .unwrap_err();
        assert!(matches!(err, AdminError::Conflict(_)));
        assert!(backend.raw_provider_api_key("pk").is_none());
        assert!(backend.raw_guardrails_map().is_none());
        assert!(backend.raw_guardrail("g").is_none());
    }
}
