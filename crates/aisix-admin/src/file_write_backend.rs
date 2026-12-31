//! File-mode [`AdminWriteBackend`]: rewrite `resources.yaml` in place.
//!
//! The write never interpolates `${VAR}`: the raw YAML tree is loaded,
//! mutated, validated through the same loader the gateway boots with,
//! and atomically renamed over the original. The live snapshot is then
//! replaced so Admin GETs observe the change without an external SIGHUP.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use aisix_core::models::guardrail::GuardrailExclusionScope;
use aisix_core::models::GuardrailAttachment;
use aisix_core::models::{validate_guardrail, validate_guardrail_attachment, GuardrailScopeType};
use aisix_core::snapshot::SnapshotHandle;
use aisix_core::{AisixSnapshot, Guardrail};
use aisix_etcd::file_source::{read_file, FileConfigProvider, ENV_PREFIX};
use aisix_etcd::{build_snapshot, file_source};
use aisix_guardrails::{
    validate_guardrail_for_write, GuardrailEmbedderSlot, GuardrailPreflightError,
};
use serde::Serialize;
use serde_json::Value;
use tokio::sync::Mutex;
use yaml_rust2::Yaml;

use crate::error::AdminError;
use crate::guardrails_handlers::{
    normalize_guardrail_put_body, reject_masked_secrets_on_create,
    restore_guardrail_secrets_for_put,
};
use crate::references::{
    format_referrers, name_referrers_of_model, referrers_of_api_key, referrers_of_guardrail,
    referrers_of_model, referrers_of_provider_key, referrers_of_team,
};
use crate::write_backend::{AdminWriteBackend, AppliedChange, ResourceChange};
use crate::write_ops::etag_for;
use crate::yaml_file::{
    emit_raw, entry_id, find_entry_index, json_to_yaml, kind_entries_mut, parse_raw, sha256_hex,
    yaml_to_json_raw,
};

const BACKUP_KEEP: usize = 5;

pub struct FileWriteBackend {
    path: PathBuf,
    snapshot: SnapshotHandle<AisixSnapshot>,
    lock: Mutex<()>,
    reloader: Option<FileConfigProvider>,
    guardrail_embedder: GuardrailEmbedderSlot,
    bedrock_endpoint_url: Option<String>,
}

impl FileWriteBackend {
    pub fn new(path: impl Into<PathBuf>, snapshot: SnapshotHandle<AisixSnapshot>) -> Self {
        Self {
            path: path.into(),
            snapshot,
            lock: Mutex::new(()),
            reloader: None,
            guardrail_embedder: GuardrailEmbedderSlot::none(),
            bedrock_endpoint_url: None,
        }
    }

    pub fn with_reloader(mut self, reloader: FileConfigProvider) -> Self {
        self.reloader = Some(reloader);
        self
    }

    pub fn with_guardrail_embedder(mut self, embedder: GuardrailEmbedderSlot) -> Self {
        self.guardrail_embedder = embedder;
        self
    }

    pub fn with_bedrock_endpoint_url(mut self, url: Option<String>) -> Self {
        self.bedrock_endpoint_url = url;
        self
    }

    fn read_contents(&self) -> Result<String, AdminError> {
        read_contents_at(&self.path)
    }

    fn current_rejection_keys(&self) -> Vec<String> {
        current_rejection_keys_at(&self.path)
    }

    fn validate_candidate(
        &self,
        tmp: &Path,
        previous_rejections: &[String],
    ) -> Result<(AisixSnapshot, i64), AdminError> {
        let (snapshot, _) = validate_candidate_entries(tmp, previous_rejections)?;
        Ok((snapshot, 1))
    }

    fn apply_snapshot(&self, snapshot: AisixSnapshot) {
        self.snapshot.store(snapshot);
    }

    fn write_temp(&self, contents: &str) -> Result<PathBuf, AdminError> {
        write_temp_for(&self.path, contents)
    }

    fn backup(&self) -> Result<(), AdminError> {
        backup_at(&self.path)
    }
}

fn read_contents_at(path: &Path) -> Result<String, AdminError> {
    std::fs::read_to_string(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::PermissionDenied {
            AdminError::Conflict(format!(
                "resources file {} is not writable: {e}",
                path.display()
            ))
        } else {
            AdminError::Store(format!(
                "cannot read resources file {}: {e}",
                path.display()
            ))
        }
    })
}

fn current_rejection_keys_at(path: &Path) -> Vec<String> {
    match read_file(path, 1) {
        Ok(entries) => {
            let (_, stats) = build_snapshot(&file_source::prefixes(), &entries);
            stats.rejections.iter().map(|r| r.key.clone()).collect()
        }
        Err(_) => Vec::new(),
    }
}

fn validate_candidate_entries(
    tmp: &Path,
    previous_rejections: &[String],
) -> Result<(AisixSnapshot, Vec<aisix_etcd::RawEntry>), AdminError> {
    let entries = read_file(tmp, 1).map_err(|e| {
        AdminError::BadRequest(format!("candidate resources file failed to load: {e}"))
    })?;
    let (snapshot, stats) = build_snapshot(&file_source::prefixes(), &entries);
    let new_rejections: Vec<_> = stats
        .rejections
        .iter()
        .filter(|r| !previous_rejections.iter().any(|k| k == &r.key))
        .collect();
    if !new_rejections.is_empty() {
        let detail = new_rejections
            .iter()
            .map(|r| format!("{}: {}", r.key, r.error))
            .collect::<Vec<_>>()
            .join("; ");
        return Err(AdminError::BadRequest(format!(
            "candidate resources file introduced rejected rows: {detail}"
        )));
    }
    Ok((snapshot, entries))
}

fn write_temp_for(path: &Path, contents: &str) -> Result<PathBuf, AdminError> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let tmp = dir.join(format!(
        ".{}.admin-write.tmp",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("resources.yaml")
    ));
    write_owner_only(&tmp, contents)?;
    Ok(tmp)
}

fn backup_at(path: &Path) -> Result<(), AdminError> {
    if !path.exists() {
        return Ok(());
    }
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let backup = PathBuf::from(format!("{}.bak.{ts}", path.display()));
    std::fs::copy(path, &backup).map_err(|e| {
        AdminError::Conflict(format!("cannot write backup {}: {e}", backup.display()))
    })?;
    prune_backups(path);
    Ok(())
}

fn write_owner_only(path: &Path, contents: &str) -> Result<(), AdminError> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| permission_or_store(path, e))?;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(|e| permission_or_store(path, e))?;
        file.write_all(contents.as_bytes())
            .map_err(|e| permission_or_store(path, e))?;
        file.sync_all().map_err(|e| permission_or_store(path, e))?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, contents).map_err(|e| permission_or_store(path, e))
    }
}

fn permission_or_store(path: &Path, e: std::io::Error) -> AdminError {
    if e.kind() == std::io::ErrorKind::PermissionDenied {
        AdminError::Conflict(format!("{} is not writable: {e}", path.display()))
    } else {
        AdminError::Store(format!("writing {}: {e}", path.display()))
    }
}

fn prune_backups(path: &Path) {
    let Some(dir) = path.parent() else { return };
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return;
    };
    let prefix = format!("{name}.bak.");
    let mut backups: Vec<_> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|n| n.starts_with(&prefix))
        })
        .collect();
    backups.sort_by_key(|e| e.file_name());
    while backups.len() > BACKUP_KEEP {
        if let Some(old) = backups.first() {
            let _ = std::fs::remove_file(old.path());
        }
        backups.remove(0);
    }
}

fn check_if_match_value(
    if_match: Option<&str>,
    current: &impl Serialize,
) -> Result<(), AdminError> {
    let Some(got) = if_match else {
        return Ok(());
    };
    let expected = etag_for(current);
    if got == expected || got.trim_matches('"') == expected.trim_matches('"') {
        Ok(())
    } else {
        Err(AdminError::Conflict(
            "If-Match does not match the current resource ETag".into(),
        ))
    }
}

fn raw_kind_entries(root: &Yaml, kind: &str) -> Vec<(String, Value)> {
    let Yaml::Hash(hash) = root else {
        return Vec::new();
    };
    let Some(Yaml::Array(entries)) = hash.get(&Yaml::String(kind.into())) else {
        return Vec::new();
    };
    entries
        .iter()
        .filter_map(|e| Some((entry_id(e)?, yaml_to_json_raw(e))))
        .collect()
}

fn disk_attachments_for_guardrail(root: &Yaml, guardrail_id: &str) -> Vec<String> {
    raw_kind_entries(root, "guardrail_attachments")
        .into_iter()
        .filter_map(|(att_id, doc)| {
            (doc.get("guardrail_id").and_then(Value::as_str) == Some(guardrail_id))
                .then_some(att_id)
        })
        .collect()
}

fn guardrail_name_conflict(
    snapshot: &AisixSnapshot,
    root: &Yaml,
    name: &str,
    self_id: Option<&str>,
) -> bool {
    let in_snapshot = snapshot
        .guardrails
        .entries()
        .into_iter()
        .any(|e| e.value.name == name && self_id != Some(e.id.as_str()));
    if in_snapshot {
        return true;
    }
    raw_kind_entries(root, "guardrails")
        .into_iter()
        .any(|(id, doc)| {
            self_id != Some(id.as_str()) && doc.get("name").and_then(Value::as_str) == Some(name)
        })
}

fn find_interpolated_entry(
    entries: &[aisix_etcd::RawEntry],
    kind: &str,
    id: &str,
) -> Result<Value, AdminError> {
    let key = format!("{ENV_PREFIX}/{kind}/{id}");
    let raw = entries
        .iter()
        .find(|e| e.key == key)
        .ok_or_else(|| AdminError::Store(format!("candidate entry {key} missing after load")))?;
    serde_json::from_slice(&raw.value)
        .map_err(|e| AdminError::BadRequest(format!("invalid {kind} document: {e}")))
}

fn validate_attachment_targets(
    attachment: &GuardrailAttachment,
    snapshot: &AisixSnapshot,
) -> Result<(), AdminError> {
    if snapshot
        .guardrails
        .get_by_id(&attachment.guardrail_id)
        .is_none()
    {
        return Err(AdminError::BadRequest(format!(
            "guardrail_id {:?} does not exist",
            attachment.guardrail_id
        )));
    }
    match attachment.scope_type {
        GuardrailScopeType::Env => {
            if attachment.scope_id.is_some() {
                return Err(AdminError::BadRequest(
                    "scope_id must be omitted or null when scope_type is \"env\"".into(),
                ));
            }
        }
        GuardrailScopeType::Model => {
            let scope_id = require_scope_id(&attachment.scope_id, "model")?;
            if snapshot.models.get_by_id(scope_id).is_none() {
                return Err(AdminError::BadRequest(format!(
                    "scope_id {scope_id:?} references a model that does not exist"
                )));
            }
        }
        GuardrailScopeType::McpServer => {
            let scope_id = require_scope_id(&attachment.scope_id, "mcp_server")?;
            if snapshot.mcp_servers.get_by_id(scope_id).is_none() {
                return Err(AdminError::BadRequest(format!(
                    "scope_id {scope_id:?} references an mcp_server that does not exist"
                )));
            }
        }
        GuardrailScopeType::ApiKey => {
            let scope_id = require_scope_id(&attachment.scope_id, "api_key")?;
            if snapshot.apikeys.get_by_id(scope_id).is_none() {
                return Err(AdminError::BadRequest(format!(
                    "scope_id {scope_id:?} references an api_key that does not exist"
                )));
            }
        }
        GuardrailScopeType::Team => {
            let scope_id = require_scope_id(&attachment.scope_id, "team")?;
            if snapshot.teams.get_by_id(scope_id).is_none() {
                return Err(AdminError::BadRequest(format!(
                    "scope_id {scope_id:?} references a team that does not exist"
                )));
            }
        }
        GuardrailScopeType::PassthroughRoute => {
            let scope_id = require_scope_id(&attachment.scope_id, "passthrough_route")?;
            if snapshot.passthrough_routes.get_by_id(scope_id).is_none() {
                return Err(AdminError::BadRequest(format!(
                    "scope_id {scope_id:?} references a passthrough_route that does not exist"
                )));
            }
        }
    }
    if let Some(ex) = &attachment.exclusion {
        match ex.scope_type {
            GuardrailExclusionScope::ApiKey => {
                let sid = require_scope_id(&ex.scope_id, "exclusion.api_key")?;
                if snapshot.apikeys.get_by_id(sid).is_none() {
                    return Err(AdminError::BadRequest(format!(
                        "exclusion.scope_id {sid:?} references an api_key that does not exist"
                    )));
                }
            }
            GuardrailExclusionScope::Model => {
                let sid = require_scope_id(&ex.scope_id, "exclusion.model")?;
                if snapshot.models.get_by_id(sid).is_none() {
                    return Err(AdminError::BadRequest(format!(
                        "exclusion.scope_id {sid:?} references a model that does not exist"
                    )));
                }
            }
            GuardrailExclusionScope::ModelTag => {}
        }
    }
    Ok(())
}

fn require_scope_id<'a>(scope_id: &'a Option<String>, label: &str) -> Result<&'a str, AdminError> {
    match scope_id.as_deref() {
        Some(s) if !s.is_empty() => Ok(s),
        _ => Err(AdminError::BadRequest(format!(
            "scope_id is required when scope_type is {label:?}"
        ))),
    }
}

fn mutate_put(
    root: &mut Yaml,
    kind: &str,
    id: &str,
    value: &Value,
    create: bool,
) -> Result<(), AdminError> {
    let mut doc = value.clone();
    if let Some(obj) = doc.as_object_mut() {
        obj.insert("id".into(), Value::String(id.to_string()));
    }
    let entries = kind_entries_mut(root, kind)?;
    match find_entry_index(entries, id) {
        Some(idx) => {
            if create {
                return Err(AdminError::Conflict(format!(
                    "{kind} id {id} already exists"
                )));
            }
            entries[idx] = json_to_yaml(&doc);
        }
        None => {
            if !create {
                return Err(AdminError::NotFound);
            }
            entries.push(json_to_yaml(&doc));
        }
    }
    Ok(())
}

fn mutate_delete(root: &mut Yaml, kind: &str, id: &str) -> Result<(), AdminError> {
    let entries = kind_entries_mut(root, kind)?;
    let Some(idx) = find_entry_index(entries, id) else {
        return Err(AdminError::NotFound);
    };
    entries.remove(idx);
    Ok(())
}

fn mutate(root: &mut Yaml, change: &ResourceChange) -> Result<(), AdminError> {
    match change {
        ResourceChange::Put {
            kind,
            id,
            value,
            create,
        } => mutate_put(root, kind, id, value, *create),
        ResourceChange::Delete { kind, id } => mutate_delete(root, kind, id),
        ResourceChange::PutGuardrail { .. }
        | ResourceChange::DeleteGuardrail { .. }
        | ResourceChange::PutGuardrailAttachment { .. }
        | ResourceChange::DeleteGuardrailAttachment { .. } => Err(AdminError::Store(
            "guardrail changes are handled by apply_guardrail_change".into(),
        )),
    }
}

fn check_delete_refs(snapshot: &AisixSnapshot, kind: &str, id: &str) -> Result<(), AdminError> {
    let referrers = match kind {
        "provider_keys" => referrers_of_provider_key(snapshot, id),
        "models" => {
            let name = snapshot
                .models
                .get_by_id(id)
                .map(|e| e.value.display_name.clone())
                .unwrap_or_default();
            referrers_of_model(snapshot, id, &name)
        }
        "teams" => referrers_of_team(snapshot, id),
        "api_keys" => referrers_of_api_key(snapshot, id),
        "guardrails" => referrers_of_guardrail(snapshot, id),
        _ => Vec::new(),
    };
    if referrers.is_empty() {
        Ok(())
    } else {
        Err(AdminError::Conflict(format_referrers(kind, id, &referrers)))
    }
}

fn check_model_rename(before: &AisixSnapshot, id: &str, new_name: &str) -> Result<(), AdminError> {
    let Some(existing) = before.models.get_by_id(id) else {
        return Ok(());
    };
    if existing.value.display_name == new_name {
        return Ok(());
    }
    let referrers = name_referrers_of_model(before, &existing.value.display_name);
    if referrers.is_empty() {
        Ok(())
    } else {
        Err(AdminError::Conflict(format!(
            "model {id} display_name cannot change from {:?} to {new_name:?} while referenced by name: {}",
            existing.value.display_name,
            format_referrers("models", id, &referrers)
        )))
    }
}

fn commit_and_publish(
    path: &Path,
    tmp: &Path,
    original_hash: &str,
    before: &AisixSnapshot,
    new_snapshot: AisixSnapshot,
    snapshot_handle: &SnapshotHandle<AisixSnapshot>,
    reloader: Option<&FileConfigProvider>,
) -> Result<AppliedChange, AdminError> {
    let current = read_contents_at(path)?;
    if sha256_hex(current.as_bytes()) != original_hash {
        let _ = std::fs::remove_file(tmp);
        return Err(AdminError::Conflict(
            "resources file was modified concurrently; re-read and retry".into(),
        ));
    }

    backup_at(path)?;
    std::fs::rename(tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(tmp);
        permission_or_store(path, e)
    })?;

    if let Some(reloader) = reloader {
        reloader.request_reload();
    }
    let next_rev = before_revision(before) + 1;
    let revision = match read_file(path, next_rev) {
        Ok(entries) => {
            let (snap, _) = build_snapshot(&file_source::prefixes(), &entries);
            let rev = snapshot_revision(&snap).unwrap_or(next_rev);
            snapshot_handle.store(snap.clone());
            return Ok(AppliedChange {
                snapshot: snap,
                revision: rev,
            });
        }
        Err(_) => {
            snapshot_handle.store(new_snapshot.clone());
            next_rev
        }
    };
    Ok(AppliedChange {
        snapshot: new_snapshot,
        revision,
    })
}

#[allow(clippy::too_many_arguments)]
fn apply_guardrail_change(
    path: &Path,
    snapshot_handle: &SnapshotHandle<AisixSnapshot>,
    reloader: Option<&FileConfigProvider>,
    guardrail_embedder: &GuardrailEmbedderSlot,
    bedrock_endpoint_url: Option<&str>,
    change: ResourceChange,
) -> Result<AppliedChange, AdminError> {
    let original = read_contents_at(path)?;
    let original_hash = sha256_hex(original.as_bytes());
    let previous_rejections = current_rejection_keys_at(path);
    let before = snapshot_handle.load();
    let mut root = parse_raw(&original)?;

    match change {
        ResourceChange::PutGuardrail {
            id,
            mut value,
            create,
            if_match,
        } => {
            if create {
                if before.guardrails.get_by_id(&id).is_some()
                    || raw_kind_entries(&root, "guardrails")
                        .iter()
                        .any(|(eid, _)| eid == &id)
                {
                    return Err(AdminError::Conflict(format!(
                        "guardrails id {id} already exists"
                    )));
                }
                let snap_refs = referrers_of_guardrail(&before, &id);
                let disk_refs = disk_attachments_for_guardrail(&root, &id);
                if !snap_refs.is_empty() || !disk_refs.is_empty() {
                    return Err(AdminError::Conflict(format!(
                        "guardrails id {id} is already referenced by existing guardrail_attachments"
                    )));
                }
                reject_masked_secrets_on_create(&value)?;
            } else {
                let current = before
                    .guardrails
                    .get_by_id(&id)
                    .ok_or(AdminError::NotFound)?;
                check_if_match_value(if_match.as_deref(), &current.value)?;
                let current_disk_doc = raw_kind_entries(&root, "guardrails")
                    .into_iter()
                    .find(|(eid, _)| eid == &id)
                    .map(|(_, doc)| doc)
                    .ok_or(AdminError::NotFound)?;
                normalize_guardrail_put_body(&mut value);
                if let Some(obj) = value.as_object_mut() {
                    if !obj.contains_key("created_at") {
                        if let Some(ts) = current_disk_doc
                            .get("created_at")
                            .and_then(Value::as_str)
                            .or(current.value.created_at.as_deref())
                        {
                            obj.insert("created_at".into(), Value::String(ts.to_string()));
                        }
                    }
                }
                restore_guardrail_secrets_for_put(&mut value, &current_disk_doc)?;
            }

            validate_guardrail(&value).map_err(|e| AdminError::Schema(e.to_string()))?;
            let pre_parsed: Guardrail = serde_json::from_value(value.clone())
                .map_err(|e| AdminError::BadRequest(format!("invalid guardrail: {e}")))?;
            let name_unchanged = !create
                && before
                    .guardrails
                    .get_by_id(&id)
                    .is_some_and(|e| e.value.name == pre_parsed.name);
            if (create || !name_unchanged)
                && guardrail_name_conflict(&before, &root, &pre_parsed.name, Some(&id))
            {
                return Err(AdminError::Conflict(format!(
                    "guardrails name {:?} already exists",
                    pre_parsed.name
                )));
            }

            mutate_put(&mut root, "guardrails", &id, &value, create)?;
            let emitted = emit_raw(&root)?;
            let tmp = write_temp_for(path, &emitted)?;

            let validated = (|| -> Result<AisixSnapshot, AdminError> {
                let (new_snapshot, entries) =
                    validate_candidate_entries(&tmp, &previous_rejections)?;
                let interp_doc = find_interpolated_entry(&entries, "guardrails", &id)?;
                validate_guardrail(&interp_doc).map_err(|e| AdminError::Schema(e.to_string()))?;
                let interp_guardrail: Guardrail = serde_json::from_value(interp_doc)
                    .map_err(|e| AdminError::BadRequest(format!("invalid guardrail: {e}")))?;
                let interp_name_unchanged = !create
                    && before
                        .guardrails
                        .get_by_id(&id)
                        .is_some_and(|e| e.value.name == interp_guardrail.name);
                if (create || !interp_name_unchanged)
                    && new_snapshot
                        .guardrails
                        .entries()
                        .into_iter()
                        .any(|e| e.id != id && e.value.name == interp_guardrail.name)
                {
                    return Err(AdminError::Conflict(format!(
                        "guardrails name {:?} already exists",
                        interp_guardrail.name
                    )));
                }
                validate_guardrail_for_write(
                    &interp_guardrail,
                    &new_snapshot,
                    bedrock_endpoint_url,
                    guardrail_embedder,
                )
                .map_err(|e| match e {
                    GuardrailPreflightError::Invalid(msg) => AdminError::BadRequest(msg),
                    GuardrailPreflightError::Unavailable(msg) => AdminError::Store(msg),
                })?;
                Ok(new_snapshot)
            })();
            let new_snapshot = match validated {
                Ok(snap) => snap,
                Err(err) => {
                    let _ = std::fs::remove_file(&tmp);
                    return Err(err);
                }
            };
            commit_and_publish(
                path,
                &tmp,
                &original_hash,
                &before,
                new_snapshot,
                snapshot_handle,
                reloader,
            )
        }
        ResourceChange::DeleteGuardrail { id, if_match } => {
            let current = before
                .guardrails
                .get_by_id(&id)
                .ok_or(AdminError::NotFound)?;
            check_if_match_value(if_match.as_deref(), &current.value)?;
            check_delete_refs(&before, "guardrails", &id)?;
            let disk_refs = disk_attachments_for_guardrail(&root, &id);
            if !disk_refs.is_empty() {
                return Err(AdminError::Conflict(format!(
                    "cannot delete guardrails/{id}: still referenced by guardrail_attachments/{}",
                    disk_refs.join(", ")
                )));
            }
            mutate_delete(&mut root, "guardrails", &id)?;
            let emitted = emit_raw(&root)?;
            let tmp = write_temp_for(path, &emitted)?;
            let validated = validate_candidate_entries(&tmp, &previous_rejections);
            let (new_snapshot, _) = match validated {
                Ok(res) => res,
                Err(err) => {
                    let _ = std::fs::remove_file(&tmp);
                    return Err(err);
                }
            };
            commit_and_publish(
                path,
                &tmp,
                &original_hash,
                &before,
                new_snapshot,
                snapshot_handle,
                reloader,
            )
        }
        ResourceChange::PutGuardrailAttachment {
            id,
            mut value,
            create,
            if_match,
        } => {
            if create {
                if before.guardrail_attachments.get_by_id(&id).is_some()
                    || raw_kind_entries(&root, "guardrail_attachments")
                        .iter()
                        .any(|(eid, _)| eid == &id)
                {
                    return Err(AdminError::Conflict(format!(
                        "guardrail_attachments id {id} already exists"
                    )));
                }
            } else {
                let current = before
                    .guardrail_attachments
                    .get_by_id(&id)
                    .ok_or(AdminError::NotFound)?;
                check_if_match_value(if_match.as_deref(), &current.value)?;
                if let Some(obj) = value.as_object_mut() {
                    obj.shift_remove("id");
                }
            }

            validate_guardrail_attachment(&value).map_err(|e| AdminError::Schema(e.to_string()))?;
            let _: GuardrailAttachment = serde_json::from_value(value.clone()).map_err(|e| {
                AdminError::BadRequest(format!("invalid guardrail_attachment: {e}"))
            })?;

            mutate_put(&mut root, "guardrail_attachments", &id, &value, create)?;
            let emitted = emit_raw(&root)?;
            let tmp = write_temp_for(path, &emitted)?;

            let validated = (|| -> Result<AisixSnapshot, AdminError> {
                let (new_snapshot, entries) =
                    validate_candidate_entries(&tmp, &previous_rejections)?;
                let interp_doc = find_interpolated_entry(&entries, "guardrail_attachments", &id)?;
                validate_guardrail_attachment(&interp_doc)
                    .map_err(|e| AdminError::Schema(e.to_string()))?;
                let interp_attachment: GuardrailAttachment = serde_json::from_value(interp_doc)
                    .map_err(|e| {
                        AdminError::BadRequest(format!("invalid guardrail_attachment: {e}"))
                    })?;
                validate_attachment_targets(&interp_attachment, &new_snapshot)?;
                Ok(new_snapshot)
            })();
            let new_snapshot = match validated {
                Ok(snap) => snap,
                Err(err) => {
                    let _ = std::fs::remove_file(&tmp);
                    return Err(err);
                }
            };
            commit_and_publish(
                path,
                &tmp,
                &original_hash,
                &before,
                new_snapshot,
                snapshot_handle,
                reloader,
            )
        }
        ResourceChange::DeleteGuardrailAttachment { id, if_match } => {
            let current = before
                .guardrail_attachments
                .get_by_id(&id)
                .ok_or(AdminError::NotFound)?;
            check_if_match_value(if_match.as_deref(), &current.value)?;
            mutate_delete(&mut root, "guardrail_attachments", &id)?;
            let emitted = emit_raw(&root)?;
            let tmp = write_temp_for(path, &emitted)?;
            let validated = validate_candidate_entries(&tmp, &previous_rejections);
            let (new_snapshot, _) = match validated {
                Ok(res) => res,
                Err(err) => {
                    let _ = std::fs::remove_file(&tmp);
                    return Err(err);
                }
            };
            commit_and_publish(
                path,
                &tmp,
                &original_hash,
                &before,
                new_snapshot,
                snapshot_handle,
                reloader,
            )
        }
        ResourceChange::Put { .. } | ResourceChange::Delete { .. } => {
            Err(AdminError::Store("unexpected non-guardrail change".into()))
        }
    }
}

#[async_trait::async_trait]
impl AdminWriteBackend for FileWriteBackend {
    async fn apply(&self, change: ResourceChange) -> Result<AppliedChange, AdminError> {
        let _guard = self.lock.lock().await;
        if matches!(
            change,
            ResourceChange::PutGuardrail { .. }
                | ResourceChange::DeleteGuardrail { .. }
                | ResourceChange::PutGuardrailAttachment { .. }
                | ResourceChange::DeleteGuardrailAttachment { .. }
        ) {
            let path = self.path.clone();
            let snapshot = self.snapshot.clone();
            let reloader = self.reloader.clone();
            let embedder = self.guardrail_embedder.clone();
            let bedrock_endpoint_url = self.bedrock_endpoint_url.clone();
            return tokio::task::spawn_blocking(move || {
                apply_guardrail_change(
                    &path,
                    &snapshot,
                    reloader.as_ref(),
                    &embedder,
                    bedrock_endpoint_url.as_deref(),
                    change,
                )
            })
            .await
            .map_err(|e| AdminError::Store(format!("guardrail write task failed: {e}")))?;
        }

        let original = self.read_contents()?;
        let original_hash = sha256_hex(original.as_bytes());
        let previous_rejections = self.current_rejection_keys();
        let before = self.snapshot.load();

        if let ResourceChange::Delete { kind, id } = &change {
            // Check against the live snapshot *before* removal so the
            // deleted row is still present for name lookup.
            if kind_missing(&before, kind, id) {
                return Err(AdminError::NotFound);
            }
            check_delete_refs(&before, kind, id)?;
        }
        if let ResourceChange::Put {
            kind,
            id,
            value,
            create: false,
        } = &change
        {
            if *kind == "models" {
                if let Some(name) = value.get("display_name").and_then(Value::as_str) {
                    check_model_rename(&before, id, name)?;
                }
            }
        }

        let mut root = parse_raw(&original)?;
        mutate(&mut root, &change)?;
        let emitted = emit_raw(&root)?;

        let tmp = self.write_temp(&emitted)?;
        let validated = self.validate_candidate(&tmp, &previous_rejections);
        if validated.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        let (new_snapshot, _) = validated?;

        let current = self.read_contents()?;
        if sha256_hex(current.as_bytes()) != original_hash {
            let _ = std::fs::remove_file(&tmp);
            return Err(AdminError::Conflict(
                "resources file was modified concurrently; re-read and retry".into(),
            ));
        }

        self.backup()?;
        std::fs::rename(&tmp, &self.path).map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            permission_or_store(&self.path, e)
        })?;

        if let Some(reloader) = &self.reloader {
            reloader.request_reload();
        }
        // Apply immediately so Admin GETs do not wait on the supervisor
        // cycle; the reloader (when wired) keeps last_read in sync.
        let next_rev = before_revision(&before) + 1;
        let revision = match read_file(&self.path, next_rev) {
            Ok(entries) => {
                let (snap, _) = build_snapshot(&file_source::prefixes(), &entries);
                let rev = snapshot_revision(&snap).unwrap_or(next_rev);
                self.apply_snapshot(snap.clone());
                return Ok(AppliedChange {
                    snapshot: snap,
                    revision: rev,
                });
            }
            Err(_) => {
                self.apply_snapshot(new_snapshot.clone());
                next_rev
            }
        };
        Ok(AppliedChange {
            snapshot: new_snapshot,
            revision,
        })
    }

    fn raw_provider_api_key(&self, id: &str) -> Option<String> {
        let contents = std::fs::read_to_string(&self.path).ok()?;
        let root = parse_raw(&contents).ok()?;
        let Yaml::Hash(hash) = root else { return None };
        let Yaml::Array(entries) = hash.get(&Yaml::String("provider_keys".into()))? else {
            return None;
        };
        for entry in entries {
            if entry_id(entry).as_deref() == Some(id) {
                let doc = yaml_to_json_raw(entry);
                return doc
                    .get("api_key")
                    .and_then(Value::as_str)
                    .map(str::to_string);
            }
        }
        None
    }

    fn raw_guardrails_map(&self) -> Option<HashMap<String, Value>> {
        let contents = std::fs::read_to_string(&self.path).ok()?;
        let root = parse_raw(&contents).ok()?;
        Some(raw_kind_entries(&root, "guardrails").into_iter().collect())
    }
}

fn kind_missing(snapshot: &AisixSnapshot, kind: &str, id: &str) -> bool {
    match kind {
        "provider_keys" => snapshot.provider_keys.get_by_id(id).is_none(),
        "models" => snapshot.models.get_by_id(id).is_none(),
        "teams" => snapshot.teams.get_by_id(id).is_none(),
        "api_keys" => snapshot.apikeys.get_by_id(id).is_none(),
        "rate_limit_policies" => snapshot.rate_limit_policies.get_by_id(id).is_none(),
        "guardrails" => snapshot.guardrails.get_by_id(id).is_none(),
        "guardrail_attachments" => snapshot.guardrail_attachments.get_by_id(id).is_none(),
        _ => false,
    }
}

fn snapshot_revision(snapshot: &AisixSnapshot) -> Option<i64> {
    snapshot
        .models
        .entries()
        .first()
        .map(|e| e.revision)
        .or_else(|| snapshot.provider_keys.entries().first().map(|e| e.revision))
        .or_else(|| snapshot.apikeys.entries().first().map(|e| e.revision))
        .or_else(|| snapshot.teams.entries().first().map(|e| e.revision))
        .or_else(|| snapshot.guardrails.entries().first().map(|e| e.revision))
        .or_else(|| {
            snapshot
                .guardrail_attachments
                .entries()
                .first()
                .map(|e| e.revision)
        })
}

fn before_revision(snapshot: &AisixSnapshot) -> i64 {
    snapshot_revision(snapshot).unwrap_or(0)
}

/// Shared constructor used by `aisix-server` and tests.
pub fn file_write_backend(
    path: impl Into<PathBuf>,
    snapshot: SnapshotHandle<AisixSnapshot>,
    reloader: Option<FileConfigProvider>,
) -> Arc<FileWriteBackend> {
    let mut backend = FileWriteBackend::new(path, snapshot);
    if let Some(reloader) = reloader {
        backend = backend.with_reloader(reloader);
    }
    Arc::new(backend)
}
