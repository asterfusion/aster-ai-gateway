//! File-mode [`AdminWriteBackend`]: rewrite `resources.yaml` in place.
//!
//! The write never interpolates `${VAR}`: the raw YAML tree is loaded,
//! mutated, validated through the same loader the gateway boots with,
//! and atomically renamed over the original. The live snapshot is then
//! replaced so Admin GETs observe the change without an external SIGHUP.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use aisix_core::snapshot::SnapshotHandle;
use aisix_core::AisixSnapshot;
use aisix_etcd::file_source::{read_file, FileConfigProvider};
use aisix_etcd::{build_snapshot, file_source};
use serde_json::Value;
use tokio::sync::Mutex;
use yaml_rust2::Yaml;

use crate::error::AdminError;
use crate::references::{
    format_referrers, name_referrers_of_model, referrers_of_api_key, referrers_of_model,
    referrers_of_provider_key, referrers_of_team,
};
use crate::write_backend::{AdminWriteBackend, AppliedChange, ResourceChange};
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
}

impl FileWriteBackend {
    pub fn new(path: impl Into<PathBuf>, snapshot: SnapshotHandle<AisixSnapshot>) -> Self {
        Self {
            path: path.into(),
            snapshot,
            lock: Mutex::new(()),
            reloader: None,
        }
    }

    pub fn with_reloader(mut self, reloader: FileConfigProvider) -> Self {
        self.reloader = Some(reloader);
        self
    }

    fn read_contents(&self) -> Result<String, AdminError> {
        std::fs::read_to_string(&self.path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::PermissionDenied {
                AdminError::Conflict(format!(
                    "resources file {} is not writable: {e}",
                    self.path.display()
                ))
            } else {
                AdminError::Store(format!(
                    "cannot read resources file {}: {e}",
                    self.path.display()
                ))
            }
        })
    }

    fn current_rejection_keys(&self) -> Vec<String> {
        match read_file(&self.path, 1) {
            Ok(entries) => {
                let (_, stats) = build_snapshot(&file_source::prefixes(), &entries);
                stats.rejections.iter().map(|r| r.key.clone()).collect()
            }
            Err(_) => Vec::new(),
        }
    }

    fn validate_candidate(
        &self,
        tmp: &Path,
        previous_rejections: &[String],
    ) -> Result<(AisixSnapshot, i64), AdminError> {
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
        Ok((snapshot, 1))
    }

    fn apply_snapshot(&self, snapshot: AisixSnapshot) {
        self.snapshot.store(snapshot);
    }

    fn write_temp(&self, contents: &str) -> Result<PathBuf, AdminError> {
        let dir = self.path.parent().unwrap_or_else(|| Path::new("."));
        let tmp = dir.join(format!(
            ".{}.admin-write.tmp",
            self.path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("resources.yaml")
        ));
        write_owner_only(&tmp, contents)?;
        Ok(tmp)
    }

    fn backup(&self) -> Result<(), AdminError> {
        if !self.path.exists() {
            return Ok(());
        }
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let backup = PathBuf::from(format!("{}.bak.{ts}", self.path.display()));
        std::fs::copy(&self.path, &backup).map_err(|e| {
            AdminError::Conflict(format!("cannot write backup {}: {e}", backup.display()))
        })?;
        prune_backups(&self.path);
        Ok(())
    }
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

fn mutate(root: &mut Yaml, change: &ResourceChange) -> Result<(), AdminError> {
    match change {
        ResourceChange::Put {
            kind,
            id,
            value,
            create,
        } => {
            let mut doc = value.clone();
            if let Some(obj) = doc.as_object_mut() {
                obj.insert("id".into(), Value::String(id.clone()));
            }
            let entries = kind_entries_mut(root, kind)?;
            match find_entry_index(entries, id) {
                Some(idx) => {
                    if *create {
                        return Err(AdminError::Conflict(format!(
                            "{kind} id {id} already exists"
                        )));
                    }
                    entries[idx] = json_to_yaml(&doc);
                }
                None => {
                    if !*create {
                        return Err(AdminError::NotFound);
                    }
                    entries.push(json_to_yaml(&doc));
                }
            }
            Ok(())
        }
        ResourceChange::Delete { kind, id } => {
            let entries = kind_entries_mut(root, kind)?;
            let Some(idx) = find_entry_index(entries, id) else {
                return Err(AdminError::NotFound);
            };
            entries.remove(idx);
            Ok(())
        }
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

#[async_trait::async_trait]
impl AdminWriteBackend for FileWriteBackend {
    async fn apply(&self, change: ResourceChange) -> Result<AppliedChange, AdminError> {
        let _guard = self.lock.lock().await;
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
        let revision = match read_file(&self.path, before_revision(&before) + 1) {
            Ok(entries) => {
                let (snap, _) = build_snapshot(&file_source::prefixes(), &entries);
                let rev = snap
                    .models
                    .entries()
                    .first()
                    .map(|e| e.revision)
                    .or_else(|| snap.provider_keys.entries().first().map(|e| e.revision))
                    .or_else(|| snap.apikeys.entries().first().map(|e| e.revision))
                    .or_else(|| snap.teams.entries().first().map(|e| e.revision))
                    .unwrap_or(before_revision(&before) + 1);
                self.apply_snapshot(snap.clone());
                return Ok(AppliedChange {
                    snapshot: snap,
                    revision: rev,
                });
            }
            Err(_) => {
                self.apply_snapshot(new_snapshot.clone());
                before_revision(&before) + 1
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
}

fn kind_missing(snapshot: &AisixSnapshot, kind: &str, id: &str) -> bool {
    match kind {
        "provider_keys" => snapshot.provider_keys.get_by_id(id).is_none(),
        "models" => snapshot.models.get_by_id(id).is_none(),
        "teams" => snapshot.teams.get_by_id(id).is_none(),
        "api_keys" => snapshot.apikeys.get_by_id(id).is_none(),
        "rate_limit_policies" => snapshot.rate_limit_policies.get_by_id(id).is_none(),
        _ => false,
    }
}

fn before_revision(snapshot: &AisixSnapshot) -> i64 {
    snapshot
        .models
        .entries()
        .first()
        .map(|e| e.revision)
        .or_else(|| snapshot.provider_keys.entries().first().map(|e| e.revision))
        .unwrap_or(0)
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
