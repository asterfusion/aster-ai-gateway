//! Referential-integrity checks for Admin API writes.
//!
//! Deletes never cascade: a still-referenced resource returns 409 with
//! the referencing rows listed. Creates/updates that name a missing
//! target return 400.

use aisix_core::models::guardrail::GuardrailExclusionScope;
use aisix_core::models::GuardrailScopeType;
use aisix_core::wildcard::wildcard_matches;
use aisix_core::AisixSnapshot;
use serde_json::Value;

/// One inbound reference: who holds it, and through which field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Referrer {
    pub kind: &'static str,
    pub id: String,
    pub name: String,
    pub field: String,
}

impl Referrer {
    fn label(&self) -> String {
        if self.name.is_empty() {
            format!("{} {}", self.kind, self.id)
        } else {
            format!("{} {} ({})", self.kind, self.id, self.name)
        }
    }
}

pub fn format_referrers(kind: &str, id: &str, referrers: &[Referrer]) -> String {
    let listed = referrers
        .iter()
        .map(|r| format!("{} `{}`", r.label(), r.field))
        .collect::<Vec<_>>()
        .join(", ");
    format!("{kind} {id} is still referenced by {listed}")
}

fn to_value<T: serde::Serialize>(value: &T) -> Value {
    serde_json::to_value(value).unwrap_or(Value::Null)
}

fn push(
    out: &mut Vec<Referrer>,
    kind: &'static str,
    id: &str,
    name: &str,
    field: impl Into<String>,
) {
    out.push(Referrer {
        kind,
        id: id.to_string(),
        name: name.to_string(),
        field: field.into(),
    });
}

fn str_field<'a>(doc: &'a Value, path: &[&str]) -> Option<&'a str> {
    let mut cur = doc;
    for key in path {
        cur = cur.get(*key)?;
    }
    cur.as_str()
}

fn name_or_id_ref(doc: &Value, id_field: &str, name_field: &str) -> Option<(bool, String)> {
    if let Some(id) = doc.get(id_field).and_then(Value::as_str) {
        if !id.is_empty() {
            return Some((true, id.to_string()));
        }
    }
    doc.get(name_field)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(|s| (false, s.to_string()))
}

fn model_name_by_id(snapshot: &AisixSnapshot, id: &str) -> Option<String> {
    snapshot
        .models
        .get_by_id(id)
        .map(|e| e.value.display_name.clone())
}

fn model_id_by_name(snapshot: &AisixSnapshot, name: &str) -> Option<String> {
    snapshot.models.get_by_name(name).map(|e| e.id.clone())
}

/// Whether a model target (`model_id` preferred, else `model` name)
/// resolves in `snapshot`.
pub fn model_target_exists(snapshot: &AisixSnapshot, id: Option<&str>, name: Option<&str>) -> bool {
    if let Some(id) = id.filter(|s| !s.is_empty()) {
        return snapshot.models.get_by_id(id).is_some();
    }
    if let Some(name) = name.filter(|s| !s.is_empty()) {
        return snapshot.models.get_by_name(name).is_some();
    }
    true
}

pub fn provider_key_exists(snapshot: &AisixSnapshot, id: &str) -> bool {
    snapshot.provider_keys.get_by_id(id).is_some()
}

pub fn team_exists(snapshot: &AisixSnapshot, id: &str) -> bool {
    snapshot.teams.get_by_id(id).is_some()
}

pub fn api_key_exists(snapshot: &AisixSnapshot, id: &str) -> bool {
    snapshot.apikeys.get_by_id(id).is_some()
}

/// Missing outbound references on a model document (create/update → 400).
pub fn missing_model_targets(snapshot: &AisixSnapshot, model: &Value) -> Vec<String> {
    let mut missing = Vec::new();
    if let Some(pk) = model.get("provider_key_id").and_then(Value::as_str) {
        if !pk.is_empty() && !provider_key_exists(snapshot, pk) {
            missing.push(format!(
                "provider_key_id references provider key {pk:?}, which does not exist"
            ));
        }
    }
    if let Some(pk) = str_field(model, &["semantic", "classifier", "provider_key_id"]) {
        if !provider_key_exists(snapshot, pk) {
            missing.push(format!(
                "semantic.classifier.provider_key_id references provider key {pk:?}, which does not exist"
            ));
        }
    }

    let check_target = |missing: &mut Vec<String>, field: &str, node: &Value| {
        let id = node
            .get("model_id")
            .or_else(|| node.get("target_id"))
            .and_then(Value::as_str);
        let name = node
            .get("model")
            .or_else(|| node.get("target"))
            .and_then(Value::as_str);
        if !model_target_exists(snapshot, id, name) {
            missing.push(format!("{field} references a model that does not exist"));
        }
    };

    if let Some(targets) = model.pointer("/routing/targets").and_then(Value::as_array) {
        for (i, t) in targets.iter().enumerate() {
            check_target(&mut missing, &format!("routing.targets[{i}]"), t);
        }
    }
    if let Some(panel) = model.pointer("/ensemble/panel").and_then(Value::as_array) {
        for (i, t) in panel.iter().enumerate() {
            check_target(&mut missing, &format!("ensemble.panel[{i}]"), t);
        }
    }
    if let Some(judge) = model.pointer("/ensemble/judge") {
        check_target(&mut missing, "ensemble.judge", judge);
    }
    if let Some(routes) = model.pointer("/semantic/routes").and_then(Value::as_array) {
        for (i, t) in routes.iter().enumerate() {
            check_target(&mut missing, &format!("semantic.routes[{i}]"), t);
        }
    }
    if model.get("semantic").is_some() {
        let id = str_field(model, &["semantic", "default_id"]);
        let name = str_field(model, &["semantic", "default"]);
        if (id.is_some() || name.is_some()) && !model_target_exists(snapshot, id, name) {
            missing.push("semantic.default references a model that does not exist".into());
        }
        let id = str_field(model, &["semantic", "embedding_model_id"]);
        let name = str_field(model, &["semantic", "embedding_model"]);
        if (id.is_some() || name.is_some()) && !model_target_exists(snapshot, id, name) {
            missing.push("semantic.embedding_model references a model that does not exist".into());
        }
        if let Some(id) = str_field(model, &["semantic", "on_embedding_failure", "target_id"]) {
            if !model_target_exists(snapshot, Some(id), None) {
                missing.push(
                    "semantic.on_embedding_failure.target_id references a model that does not exist"
                        .into(),
                );
            }
        }
        if let Some(id) = str_field(model, &["semantic", "classifier", "model_id"]) {
            if !model_target_exists(snapshot, Some(id), None) {
                missing.push(
                    "semantic.classifier.model_id references a model that does not exist".into(),
                );
            }
        }
        if let Some(id) = str_field(
            model,
            &["semantic", "classifier", "on_failure", "target_id"],
        ) {
            if !model_target_exists(snapshot, Some(id), None) {
                missing.push(
                    "semantic.classifier.on_failure.target_id references a model that does not exist"
                        .into(),
                );
            }
        }
    }
    missing
}

fn condition_leaves<'a>(nodes: &'a Value, out: &mut Vec<&'a Value>) {
    for node in nodes.as_array().into_iter().flatten() {
        if node.get("children").is_some() {
            condition_leaves(&node["children"], out);
        } else {
            out.push(node);
        }
    }
}

fn policy_refs_id(policy: &Value, dimension: &str, id: &str) -> Option<String> {
    if policy.get("scope").and_then(Value::as_str) == Some(dimension)
        && policy.get("scope_ref").and_then(Value::as_str) == Some(id)
    {
        return Some("scope_ref".into());
    }
    if let Some(conditions) = policy.get("conditions") {
        let mut leaves = Vec::new();
        condition_leaves(conditions, &mut leaves);
        for leaf in leaves {
            if leaf.get("dimension").and_then(Value::as_str) == Some(dimension) {
                match leaf.get("value") {
                    Some(Value::String(v)) if v == id => return Some("conditions".into()),
                    Some(Value::Array(items)) if items.iter().any(|v| v.as_str() == Some(id)) => {
                        return Some("conditions".into())
                    }
                    _ => {}
                }
            }
        }
    }
    None
}

fn budget_refs(budget: &aisix_core::models::Budget, scope: &str, id: &str) -> Option<String> {
    let doc = to_value(budget);
    if doc.get("scope").and_then(Value::as_str) == Some(scope)
        && doc.get("scope_ref").and_then(Value::as_str) == Some(id)
    {
        return Some("scope_ref".into());
    }
    if let Some(conditions) = doc
        .pointer("/conditional/conditions")
        .and_then(Value::as_array)
    {
        for cond in conditions {
            let dim = cond.get("dimension").and_then(Value::as_str).unwrap_or("");
            if dim == scope && cond.get("value").and_then(Value::as_str) == Some(id) {
                return Some("conditional.conditions".into());
            }
        }
    }
    None
}

pub fn referrers_of_provider_key(snapshot: &AisixSnapshot, id: &str) -> Vec<Referrer> {
    let mut out = Vec::new();
    for entry in snapshot.models.entries() {
        let doc = to_value(&entry.value);
        if doc.get("provider_key_id").and_then(Value::as_str) == Some(id) {
            push(
                &mut out,
                "models",
                &entry.id,
                &entry.value.display_name,
                "provider_key_id",
            );
        }
        if str_field(&doc, &["semantic", "classifier", "provider_key_id"]) == Some(id) {
            push(
                &mut out,
                "models",
                &entry.id,
                &entry.value.display_name,
                "semantic.classifier.provider_key_id",
            );
        }
    }
    for entry in snapshot.passthrough_routes.entries() {
        if entry.value.provider_key_id.as_deref() == Some(id) {
            push(
                &mut out,
                "passthrough_routes",
                &entry.id,
                &entry.value.name,
                "provider_key_id",
            );
        }
    }
    for entry in snapshot.budgets.entries() {
        if let Some(field) = budget_refs(&entry.value, "provider_key", id) {
            push(&mut out, "budgets", &entry.id, "", field);
        }
    }
    out
}

fn model_target_hits(node: &Value, model_id: &str, model_name: &str) -> bool {
    match name_or_id_ref(node, "model_id", "model")
        .or_else(|| name_or_id_ref(node, "target_id", "target"))
    {
        Some((true, id)) => id == model_id,
        Some((false, name)) => name == model_name,
        None => false,
    }
}

pub fn referrers_of_model(snapshot: &AisixSnapshot, id: &str, display_name: &str) -> Vec<Referrer> {
    let mut out = Vec::new();
    for entry in snapshot.models.entries() {
        if entry.id == id {
            continue;
        }
        let doc = to_value(&entry.value);
        if let Some(targets) = doc.pointer("/routing/targets").and_then(Value::as_array) {
            for (i, t) in targets.iter().enumerate() {
                if model_target_hits(t, id, display_name) {
                    push(
                        &mut out,
                        "models",
                        &entry.id,
                        &entry.value.display_name,
                        format!("routing.targets[{i}]"),
                    );
                }
            }
        }
        if let Some(panel) = doc.pointer("/ensemble/panel").and_then(Value::as_array) {
            for (i, t) in panel.iter().enumerate() {
                if model_target_hits(t, id, display_name) {
                    push(
                        &mut out,
                        "models",
                        &entry.id,
                        &entry.value.display_name,
                        format!("ensemble.panel[{i}]"),
                    );
                }
            }
        }
        if let Some(judge) = doc.pointer("/ensemble/judge") {
            if model_target_hits(judge, id, display_name) {
                push(
                    &mut out,
                    "models",
                    &entry.id,
                    &entry.value.display_name,
                    "ensemble.judge",
                );
            }
        }
        if let Some(routes) = doc.pointer("/semantic/routes").and_then(Value::as_array) {
            for (i, t) in routes.iter().enumerate() {
                if model_target_hits(t, id, display_name) {
                    push(
                        &mut out,
                        "models",
                        &entry.id,
                        &entry.value.display_name,
                        format!("semantic.routes[{i}]"),
                    );
                }
            }
        }
        let default_hit = match (
            str_field(&doc, &["semantic", "default_id"]),
            str_field(&doc, &["semantic", "default"]),
        ) {
            (Some(did), _) => did == id,
            (None, Some(name)) => name == display_name,
            _ => false,
        };
        if default_hit {
            push(
                &mut out,
                "models",
                &entry.id,
                &entry.value.display_name,
                "semantic.default",
            );
        }
        let embed_hit = match (
            str_field(&doc, &["semantic", "embedding_model_id"]),
            str_field(&doc, &["semantic", "embedding_model"]),
        ) {
            (Some(eid), _) => eid == id,
            (None, Some(name)) => name == display_name,
            _ => false,
        };
        if embed_hit {
            push(
                &mut out,
                "models",
                &entry.id,
                &entry.value.display_name,
                "semantic.embedding_model",
            );
        }
        if str_field(&doc, &["semantic", "on_embedding_failure", "target_id"]) == Some(id) {
            push(
                &mut out,
                "models",
                &entry.id,
                &entry.value.display_name,
                "semantic.on_embedding_failure.target_id",
            );
        }
        if str_field(&doc, &["semantic", "classifier", "model_id"]) == Some(id) {
            push(
                &mut out,
                "models",
                &entry.id,
                &entry.value.display_name,
                "semantic.classifier.model_id",
            );
        }
        if str_field(&doc, &["semantic", "classifier", "on_failure", "target_id"]) == Some(id) {
            push(
                &mut out,
                "models",
                &entry.id,
                &entry.value.display_name,
                "semantic.classifier.on_failure.target_id",
            );
        }
    }

    for entry in snapshot.apikeys.entries() {
        if let Some(ids) = &entry.value.allowed_model_ids {
            if ids.iter().any(|mid| mid == id) {
                push(
                    &mut out,
                    "api_keys",
                    &entry.id,
                    entry.value.display_name.as_deref().unwrap_or(""),
                    "allowed_model_ids",
                );
            }
        } else if entry
            .value
            .allowed_models
            .iter()
            .any(|pat| wildcard_matches(pat, display_name))
        {
            push(
                &mut out,
                "api_keys",
                &entry.id,
                entry.value.display_name.as_deref().unwrap_or(""),
                "allowed_models",
            );
        }
    }

    for entry in snapshot.rate_limit_policies.entries() {
        let doc = to_value(&entry.value);
        if let Some(field) = policy_refs_id(&doc, "model", id) {
            push(&mut out, "rate_limit_policies", &entry.id, "", field);
        }
    }

    for entry in snapshot.cache_policies.entries() {
        let doc = to_value(&entry.value);
        if doc.get("applies_to_model_id").and_then(Value::as_str) == Some(id) {
            push(
                &mut out,
                "cache_policies",
                &entry.id,
                "",
                "applies_to_model_id",
            );
        } else if doc
            .get("applies_to")
            .and_then(Value::as_str)
            .and_then(|s| s.trim().strip_prefix("model:"))
            == Some(display_name)
        {
            push(&mut out, "cache_policies", &entry.id, "", "applies_to");
        }
        let embed_hit = match (
            doc.get("semantic")
                .and_then(|s| s.get("embedding_model_id"))
                .and_then(Value::as_str),
            doc.get("semantic")
                .and_then(|s| s.get("embedding_model"))
                .and_then(Value::as_str),
        ) {
            (Some(eid), _) => eid == id,
            (None, Some(name)) => name == display_name,
            _ => false,
        };
        if embed_hit {
            push(
                &mut out,
                "cache_policies",
                &entry.id,
                "",
                "semantic.embedding_model",
            );
        }
    }

    for entry in snapshot.guardrails.entries() {
        let doc = to_value(&entry.value);
        // embedding_model(_id) may sit on several guardrail kinds.
        if json_mentions_model(&doc, id, display_name) {
            push(&mut out, "guardrails", &entry.id, "", "embedding_model");
        }
    }

    for entry in snapshot.guardrail_attachments.entries() {
        let a = &entry.value;
        if a.scope_type == GuardrailScopeType::Model && a.scope_id.as_deref() == Some(id) {
            push(&mut out, "guardrail_attachments", &entry.id, "", "scope_id");
        }
        if let Some(ex) = &a.exclusion {
            if ex.scope_type == GuardrailExclusionScope::Model && ex.scope_id.as_deref() == Some(id)
            {
                push(
                    &mut out,
                    "guardrail_attachments",
                    &entry.id,
                    "",
                    "exclusion.scope_id",
                );
            }
        }
    }

    for entry in snapshot.budgets.entries() {
        if let Some(field) = budget_refs(&entry.value, "model", id) {
            push(&mut out, "budgets", &entry.id, "", field);
        }
    }

    let _ = (model_name_by_id, model_id_by_name);
    out
}

fn json_mentions_model(doc: &Value, id: &str, name: &str) -> bool {
    match doc {
        Value::Object(map) => {
            if map.get("embedding_model_id").and_then(Value::as_str) == Some(id) {
                return true;
            }
            if map.get("embedding_model_id").is_none()
                && map.get("embedding_model").and_then(Value::as_str) == Some(name)
            {
                return true;
            }
            map.values().any(|v| json_mentions_model(v, id, name))
        }
        Value::Array(items) => items.iter().any(|v| json_mentions_model(v, id, name)),
        _ => false,
    }
}

/// Name-only referrers of a model, used when `display_name` changes.
pub fn name_referrers_of_model(snapshot: &AisixSnapshot, display_name: &str) -> Vec<Referrer> {
    referrers_of_model(snapshot, "", display_name)
        .into_iter()
        .filter(|r| {
            matches!(
                r.field.as_str(),
                "allowed_models"
                    | "applies_to"
                    | "semantic.default"
                    | "semantic.embedding_model"
                    | "ensemble.judge"
            ) || r.field.starts_with("routing.targets")
                || r.field.starts_with("ensemble.panel")
                || r.field.starts_with("semantic.routes")
                || r.field == "embedding_model"
        })
        .collect()
}

pub fn referrers_of_team(snapshot: &AisixSnapshot, id: &str) -> Vec<Referrer> {
    let mut out = Vec::new();
    for entry in snapshot.apikeys.entries() {
        if entry.value.team_id.as_deref() == Some(id) {
            push(
                &mut out,
                "api_keys",
                &entry.id,
                entry.value.display_name.as_deref().unwrap_or(""),
                "team_id",
            );
        }
    }
    for entry in snapshot.rate_limit_policies.entries() {
        let doc = to_value(&entry.value);
        if let Some(field) =
            policy_refs_id(&doc, "team", id).or_else(|| policy_refs_id(&doc, "team_member", id))
        {
            push(&mut out, "rate_limit_policies", &entry.id, "", field);
        }
    }
    for entry in snapshot.guardrail_attachments.entries() {
        if entry.value.scope_type == GuardrailScopeType::Team
            && entry.value.scope_id.as_deref() == Some(id)
        {
            push(&mut out, "guardrail_attachments", &entry.id, "", "scope_id");
        }
    }
    for entry in snapshot.budgets.entries() {
        if let Some(field) = budget_refs(&entry.value, "team", id)
            .or_else(|| budget_refs(&entry.value, "team_member", id))
        {
            push(&mut out, "budgets", &entry.id, "", field);
        }
    }
    out
}

pub fn referrers_of_guardrail(snapshot: &AisixSnapshot, id: &str) -> Vec<Referrer> {
    let mut out = Vec::new();
    for entry in snapshot.guardrail_attachments.entries() {
        if entry.value.guardrail_id == id {
            push(
                &mut out,
                "guardrail_attachments",
                &entry.id,
                "",
                "guardrail_id",
            );
        }
    }
    out
}

pub fn referrers_of_api_key(snapshot: &AisixSnapshot, id: &str) -> Vec<Referrer> {
    let mut out = Vec::new();
    for entry in snapshot.claim_mappings.entries() {
        if entry.value.resolve.api_key_id == id {
            push(
                &mut out,
                "claim_mappings",
                &entry.id,
                "",
                "resolve.api_key_id",
            );
        }
    }
    for entry in snapshot.mcp_auth_settings.entries() {
        if entry
            .value
            .anonymous
            .as_ref()
            .is_some_and(|a| a.api_key_id == id)
        {
            push(
                &mut out,
                "mcp_auth_settings",
                &entry.id,
                "",
                "anonymous.api_key_id",
            );
        }
    }
    for entry in snapshot.passthrough_routes.entries() {
        if entry.value.anonymous_key_id.as_deref() == Some(id) {
            push(
                &mut out,
                "passthrough_routes",
                &entry.id,
                &entry.value.name,
                "anonymous_key_id",
            );
        }
    }
    for entry in snapshot.cache_policies.entries() {
        if entry
            .value
            .applies_to
            .trim()
            .strip_prefix("api_key:")
            .map(str::trim)
            == Some(id)
        {
            push(&mut out, "cache_policies", &entry.id, "", "applies_to");
        }
    }
    for entry in snapshot.rate_limit_policies.entries() {
        let doc = to_value(&entry.value);
        if let Some(field) = policy_refs_id(&doc, "api_key", id) {
            push(&mut out, "rate_limit_policies", &entry.id, "", field);
        }
    }
    for entry in snapshot.guardrail_attachments.entries() {
        if entry.value.scope_type == GuardrailScopeType::ApiKey
            && entry.value.scope_id.as_deref() == Some(id)
        {
            push(&mut out, "guardrail_attachments", &entry.id, "", "scope_id");
        }
        if let Some(ex) = &entry.value.exclusion {
            if ex.scope_type == GuardrailExclusionScope::ApiKey
                && ex.scope_id.as_deref() == Some(id)
            {
                push(
                    &mut out,
                    "guardrail_attachments",
                    &entry.id,
                    "",
                    "exclusion.scope_id",
                );
            }
        }
    }
    for entry in snapshot.budgets.entries() {
        if let Some(field) = budget_refs(&entry.value, "api_key", id) {
            push(&mut out, "budgets", &entry.id, "", field);
        }
    }
    out
}

pub fn missing_api_key_targets(snapshot: &AisixSnapshot, key: &Value) -> Vec<String> {
    let mut missing = Vec::new();
    if let Some(team_id) = key.get("team_id").and_then(Value::as_str) {
        if !team_id.is_empty() && !team_exists(snapshot, team_id) {
            missing.push(format!(
                "team_id references team {team_id:?}, which does not exist"
            ));
        }
    }
    if let Some(ids) = key.get("allowed_model_ids").and_then(Value::as_array) {
        for id in ids.iter().filter_map(Value::as_str) {
            if snapshot.models.get_by_id(id).is_none() {
                missing.push(format!(
                    "allowed_model_ids references model {id:?}, which does not exist"
                ));
            }
        }
    }
    missing
}

pub fn missing_policy_targets(snapshot: &AisixSnapshot, policy: &Value) -> Vec<String> {
    let mut missing = Vec::new();
    let scope = policy.get("scope").and_then(Value::as_str);
    let scope_ref = policy.get("scope_ref").and_then(Value::as_str);
    match (scope, scope_ref) {
        (Some("api_key"), Some(id)) if !api_key_exists(snapshot, id) => {
            missing.push(format!(
                "scope_ref references api key {id:?}, which does not exist"
            ));
        }
        (Some("model"), Some(id)) if snapshot.models.get_by_id(id).is_none() => {
            missing.push(format!(
                "scope_ref references model {id:?}, which does not exist"
            ));
        }
        (Some("team" | "team_member"), Some(id)) if !team_exists(snapshot, id) => {
            missing.push(format!(
                "scope_ref references team {id:?}, which does not exist"
            ));
        }
        // `member` scope_ref is a free-form user_id; no users document required.
        _ => {}
    }
    missing
}

#[cfg(test)]
mod tests {
    use super::*;
    use aisix_core::models::{
        Budget, CachePolicy, ClaimMapping, Guardrail, GuardrailAttachment, McpAuthSettings,
        PassthroughRoute,
    };
    use aisix_core::resource::ResourceEntry;
    use aisix_core::{ApiKey, Model, ProviderKey, RateLimitPolicy, Team};
    use serde_json::json;

    const PK: &str = "pk-1";
    const MODEL: &str = "model-1";
    const TEAM: &str = "team-1";
    const KEY: &str = "key-1";

    fn insert<T: aisix_core::resource::Resource>(
        table: &aisix_core::snapshot::ResourceTable<T>,
        id: &str,
        value: T,
    ) {
        table.insert(ResourceEntry::new(id, value, 1));
    }

    fn model(name: &str, extra: Value) -> Model {
        let mut doc = json!({
            "display_name": name,
            "provider": "openai",
            "model_name": name,
            "provider_key_id": PK,
        });
        if let (Some(base), Some(extra)) = (doc.as_object_mut(), extra.as_object()) {
            for (k, v) in extra {
                base.insert(k.clone(), v.clone());
            }
        }
        serde_json::from_value(doc.clone()).unwrap_or_else(|e| panic!("{name}: {e}; {doc}"))
    }

    fn snapshot() -> AisixSnapshot {
        let snap = AisixSnapshot::new();
        insert(
            &snap.provider_keys,
            PK,
            serde_json::from_value::<ProviderKey>(json!({
                "display_name": "openai",
                "provider": "openai",
                "api_key": "sk-test"
            }))
            .unwrap(),
        );
        insert(&snap.models, MODEL, model("gpt-4o", json!({})));
        insert(
            &snap.teams,
            TEAM,
            serde_json::from_value::<Team>(json!({"name": "ai"})).unwrap(),
        );
        insert(
            &snap.apikeys,
            KEY,
            serde_json::from_value::<ApiKey>(json!({
                "key_hash": "hash-1",
                "display_name": "agent",
                "team_id": TEAM,
                "allowed_models": ["gpt-*"]
            }))
            .unwrap(),
        );
        snap
    }

    #[test]
    fn existence_helpers_and_empty_referrer_label() {
        let snap = snapshot();
        assert!(provider_key_exists(&snap, PK));
        assert!(!provider_key_exists(&snap, "missing"));
        assert!(team_exists(&snap, TEAM));
        assert!(api_key_exists(&snap, KEY));
        assert!(model_target_exists(&snap, Some(MODEL), None));
        assert!(model_target_exists(&snap, None, Some("gpt-4o")));
        assert!(!model_target_exists(&snap, Some("nope"), None));
        assert!(!model_target_exists(&snap, None, Some("nope")));
        assert!(model_target_exists(&snap, Some(""), Some("")));
        assert_eq!(model_name_by_id(&snap, MODEL).as_deref(), Some("gpt-4o"));
        assert_eq!(model_id_by_name(&snap, "gpt-4o").as_deref(), Some(MODEL));

        let unnamed = Referrer {
            kind: "models",
            id: "m".into(),
            name: String::new(),
            field: "provider_key_id".into(),
        };
        let msg = format_referrers("provider_keys", PK, &[unnamed]);
        assert!(msg.contains("models m"));
        assert!(!msg.contains("()"));
    }

    #[test]
    fn missing_model_targets_reports_each_broken_reference() {
        let snap = snapshot();
        let missing = missing_model_targets(
            &snap,
            &json!({
                "provider_key_id": "pk-missing",
                "routing": {"targets": [{"model": "nope"}, {"model_id": "nope-id"}]},
                "ensemble": {
                    "panel": [{"model": "nope"}],
                    "judge": {"model_id": "nope-id"}
                },
                "semantic": {
                    "classifier": {
                        "provider_key_id": "pk-missing",
                        "model_id": "nope-id",
                        "on_failure": {"target_id": "nope-id"}
                    },
                    "routes": [{"target": "nope"}, {"target_id": "nope-id"}],
                    "default": "nope",
                    "embedding_model": "nope",
                    "on_embedding_failure": {"target_id": "nope-id"}
                }
            }),
        );
        assert!(missing.len() >= 10, "{missing:?}");
        assert!(missing_model_targets(&snap, &json!({"provider_key_id": PK})).is_empty());
        assert!(missing_model_targets(
            &snap,
            &json!({"semantic": {"default_id": MODEL, "embedding_model_id": MODEL}})
        )
        .is_empty());
    }

    #[test]
    fn referrers_cover_provider_model_team_and_api_key() {
        let snap = snapshot();
        insert(
            &snap.models,
            "router",
            model(
                "router",
                json!({
                    "provider_key_id": null,
                    "routing": {"targets": [{"model_id": MODEL}, {"model": "gpt-4o"}]}
                }),
            ),
        );
        insert(
            &snap.models,
            "ensemble",
            model(
                "ensemble",
                json!({
                    "provider_key_id": null,
                    "ensemble": {
                        "panel": [{"model_id": MODEL}, {"model": "gpt-4o"}],
                        "judge": {"model": "gpt-4o"}
                    }
                }),
            ),
        );
        insert(
            &snap.models,
            "semantic",
            model(
                "semantic",
                json!({
                    "provider_key_id": null,
                    "semantic": {
                        "classifier": {
                            "type": "jev",
                            "provider_key_id": PK,
                            "model_id": MODEL,
                            "on_failure": {"target_id": MODEL}
                        },
                        "routes": [{"name": "chat", "target_id": MODEL}, {"name": "named", "target": "gpt-4o"}],
                        "default_id": MODEL,
                        "embedding_model_id": MODEL,
                        "on_embedding_failure": {"target_id": MODEL}
                    }
                }),
            ),
        );
        insert(
            &snap.models,
            "semantic-named",
            model(
                "semantic-named",
                json!({
                    "provider_key_id": null,
                    "semantic": {
                        "routes": [{"name": "chat", "target": "other"}],
                        "default": "gpt-4o",
                        "embedding_model": "gpt-4o"
                    }
                }),
            ),
        );
        insert(
            &snap.passthrough_routes,
            "route-1",
            serde_json::from_value::<PassthroughRoute>(json!({
                "name": "openai-pass",
                "path_prefix": "/passthrough/openai",
                "target_url": "https://api.openai.com",
                "provider_key_id": PK,
                "anonymous_key_id": KEY
            }))
            .unwrap(),
        );
        insert(
            &snap.budgets,
            "budget-pk",
            serde_json::from_value::<Budget>(json!({
                "scope": "provider_key",
                "scope_ref": PK,
                "period": "month"
            }))
            .unwrap(),
        );
        insert(
            &snap.budgets,
            "budget-team",
            serde_json::from_value::<Budget>(json!({
                "scope": "team",
                "scope_ref": TEAM,
                "period": "month"
            }))
            .unwrap(),
        );
        insert(
            &snap.budgets,
            "budget-key",
            serde_json::from_value::<Budget>(json!({
                "scope": "api_key",
                "scope_ref": KEY,
                "period": "month",
                "conditional": {
                    "conditions": [
                        {"dimension": "team", "operator": "==", "value": TEAM},
                        {"dimension": "api_key", "operator": "==", "value": KEY}
                    ]
                }
            }))
            .unwrap(),
        );
        insert(
            &snap.rate_limit_policies,
            "policy-model",
            serde_json::from_value::<RateLimitPolicy>(json!({
                "name": "model-rpm",
                "scope": "model",
                "scope_ref": MODEL,
                "window": "minute",
                "max_requests": 10
            }))
            .unwrap(),
        );
        insert(
            &snap.rate_limit_policies,
            "policy-cond",
            serde_json::from_value::<RateLimitPolicy>(json!({
                "name": "cond",
                "conditions": [
                    {"logic": "or", "children": [
                        {"dimension": "team", "operator": "in", "value": [TEAM]},
                        {"dimension": "api_key", "operator": "==", "value": KEY}
                    ]}
                ],
                "limits": {"rpm": 10}
            }))
            .unwrap(),
        );
        insert(
            &snap.rate_limit_policies,
            "policy-team",
            serde_json::from_value::<RateLimitPolicy>(json!({
                "name": "team-rpm",
                "scope": "team_member",
                "scope_ref": TEAM,
                "window": "minute",
                "max_requests": 10
            }))
            .unwrap(),
        );
        insert(
            &snap.cache_policies,
            "cache-model",
            serde_json::from_value::<CachePolicy>(json!({
                "name": "by-id",
                "applies_to_model_id": MODEL,
                "semantic": {"embedding_model_id": MODEL, "threshold": 0.9}
            }))
            .unwrap(),
        );
        insert(
            &snap.cache_policies,
            "cache-name",
            serde_json::from_value::<CachePolicy>(json!({
                "name": "by-name",
                "applies_to": "model:gpt-4o",
                "semantic": {"embedding_model": "gpt-4o", "threshold": 0.9}
            }))
            .unwrap(),
        );
        insert(
            &snap.cache_policies,
            "cache-key",
            serde_json::from_value::<CachePolicy>(json!({
                "name": "by-key",
                "applies_to": "api_key:key-1"
            }))
            .unwrap(),
        );
        insert(
            &snap.guardrails,
            "guard-id",
            serde_json::from_value::<Guardrail>(json!({
                "name": "semantic-id",
                "kind": "semantic",
                "embedding_model_id": MODEL,
                "deny_examples": ["secret"],
                "deny_threshold": 0.8
            }))
            .unwrap(),
        );
        insert(
            &snap.guardrails,
            "guard-name",
            serde_json::from_value::<Guardrail>(json!({
                "name": "semantic-name",
                "kind": "semantic",
                "embedding_model": "gpt-4o",
                "deny_examples": ["secret"],
                "deny_threshold": 0.8
            }))
            .unwrap(),
        );
        insert(
            &snap.guardrail_attachments,
            "att-model",
            serde_json::from_value::<GuardrailAttachment>(json!({
                "guardrail_id": "guard-id",
                "scope_type": "model",
                "scope_id": MODEL,
                "priority": 1,
                "exclusion": {"scope_type": "model", "scope_id": MODEL}
            }))
            .unwrap(),
        );
        insert(
            &snap.guardrail_attachments,
            "att-key",
            serde_json::from_value::<GuardrailAttachment>(json!({
                "guardrail_id": "guard-id",
                "scope_type": "api_key",
                "scope_id": KEY,
                "priority": 1
            }))
            .unwrap(),
        );
        insert(
            &snap.claim_mappings,
            "claim-1",
            serde_json::from_value::<ClaimMapping>(json!({
                "name": "map",
                "jwt_provider": "corp",
                "match": [{"claim": "sub", "op": "exact", "values": ["u1"]}],
                "resolve": {"api_key_id": KEY}
            }))
            .unwrap(),
        );
        insert(
            &snap.mcp_auth_settings,
            "mcp-1",
            serde_json::from_value::<McpAuthSettings>(json!({
                "anonymous": {
                    "api_key_id": KEY,
                    "source_cidrs": ["127.0.0.1/32"],
                    "servers": ["docs"]
                }
            }))
            .unwrap(),
        );
        insert(
            &snap.apikeys,
            "key-ids",
            serde_json::from_value::<ApiKey>(json!({
                "key_hash": "hash-2",
                "allowed_model_ids": [MODEL]
            }))
            .unwrap(),
        );

        let pk = referrers_of_provider_key(&snap, PK);
        assert!(pk.iter().any(|r| r.field == "provider_key_id"));
        assert!(pk
            .iter()
            .any(|r| r.field == "semantic.classifier.provider_key_id"));
        assert!(pk.iter().any(|r| r.kind == "passthrough_routes"));
        assert!(pk.iter().any(|r| r.kind == "budgets"));

        let models = referrers_of_model(&snap, MODEL, "gpt-4o");
        for field in [
            "routing.targets[0]",
            "ensemble.panel[0]",
            "ensemble.judge",
            "semantic.routes[0]",
            "semantic.default",
            "semantic.embedding_model",
            "semantic.on_embedding_failure.target_id",
            "semantic.classifier.model_id",
            "semantic.classifier.on_failure.target_id",
            "allowed_model_ids",
            "allowed_models",
            "applies_to_model_id",
            "applies_to",
            "scope_id",
            "exclusion.scope_id",
            "embedding_model",
        ] {
            assert!(
                models.iter().any(|r| r.field == field),
                "missing {field} in {models:?}"
            );
        }
        let names = name_referrers_of_model(&snap, "gpt-4o");
        assert!(names.iter().any(|r| r.field == "allowed_models"));
        assert!(!names.iter().any(|r| r.field == "allowed_model_ids"));

        let teams = referrers_of_team(&snap, TEAM);
        assert!(teams.iter().any(|r| r.kind == "api_keys"));
        assert!(teams.iter().any(|r| r.kind == "rate_limit_policies"));
        assert!(teams.iter().any(|r| r.kind == "budgets"));

        let keys = referrers_of_api_key(&snap, KEY);
        for kind in [
            "claim_mappings",
            "mcp_auth_settings",
            "passthrough_routes",
            "cache_policies",
            "rate_limit_policies",
            "guardrail_attachments",
            "budgets",
        ] {
            assert!(keys.iter().any(|r| r.kind == kind), "missing {kind}");
        }

        assert!(
            missing_api_key_targets(
                &snap,
                &json!({"team_id": "missing", "allowed_model_ids": ["missing"]})
            )
            .len()
                == 2
        );
        assert!(missing_api_key_targets(&snap, &json!({"team_id": TEAM})).is_empty());
        assert_eq!(
            missing_policy_targets(&snap, &json!({"scope": "api_key", "scope_ref": "nope"})).len(),
            1
        );
        assert_eq!(
            missing_policy_targets(&snap, &json!({"scope": "model", "scope_ref": "nope"})).len(),
            1
        );
        assert_eq!(
            missing_policy_targets(&snap, &json!({"scope": "team", "scope_ref": "nope"})).len(),
            1
        );
        assert!(
            missing_policy_targets(&snap, &json!({"scope": "member", "scope_ref": "marvin"}))
                .is_empty()
        );
        assert!(json_mentions_model(
            &json!(["x", {"embedding_model": "gpt-4o"}]),
            "",
            "gpt-4o"
        ));
        assert!(!json_mentions_model(&json!(1), MODEL, "gpt-4o"));
        assert!(policy_refs_id(
            &json!({"conditions": [{"dimension": "model", "value": MODEL}]}),
            "model",
            MODEL
        )
        .is_some());
        assert!(policy_refs_id(&json!({"conditions": "nope"}), "model", MODEL).is_none());
    }
}
