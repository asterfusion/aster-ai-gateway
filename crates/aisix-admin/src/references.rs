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
    for entry in snapshot.budgets.entries() {
        if let Some(field) = budget_refs(&entry.value, "team", id)
            .or_else(|| budget_refs(&entry.value, "team_member", id))
        {
            push(&mut out, "budgets", &entry.id, "", field);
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
