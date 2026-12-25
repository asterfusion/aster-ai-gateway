//! Raw resources-file YAML helpers used by the file write backend.
//!
//! Reads parse the YAML tree **without** `${VAR}` interpolation so a
//! rewrite preserves environment-variable secret references verbatim.

use serde_json::{Map, Number, Value};
use yaml_rust2::yaml::Hash;
use yaml_rust2::{Yaml, YamlEmitter, YamlLoader};

use crate::error::AdminError;

pub fn parse_raw(contents: &str) -> Result<Yaml, AdminError> {
    let docs = YamlLoader::load_from_str(contents)
        .map_err(|e| AdminError::Conflict(format!("resources file YAML parse error: {e}")))?;
    match docs.as_slice() {
        [root] => Ok(root.clone()),
        [] => Err(AdminError::Conflict("resources file is empty".into())),
        docs => Err(AdminError::Conflict(format!(
            "resources file must contain a single YAML document, found {}",
            docs.len()
        ))),
    }
}

pub fn emit_raw(root: &Yaml) -> Result<String, AdminError> {
    let mut out = String::new();
    YamlEmitter::new(&mut out)
        .dump(root)
        .map_err(|e| AdminError::Store(format!("YAML emit failed: {e}")))?;
    if !out.ends_with('\n') {
        out.push('\n');
    }
    Ok(out)
}

pub fn root_hash_mut(root: &mut Yaml) -> Result<&mut Hash, AdminError> {
    match root {
        Yaml::Hash(hash) => Ok(hash),
        _ => Err(AdminError::Conflict(
            "resources file top level must be a mapping".into(),
        )),
    }
}

pub fn kind_entries_mut<'a>(
    root: &'a mut Yaml,
    kind: &str,
) -> Result<&'a mut Vec<Yaml>, AdminError> {
    let hash = root_hash_mut(root)?;
    let key = Yaml::String(kind.into());
    let needs_init = matches!(hash.get(&key), None | Some(Yaml::Null));
    if needs_init {
        hash.insert(key.clone(), Yaml::Array(Vec::new()));
    }
    match hash.get_mut(&key) {
        Some(Yaml::Array(items)) => Ok(items),
        _ => Err(AdminError::Conflict(format!(
            "`{kind}` must be a sequence of maps"
        ))),
    }
}

pub fn entry_id(entry: &Yaml) -> Option<String> {
    match entry {
        Yaml::Hash(hash) => match hash.get(&Yaml::String("id".into())) {
            Some(Yaml::String(id)) => Some(id.clone()),
            _ => None,
        },
        _ => None,
    }
}

pub fn find_entry_index(entries: &[Yaml], id: &str) -> Option<usize> {
    entries
        .iter()
        .position(|entry| entry_id(entry).as_deref() == Some(id))
}

pub fn json_to_yaml(value: &Value) -> Yaml {
    match value {
        Value::Null => Yaml::Null,
        Value::Bool(b) => Yaml::Boolean(*b),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Yaml::Integer(i)
            } else {
                Yaml::Real(n.to_string())
            }
        }
        Value::String(s) => Yaml::String(s.clone()),
        Value::Array(items) => Yaml::Array(items.iter().map(json_to_yaml).collect()),
        Value::Object(map) => {
            let mut hash = Hash::new();
            for (key, child) in map {
                hash.insert(Yaml::String(key.clone()), json_to_yaml(child));
            }
            Yaml::Hash(hash)
        }
    }
}

/// Convert a YAML node to JSON **without** interpolating `${VAR}`.
pub fn yaml_to_json_raw(node: &Yaml) -> Value {
    match node {
        Yaml::Null | Yaml::BadValue => Value::Null,
        Yaml::Boolean(b) => Value::Bool(*b),
        Yaml::Integer(i) => Value::Number((*i).into()),
        Yaml::Real(s) => s
            .parse::<f64>()
            .ok()
            .and_then(Number::from_f64)
            .map(Value::Number)
            .unwrap_or_else(|| Value::String(s.clone())),
        Yaml::String(s) => Value::String(s.clone()),
        Yaml::Array(items) => Value::Array(items.iter().map(yaml_to_json_raw).collect()),
        Yaml::Hash(hash) => {
            let mut map = Map::new();
            for (k, v) in hash {
                if let Yaml::String(key) = k {
                    map.insert(key.clone(), yaml_to_json_raw(v));
                }
            }
            Value::Object(map)
        }
        Yaml::Alias(_) => Value::Null,
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(bytes))
}

pub fn is_env_ref(value: &str) -> bool {
    value.contains("${")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parse_rejects_empty_multi_and_non_mapping_roots() {
        assert!(parse_raw("").is_err());
        assert!(parse_raw("---\na: 1\n---\nb: 2\n").is_err());
        assert!(parse_raw("models: [unterminated").is_err());
        let mut scalar = parse_raw("just-a-string\n").unwrap();
        assert!(root_hash_mut(&mut scalar).is_err());
        let mut root = parse_raw("models: not-a-list\n").unwrap();
        assert!(kind_entries_mut(&mut root, "models").is_err());
        let mut root = parse_raw("models: null\n").unwrap();
        assert!(kind_entries_mut(&mut root, "models").unwrap().is_empty());
        let mut root = parse_raw("_format_version: \"2\"\n").unwrap();
        assert!(kind_entries_mut(&mut root, "teams").unwrap().is_empty());
    }

    #[test]
    fn yaml_json_round_trip_covers_scalar_shapes() {
        let value = json!({
            "n": null,
            "b": true,
            "i": 3,
            "f": 1.5,
            "s": "x",
            "a": [1, "y"],
            "o": {"k": "v"}
        });
        let yaml = json_to_yaml(&value);
        let back = yaml_to_json_raw(&yaml);
        assert_eq!(back["b"], true);
        assert_eq!(back["i"], 3);
        assert_eq!(back["s"], "x");
        assert_eq!(yaml_to_json_raw(&Yaml::BadValue), Value::Null);
        assert_eq!(yaml_to_json_raw(&Yaml::Alias(1)), Value::Null);
        assert_eq!(
            yaml_to_json_raw(&Yaml::Real("not-a-float".into())),
            Value::String("not-a-float".into())
        );
        let emitted = emit_raw(&yaml).unwrap();
        assert!(emitted.ends_with('\n'));
        assert!(entry_id(&Yaml::String("x".into())).is_none());
        assert!(entry_id(&Yaml::Hash(Hash::new())).is_none());
        assert_eq!(sha256_hex(b"abc").len(), 64);
        assert!(is_env_ref("${OPENAI_API_KEY}"));
        assert!(!is_env_ref("sk-literal"));
    }
}
