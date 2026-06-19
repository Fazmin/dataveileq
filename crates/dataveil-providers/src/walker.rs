//! Shared, **default-deny** JSON-walking primitives.
//!
//! Nothing here rewrites a string unless a provider module explicitly routes it
//! to one of these helpers. The transform is `FnMut(&str) -> Option<String>`:
//! returning `None` means "leave this leaf byte-identical" (used by the scan
//! pass and to keep unchanged leaves untouched), `Some(new)` replaces it.

use serde_json::Value;

/// A leaf transform. `None` => no change; `Some(s)` => replace with `s`.
pub type LeafFn<'a> = dyn FnMut(&str) -> Option<String> + 'a;

/// Map a value if (and only if) it is a string.
pub fn map_string(v: &mut Value, f: &mut LeafFn<'_>) -> bool {
    if let Value::String(s) = v {
        if let Some(n) = f(s) {
            *s = n;
            return true;
        }
    }
    false
}

/// Map `obj[key]` if it is a string.
pub fn map_key(obj: &mut Value, key: &str, f: &mut LeafFn<'_>) -> bool {
    if let Value::Object(m) = obj {
        if let Some(x) = m.get_mut(key) {
            return map_string(x, f);
        }
    }
    false
}

/// Recursively map every string **value** (object keys are structural and left
/// untouched). Used for tool-call argument objects / function results where all
/// string values are user/model free text.
pub fn map_all_strings(v: &mut Value, f: &mut LeafFn<'_>) -> bool {
    match v {
        Value::String(s) => {
            if let Some(n) = f(s) {
                *s = n;
                true
            } else {
                false
            }
        }
        Value::Array(a) => {
            let mut changed = false;
            for x in a.iter_mut() {
                changed |= map_all_strings(x, f);
            }
            changed
        }
        Value::Object(m) => {
            let mut changed = false;
            for (_k, x) in m.iter_mut() {
                changed |= map_all_strings(x, f);
            }
            changed
        }
        _ => false,
    }
}

/// Map a string leaf that itself contains a JSON document (e.g. OpenAI
/// `tool_calls[].function.arguments`). The inner JSON is parsed, its string
/// leaves mapped, and — only if something changed — re-serialized so serde
/// guarantees correct escaping of any `"`, `\`, or newline in the replacement.
/// If the string is not valid JSON it is treated as a plain text leaf.
pub fn map_embedded_json(v: &mut Value, f: &mut LeafFn<'_>) -> bool {
    if let Value::String(s) = v {
        if let Ok(mut inner) = serde_json::from_str::<Value>(s) {
            if map_all_strings(&mut inner, f) {
                if let Ok(re) = serde_json::to_string(&inner) {
                    *s = re;
                    return true;
                }
            }
            return false;
        }
        if let Some(n) = f(s) {
            *s = n;
            return true;
        }
    }
    false
}

/// Map only the free-text leaves of a JSON Schema (`description`, `title`) at any
/// depth. Closed-vocabulary / structural fields — `enum`, `const`, `format`,
/// `pattern`, `required`, property keys, `$ref`/`$defs` keys, `name` — are never
/// touched, because the model must reproduce them verbatim.
pub fn map_schema_text(v: &mut Value, f: &mut LeafFn<'_>) -> bool {
    let Value::Object(m) = v else {
        return false;
    };
    let mut changed = false;
    for key in ["description", "title"] {
        if let Some(Value::String(s)) = m.get_mut(key) {
            if let Some(n) = f(s) {
                *s = n;
                changed = true;
            }
        }
    }
    if let Some(Value::Object(props)) = m.get_mut("properties") {
        for (_k, sub) in props.iter_mut() {
            changed |= map_schema_text(sub, f);
        }
    }
    for key in [
        "items",
        "additionalProperties",
        "contains",
        "not",
        "if",
        "then",
        "else",
        "propertyNames",
    ] {
        if let Some(sub) = m.get_mut(key) {
            if sub.is_object() {
                changed |= map_schema_text(sub, f);
            }
        }
    }
    for key in ["allOf", "anyOf", "oneOf", "prefixItems"] {
        if let Some(Value::Array(a)) = m.get_mut(key) {
            for sub in a.iter_mut() {
                changed |= map_schema_text(sub, f);
            }
        }
    }
    for key in ["$defs", "definitions"] {
        if let Some(Value::Object(d)) = m.get_mut(key) {
            for (_k, sub) in d.iter_mut() {
                changed |= map_schema_text(sub, f);
            }
        }
    }
    changed
}

/// Get `obj[camel]` or `obj[snake]` (Gemini REST accepts both spellings). The
/// existing key's casing is preserved on mutation.
pub fn get_mut_either<'a>(obj: &'a mut Value, camel: &str, snake: &str) -> Option<&'a mut Value> {
    if let Value::Object(map) = obj {
        if map.contains_key(camel) {
            return map.get_mut(camel);
        }
        if map.contains_key(snake) {
            return map.get_mut(snake);
        }
    }
    None
}
