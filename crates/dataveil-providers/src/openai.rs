//! OpenAI Chat Completions (`/v1/chat/completions`) field targeting.
//!
//! Anonymize: message content (string or text/refusal parts), assistant
//! `refusal`, `tool_calls[].function.arguments` (embedded JSON), tool
//! descriptions + JSON-Schema description/title, `response_format` schema,
//! `prediction` content. Never: roles/types/ids, `name`, function names, enum
//! values, image/audio/file binary parts.

use serde_json::Value;

use crate::walker::{map_embedded_json, map_key, map_schema_text, map_string, LeafFn};

/// Map message `content` that is either a plain string or an array of typed
/// parts (we touch only `text` and `refusal` leaves on each part).
fn map_content(content: &mut Value, f: &mut LeafFn<'_>) -> bool {
    match content {
        Value::String(_) => map_string(content, f),
        Value::Array(parts) => {
            let mut changed = false;
            for part in parts.iter_mut() {
                changed |= map_key(part, "text", f);
                changed |= map_key(part, "refusal", f);
            }
            changed
        }
        _ => false,
    }
}

pub fn request(body: &mut Value, f: &mut LeafFn<'_>) -> bool {
    let mut changed = false;
    if let Some(Value::Array(messages)) = body.get_mut("messages") {
        for m in messages.iter_mut() {
            if let Some(content) = m.get_mut("content") {
                changed |= map_content(content, f);
            }
            changed |= map_key(m, "refusal", f);
            if let Some(Value::Array(tcs)) = m.get_mut("tool_calls") {
                for tc in tcs.iter_mut() {
                    if let Some(func) = tc.get_mut("function") {
                        if let Some(args) = func.get_mut("arguments") {
                            changed |= map_embedded_json(args, f);
                        }
                    }
                }
            }
        }
    }
    if let Some(Value::Array(tools)) = body.get_mut("tools") {
        for t in tools.iter_mut() {
            if let Some(func) = t.get_mut("function") {
                changed |= map_key(func, "description", f);
                if let Some(params) = func.get_mut("parameters") {
                    changed |= map_schema_text(params, f);
                }
            }
        }
    }
    if let Some(rf) = body.get_mut("response_format") {
        if let Some(js) = rf.get_mut("json_schema") {
            if let Some(schema) = js.get_mut("schema") {
                changed |= map_schema_text(schema, f);
            }
        }
    }
    if let Some(pred) = body.get_mut("prediction") {
        if let Some(content) = pred.get_mut("content") {
            changed |= map_content(content, f);
        }
    }
    changed
}

pub fn response(body: &mut Value, f: &mut LeafFn<'_>) -> bool {
    let mut changed = false;
    if let Some(Value::Array(choices)) = body.get_mut("choices") {
        for ch in choices.iter_mut() {
            if let Some(msg) = ch.get_mut("message") {
                if let Some(content) = msg.get_mut("content") {
                    changed |= map_content(content, f);
                }
                changed |= map_key(msg, "refusal", f);
                if let Some(Value::Array(tcs)) = msg.get_mut("tool_calls") {
                    for tc in tcs.iter_mut() {
                        if let Some(func) = tc.get_mut("function") {
                            if let Some(args) = func.get_mut("arguments") {
                                changed |= map_embedded_json(args, f);
                            }
                        }
                    }
                }
            }
        }
    }
    changed
}

/// Rewrite the text-bearing delta fields of one streaming chunk's parsed `data`
/// JSON. Returns true if any delta text field was present (so the caller knows a
/// delta was processed). Tool-call argument fragments are handled in the proxy
/// streaming layer (buffered per index), not here.
pub fn sse_rewrite(data: &mut Value, f: &mut dyn FnMut(&str) -> String) -> bool {
    let mut found = false;
    if let Some(Value::Array(choices)) = data.get_mut("choices") {
        for ch in choices.iter_mut() {
            if let Some(delta) = ch.get_mut("delta") {
                for key in ["content", "refusal"] {
                    if let Some(Value::String(s)) = delta.get_mut(key) {
                        *s = f(s);
                        found = true;
                    }
                }
            }
        }
    }
    found
}
