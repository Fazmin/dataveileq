//! Anthropic Messages (`/v1/messages`) field targeting.
//!
//! Anonymize: `system` (string or text blocks), message content blocks
//! (`text.text`, `tool_use.input`, `tool_result.content`), tool descriptions +
//! input_schema description/title. Response: `text.text`, `thinking.thinking`
//! (summary only), `tool_use.input`. Never: thinking `signature`,
//! `redacted_thinking.data`, image source data, tool/tool_use ids.

use serde_json::Value;

use crate::walker::{map_all_strings, map_key, map_schema_text, map_string, LeafFn};

fn block_type(b: &Value) -> Option<&str> {
    b.get("type").and_then(Value::as_str)
}

/// `system` is a string or an array of `{type:"text", text}` blocks.
fn map_system(v: &mut Value, f: &mut LeafFn<'_>) -> bool {
    match v {
        Value::String(_) => map_string(v, f),
        Value::Array(blocks) => {
            let mut changed = false;
            for b in blocks.iter_mut() {
                if block_type(b) == Some("text") {
                    changed |= map_key(b, "text", f);
                }
            }
            changed
        }
        _ => false,
    }
}

/// Message content: a string, or an array of typed blocks. Only known free-text
/// block kinds are touched; `thinking`/`redacted_thinking`/`image`/`document`
/// blocks pass through untouched (signatures, base64).
fn map_content(v: &mut Value, f: &mut LeafFn<'_>) -> bool {
    match v {
        Value::String(_) => map_string(v, f),
        Value::Array(blocks) => {
            let mut changed = false;
            for b in blocks.iter_mut() {
                match block_type(b) {
                    Some("text") => changed |= map_key(b, "text", f),
                    Some("tool_use") => {
                        if let Some(input) = b.get_mut("input") {
                            changed |= map_all_strings(input, f);
                        }
                    }
                    Some("tool_result") => {
                        if let Some(content) = b.get_mut("content") {
                            changed |= map_content(content, f); // string or nested text blocks
                        }
                    }
                    _ => {}
                }
            }
            changed
        }
        _ => false,
    }
}

pub fn request(body: &mut Value, f: &mut LeafFn<'_>) -> bool {
    let mut changed = false;
    if let Some(system) = body.get_mut("system") {
        changed |= map_system(system, f);
    }
    if let Some(Value::Array(messages)) = body.get_mut("messages") {
        for m in messages.iter_mut() {
            // Covers user/assistant turns and mid-conversation role:"system" messages.
            if let Some(content) = m.get_mut("content") {
                changed |= map_content(content, f);
            }
        }
    }
    if let Some(Value::Array(tools)) = body.get_mut("tools") {
        for t in tools.iter_mut() {
            changed |= map_key(t, "description", f);
            if let Some(schema) = t.get_mut("input_schema") {
                changed |= map_schema_text(schema, f);
            }
        }
    }
    changed
}

pub fn response(body: &mut Value, f: &mut LeafFn<'_>) -> bool {
    let mut changed = false;
    if let Some(Value::Array(content)) = body.get_mut("content") {
        for b in content.iter_mut() {
            match block_type(b) {
                Some("text") => changed |= map_key(b, "text", f),
                Some("thinking") => changed |= map_key(b, "thinking", f), // NOT signature
                Some("tool_use") => {
                    if let Some(input) = b.get_mut("input") {
                        changed |= map_all_strings(input, f);
                    }
                }
                _ => {}
            }
        }
    }
    changed
}

/// Rewrite the text delta of one Anthropic SSE event's parsed `data` JSON.
/// Handles `content_block_delta` with `text_delta`/`thinking_delta`. Tool-arg
/// `input_json_delta` fragments are handled in the proxy streaming layer.
pub fn sse_rewrite(data: &mut Value, f: &mut dyn FnMut(&str) -> String) -> bool {
    if data.get("type").and_then(Value::as_str) != Some("content_block_delta") {
        return false;
    }
    let Some(delta) = data.get_mut("delta") else {
        return false;
    };
    match delta.get("type").and_then(Value::as_str) {
        Some("text_delta") => {
            if let Some(Value::String(s)) = delta.get_mut("text") {
                *s = f(s);
                return true;
            }
        }
        Some("thinking_delta") => {
            if let Some(Value::String(s)) = delta.get_mut("thinking") {
                *s = f(s);
                return true;
            }
        }
        _ => {}
    }
    false
}
