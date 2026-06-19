//! Google Gemini (`:generateContent` / `:streamGenerateContent`) field targeting.
//!
//! Accepts both camelCase and snake_case keys and preserves the original casing.
//! Anonymize: `contents[].parts[].text`, `systemInstruction.parts[].text`,
//! `functionCall.args` / `functionResponse.response`, function declaration
//! descriptions + parameter/response schema text, generationConfig response
//! schema text. Response: iterate ALL candidates' parts. Never: `inlineData`,
//! `fileData`, roles, function names, safety settings.

use serde_json::Value;

use crate::walker::{get_mut_either, map_all_strings, map_key, map_schema_text, LeafFn};

/// A `Content` object has `parts: [...]`; map text + function call/response args.
fn map_parts(content: &mut Value, f: &mut LeafFn<'_>) -> bool {
    let mut changed = false;
    if let Some(Value::Array(parts)) = content.get_mut("parts") {
        for p in parts.iter_mut() {
            changed |= map_key(p, "text", f);
            if let Some(fc) = get_mut_either(p, "functionCall", "function_call") {
                if let Some(args) = fc.get_mut("args") {
                    changed |= map_all_strings(args, f);
                }
            }
            if let Some(fr) = get_mut_either(p, "functionResponse", "function_response") {
                if let Some(resp) = fr.get_mut("response") {
                    changed |= map_all_strings(resp, f);
                }
            }
            // inlineData / fileData / executableCode / codeExecutionResult: skip.
        }
    }
    changed
}

pub fn request(body: &mut Value, f: &mut LeafFn<'_>) -> bool {
    let mut changed = false;
    if let Some(Value::Array(contents)) = body.get_mut("contents") {
        for content in contents.iter_mut() {
            changed |= map_parts(content, f);
        }
    }
    if let Some(si) = get_mut_either(body, "systemInstruction", "system_instruction") {
        changed |= map_parts(si, f);
    }
    if let Some(Value::Array(tools)) = body.get_mut("tools") {
        for t in tools.iter_mut() {
            if let Some(Value::Array(decls)) =
                get_mut_either(t, "functionDeclarations", "function_declarations")
            {
                for d in decls.iter_mut() {
                    changed |= map_key(d, "description", f);
                    if let Some(params) = d.get_mut("parameters") {
                        changed |= map_schema_text(params, f);
                    }
                    if let Some(resp) = d.get_mut("response") {
                        changed |= map_schema_text(resp, f);
                    }
                }
            }
        }
    }
    if let Some(gc) = get_mut_either(body, "generationConfig", "generation_config") {
        for key in [
            "responseSchema",
            "response_schema",
            "responseJsonSchema",
            "response_json_schema",
        ] {
            if let Some(schema) = gc.get_mut(key) {
                changed |= map_schema_text(schema, f);
            }
        }
    }
    changed
}

pub fn response(body: &mut Value, f: &mut LeafFn<'_>) -> bool {
    let mut changed = false;
    if let Some(Value::Array(candidates)) = body.get_mut("candidates") {
        for cand in candidates.iter_mut() {
            if let Some(content) = cand.get_mut("content") {
                changed |= map_parts(content, f);
            }
        }
    }
    changed
}

/// Rewrite the text deltas of one Gemini SSE event's parsed `data` JSON (each
/// event is a complete `GenerateContentResponse`). Iterates all candidates.
pub fn sse_rewrite(data: &mut Value, f: &mut dyn FnMut(&str) -> String) -> bool {
    let mut found = false;
    if let Some(Value::Array(candidates)) = data.get_mut("candidates") {
        for cand in candidates.iter_mut() {
            if let Some(Value::Array(parts)) = cand
                .get_mut("content")
                .and_then(|c| c.get_mut("parts"))
            {
                for p in parts.iter_mut() {
                    if let Some(Value::String(s)) = p.get_mut("text") {
                        *s = f(s);
                        found = true;
                    }
                }
            }
        }
    }
    found
}
