//! # dataveil-providers
//!
//! Per-provider knowledge for the proxy: which JSON leaves carry free text that
//! must be anonymized on the way in / de-anonymized on the way out, for OpenAI,
//! Anthropic, and Gemini. The walker is **default-deny** — only explicitly
//! enumerated free-text leaves are ever rewritten; everything else (ids, enums,
//! function names, base64, thinking signatures, structural JSON) is preserved.

pub mod anthropic;
pub mod gemini;
pub mod openai;
mod provider;
pub mod walker;

pub use provider::{sse_rewrite, walk_request, walk_response, ProviderKind};

use dataveil_core::{Anonymizer, Deanonymizer, Mode};
use serde_json::Value;

/// Anonymize a parsed request body in place and return the matching
/// de-anonymizer for the response path. Two passes over the body: the first
/// scans every free-text leaf (in deterministic traversal order) to build the
/// dictionary; the second replaces secrets with tokens, leaving unchanged leaves
/// byte-identical.
pub fn anonymize_body(kind: ProviderKind, mode: Mode, body: &mut Value) -> Deanonymizer {
    let mut anon = Anonymizer::new(mode);

    // Pass 1 — scan (no mutation: the closure always returns None).
    walk_request(kind, body, &mut |s: &str| -> Option<String> {
        anon.scan(s);
        None
    });
    anon.freeze();

    // Pass 2 — replace; only changed leaves are mutated.
    walk_request(kind, body, &mut |s: &str| -> Option<String> {
        let r = anon.anonymize_leaf(s);
        if r == s {
            None
        } else {
            Some(r)
        }
    });

    anon.deanonymizer()
}

/// De-anonymize a parsed (non-streaming) response body in place.
pub fn deanonymize_body(kind: ProviderKind, body: &mut Value, deanon: &Deanonymizer) {
    if deanon.is_empty() {
        return;
    }
    walk_response(kind, body, &mut |s: &str| -> Option<String> {
        let r = deanon.deanonymize(s);
        if r == s {
            None
        } else {
            Some(r)
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    const JWT: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkFBQSJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
    const CONN: &str = "postgres://u:p@db.example.com:5432/x";

    #[test]
    fn openai_request_anonymizes_only_free_text() {
        let mut body = json!({
            "model": "gpt-5.5",
            "messages": [
                {"role": "system", "content": "You are helpful."},
                {"role": "user", "name": "alice", "content": [
                    {"type": "text", "text": format!("my token is {JWT} and ip 10.0.0.5")},
                    {"type": "image_url", "image_url": {"url": "data:image/png;base64,AAAABBBB"}}
                ]},
                {"role": "assistant", "content": Value::Null, "tool_calls": [
                    {"id": "call_1", "type": "function", "function": {
                        "name": "lookup",
                        "arguments": format!("{{\"q\":\"connect {CONN}\"}}")
                    }}
                ]}
            ],
            "tools": [{"type": "function", "function": {
                "name": "lookup",
                "description": "Look up a record",
                "parameters": {"type": "object", "properties": {
                    "q": {"type": "string", "description": "the query", "enum": ["a", "b"]}
                }}
            }}]
        });

        let _deanon = anonymize_body(ProviderKind::OpenAi, Mode::Full, &mut body);
        let s = serde_json::to_string(&body).unwrap();

        // Secrets gone:
        assert!(!s.contains(JWT), "JWT leaked: {s}");
        assert!(!s.contains("10.0.0.5"), "IP leaked");
        assert!(!s.contains(CONN), "connection string leaked");
        // Structure / closed-vocabulary preserved (default-deny):
        assert!(s.contains("\"id\":\"call_1\""));
        assert!(s.contains("\"name\":\"alice\""), "message name must not be anonymized");
        assert!(s.contains("\"name\":\"lookup\""), "function name preserved");
        assert!(s.contains("data:image/png;base64,AAAABBBB"), "image data untouched");
        assert!(s.contains("[\"a\",\"b\"]"), "enum values preserved");
        assert!(s.contains("\"role\":\"system\""));
    }

    #[test]
    fn openai_round_trip_through_response_keeps_tool_args_valid_json() {
        let mut req = json!({
            "messages": [
                {"role": "user", "content": format!("token {JWT}")},
                {"role": "assistant", "tool_calls": [
                    {"id": "c1", "type": "function", "function": {
                        "name": "db", "arguments": format!("{{\"dsn\":\"{CONN}\"}}")
                    }}
                ]}
            ]
        });
        let deanon = anonymize_body(ProviderKind::OpenAi, Mode::Full, &mut req);

        // The model echoes tokens it was shown.
        let mut resp = json!({
            "choices": [{"index": 0, "finish_reason": "tool_calls", "message": {
                "role": "assistant",
                "content": "Using [JWT_1] to reach [CONN_STR_1]",
                "tool_calls": [{"id": "c2", "type": "function", "function": {
                    "name": "db", "arguments": "{\"dsn\":\"[CONN_STR_1]\"}"
                }}]
            }}],
            "usage": {"prompt_tokens": 1}
        });
        deanonymize_body(ProviderKind::OpenAi, &mut resp, &deanon);

        let content = resp["choices"][0]["message"]["content"].as_str().unwrap();
        assert!(content.contains(JWT), "JWT not restored: {content}");
        assert!(content.contains(CONN), "conn not restored");

        // The tool-call arguments must remain valid, parseable JSON with the
        // original (potentially special-char-bearing) value restored.
        let args = resp["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"]
            .as_str()
            .unwrap();
        let parsed: Value = serde_json::from_str(args).expect("tool args must stay valid JSON");
        assert_eq!(parsed["dsn"], json!(CONN));
    }

    #[test]
    fn embedded_json_replacement_is_escaped() {
        // A replacement value containing JSON-special chars must be re-escaped so
        // the surrounding embedded JSON stays valid.
        let mut v: Value = json!("{\"q\":\"[X]\"}");
        let mut f = |s: &str| -> Option<String> {
            if s == "[X]" {
                Some("a\"b\\c\nd".to_string())
            } else {
                None
            }
        };
        assert!(walker::map_embedded_json(&mut v, &mut f));
        let outer = v.as_str().unwrap();
        let parsed: Value = serde_json::from_str(outer).expect("must be valid JSON");
        assert_eq!(parsed["q"], json!("a\"b\\c\nd"));
    }

    #[test]
    fn anthropic_response_preserves_thinking_signature() {
        use std::collections::HashMap;
        let mut rev = HashMap::new();
        rev.insert("[JWT_1]".to_string(), "REALJWT".to_string());
        let deanon = dataveil_core::Deanonymizer::from_reverse(&rev);

        let mut resp = json!({
            "content": [
                {"type": "thinking", "thinking": "weighing [JWT_1]", "signature": "SIG_KEEP"},
                {"type": "redacted_thinking", "data": "OPAQUE_KEEP"},
                {"type": "text", "text": "answer uses [JWT_1]"},
                {"type": "tool_use", "id": "tu1", "name": "run", "input": {"q": "[JWT_1]"}}
            ]
        });
        deanonymize_body(ProviderKind::Anthropic, &mut resp, &deanon);

        assert_eq!(resp["content"][0]["signature"], json!("SIG_KEEP"));
        assert_eq!(resp["content"][0]["thinking"], json!("weighing REALJWT"));
        assert_eq!(resp["content"][1]["data"], json!("OPAQUE_KEEP"));
        assert_eq!(resp["content"][2]["text"], json!("answer uses REALJWT"));
        assert_eq!(resp["content"][3]["input"]["q"], json!("REALJWT"));
    }

    #[test]
    fn gemini_handles_both_key_spellings_and_skips_binary() {
        let mut body = json!({
            "contents": [{"role": "user", "parts": [
                {"text": "ip 10.0.0.5"},
                {"inlineData": {"mimeType": "image/png", "data": "BASE64KEEP=="}}
            ]}],
            "system_instruction": {"parts": [{"text": format!("token {JWT}")}]}
        });
        let _ = anonymize_body(ProviderKind::Gemini, Mode::Full, &mut body);
        let s = serde_json::to_string(&body).unwrap();
        assert!(!s.contains("10.0.0.5"));
        assert!(!s.contains(JWT));
        assert!(s.contains("BASE64KEEP=="), "inlineData base64 untouched");
        assert!(s.contains("system_instruction"), "snake_case key preserved");
    }

    #[test]
    fn agent_mode_lets_connection_strings_through() {
        let mut body = json!({
            "messages": [{"role": "user", "content": format!("db {CONN} token {JWT}")}]
        });
        let _ = anonymize_body(ProviderKind::OpenAi, Mode::Agent, &mut body);
        let s = serde_json::to_string(&body).unwrap();
        assert!(s.contains(CONN), "connection string must pass through in agent mode");
        assert!(!s.contains(JWT), "secret still redacted in agent mode");
    }

    #[test]
    fn openai_sse_rewrite_targets_delta_content() {
        let mut data = json!({
            "choices": [{"index": 0, "delta": {"content": "hello [JWT_1]"}}]
        });
        let found = sse_rewrite(ProviderKind::OpenAi, &mut data, &mut |s| {
            s.replace("[JWT_1]", "SECRET")
        });
        assert!(found);
        assert_eq!(data["choices"][0]["delta"]["content"], json!("hello SECRET"));
    }
}
