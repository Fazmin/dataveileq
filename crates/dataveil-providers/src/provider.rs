//! Provider selection and dispatch over the per-provider walkers.

use serde_json::Value;

use crate::walker::LeafFn;
use crate::{anthropic, gemini, openai};

/// Which upstream provider a request targets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProviderKind {
    OpenAi,
    Anthropic,
    Gemini,
}

impl ProviderKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ProviderKind::OpenAi => "openai",
            ProviderKind::Anthropic => "anthropic",
            ProviderKind::Gemini => "gemini",
        }
    }
}

/// Apply `f` to every anonymizable free-text leaf of a request body.
pub fn walk_request(kind: ProviderKind, body: &mut Value, f: &mut LeafFn<'_>) -> bool {
    match kind {
        ProviderKind::OpenAi => openai::request(body, f),
        ProviderKind::Anthropic => anthropic::request(body, f),
        ProviderKind::Gemini => gemini::request(body, f),
    }
}

/// Apply `f` to every de-anonymizable free-text leaf of a (non-streaming) response body.
pub fn walk_response(kind: ProviderKind, body: &mut Value, f: &mut LeafFn<'_>) -> bool {
    match kind {
        ProviderKind::OpenAi => openai::response(body, f),
        ProviderKind::Anthropic => anthropic::response(body, f),
        ProviderKind::Gemini => gemini::response(body, f),
    }
}

/// Rewrite the text-bearing delta fields of one parsed SSE event's `data` JSON.
pub fn sse_rewrite(
    kind: ProviderKind,
    data: &mut Value,
    f: &mut dyn FnMut(&str) -> String,
) -> bool {
    match kind {
        ProviderKind::OpenAi => openai::sse_rewrite(data, f),
        ProviderKind::Anthropic => anthropic::sse_rewrite(data, f),
        ProviderKind::Gemini => gemini::sse_rewrite(data, f),
    }
}
