//! Streaming SSE relay: lazily de-anonymizes the upstream event stream without
//! buffering the whole body, and records token usage from the stream's usage
//! events.
//!
//! Pipeline: `reqwest bytes_stream()` -> `eventsource-stream` (SSE *framing*
//! reassembly across TCP chunks) -> per-provider delta extraction fed through the
//! [`StreamDeanonymizer`] (handles tokens split across *events*) -> re-serialized
//! event -> axum `Body` stream. Replacement values are always emitted through
//! `serde_json`, so any `"`/`\`/newline in a restored secret stays JSON-escaped
//! and never breaks SSE framing.

use axum::body::{Body, Bytes};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use dataveil_core::Deanonymizer;
use dataveil_providers::{sse_rewrite, ProviderKind};
use eventsource_stream::Eventsource;
use futures::StreamExt;
use serde_json::{json, Value};

use crate::keystore::KeyStore;

/// Records streamed token usage for a tenant (SQLite backend only).
#[derive(Clone)]
pub struct UsageSink {
    keystore: KeyStore,
    tenant_id: String,
}

impl UsageSink {
    pub fn new(keystore: KeyStore, tenant_id: String) -> Self {
        Self { keystore, tenant_id }
    }
    async fn account(&self, tokens: i64) {
        self.keystore.account_tokens(&self.tenant_id, tokens).await;
    }
}

#[derive(Default)]
struct UsageAccum {
    total: i64, // OpenAI/Gemini absolute total (take max across chunks)
    anth_in: i64,
    anth_out: i64,
}

impl UsageAccum {
    fn observe(&mut self, kind: ProviderKind, v: &Value) {
        match kind {
            ProviderKind::OpenAi => {
                if let Some(t) = v.get("usage").and_then(|u| u.get("total_tokens")).and_then(Value::as_i64) {
                    self.total = self.total.max(t);
                }
            }
            ProviderKind::Gemini => {
                if let Some(t) = v
                    .get("usageMetadata")
                    .and_then(|u| u.get("totalTokenCount"))
                    .and_then(Value::as_i64)
                {
                    self.total = self.total.max(t);
                }
            }
            ProviderKind::Anthropic => match v.get("type").and_then(Value::as_str) {
                Some("message_start") => {
                    if let Some(t) = v
                        .pointer("/message/usage/input_tokens")
                        .and_then(Value::as_i64)
                    {
                        self.anth_in = t;
                    }
                }
                Some("message_delta") => {
                    if let Some(t) = v.pointer("/usage/output_tokens").and_then(Value::as_i64) {
                        self.anth_out = t;
                    }
                }
                _ => {}
            },
        }
    }

    fn total(&self, kind: ProviderKind) -> i64 {
        match kind {
            ProviderKind::Anthropic => self.anth_in + self.anth_out,
            _ => self.total,
        }
    }
}

pub fn relay_sse(
    kind: ProviderKind,
    status: StatusCode,
    content_type: Option<HeaderValue>,
    upstream: reqwest::Response,
    deanon: Deanonymizer,
    usage: Option<UsageSink>,
) -> Response {
    let mut sd = deanon.stream();
    let events = upstream.bytes_stream().eventsource();

    let out = async_stream::stream! {
        let mut accum = UsageAccum::default();
        futures::pin_mut!(events);
        while let Some(ev) = events.next().await {
            match ev {
                Ok(event) => {
                    let data = event.data;
                    if data.trim() == "[DONE]" {
                        let tail = sd.finish();
                        if !tail.is_empty() {
                            yield Ok::<Bytes, std::io::Error>(synth_text_event(kind, &tail));
                        }
                        yield Ok(Bytes::from_static(b"data: [DONE]\n\n"));
                        continue;
                    }
                    match serde_json::from_str::<Value>(&data) {
                        Ok(mut v) => {
                            accum.observe(kind, &v);
                            sse_rewrite(kind, &mut v, &mut |s| sd.push(s));
                            let reser = serde_json::to_string(&v).unwrap_or(data);
                            yield Ok(Bytes::from(reframe(&event.event, &reser)));
                        }
                        Err(_) => yield Ok(Bytes::from(reframe(&event.event, &data))),
                    }
                }
                Err(_) => {
                    let tail = sd.finish();
                    if !tail.is_empty() {
                        yield Ok(synth_text_event(kind, &tail));
                    }
                    yield Ok(Bytes::from(synth_error_event(kind)));
                    if let Some(sink) = &usage {
                        sink.account(accum.total(kind)).await;
                    }
                    return;
                }
            }
        }
        let tail = sd.finish();
        if !tail.is_empty() {
            yield Ok(synth_text_event(kind, &tail));
        }
        if let Some(sink) = &usage {
            sink.account(accum.total(kind)).await;
        }
    };

    let ct = content_type.unwrap_or_else(|| HeaderValue::from_static("text/event-stream"));
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, ct)
        .header(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"))
        .body(Body::from_stream(out))
        .unwrap_or_else(|_| {
            (StatusCode::INTERNAL_SERVER_ERROR, "stream build error").into_response()
        })
}

/// Re-emit an SSE event, preserving the `event:` name line when present
/// (Anthropic uses typed events; OpenAI/Gemini are data-only).
fn reframe(event_name: &str, data: &str) -> String {
    if event_name.is_empty() {
        format!("data: {data}\n\n")
    } else {
        format!("event: {event_name}\ndata: {data}\n\n")
    }
}

/// Emit leftover carry text (rare; only on end-of-stream mid-token) as a
/// provider-shaped delta event.
fn synth_text_event(kind: ProviderKind, text: &str) -> Bytes {
    let (event_name, value) = match kind {
        ProviderKind::OpenAi => (
            "",
            json!({"choices": [{"index": 0, "delta": {"content": text}}]}),
        ),
        ProviderKind::Anthropic => (
            "content_block_delta",
            json!({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": text}}),
        ),
        ProviderKind::Gemini => (
            "",
            json!({"candidates": [{"content": {"role": "model", "parts": [{"text": text}]}}]}),
        ),
    };
    Bytes::from(reframe(event_name, &value.to_string()))
}

fn synth_error_event(kind: ProviderKind) -> String {
    match kind {
        ProviderKind::Anthropic => {
            let v = json!({"type": "error", "error": {"type": "api_error", "message": "upstream stream interrupted"}});
            reframe("error", &v.to_string())
        }
        ProviderKind::OpenAi => {
            let v = json!({"error": {"type": "dataveil_proxy_error", "message": "upstream stream interrupted"}});
            reframe("", &v.to_string())
        }
        ProviderKind::Gemini => {
            let v = json!({"error": {"status": "UNAVAILABLE", "message": "upstream stream interrupted"}});
            reframe("", &v.to_string())
        }
    }
}
