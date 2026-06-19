//! The relay: authenticate the caller (config or SQLite), enforce per-tenant
//! model allowlist + token budget, anonymize the request, swap in the real
//! provider key, forward, then de-anonymize the (streaming or non-streaming)
//! response and record token usage.

use axum::body::{Body, Bytes};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::Response;
use dataveil_core::{Deanonymizer, Mode};
use dataveil_providers::{anonymize_body, deanonymize_body, ProviderKind};
use reqwest::RequestBuilder;
use serde_json::Value;

use crate::config::{AppConfig, ProviderConfig};
use crate::error::AppError;
use crate::state::AppState;
use crate::stream::UsageSink;

pub async fn proxy(
    state: AppState,
    kind: ProviderKind,
    rest: String,
    method: Method,
    query: Option<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, AppError> {
    // --- Authenticate the caller first (don't reveal config state pre-auth) ---
    let client_key =
        extract_client_key(kind, &headers, query.as_deref()).ok_or(AppError::Unauthorized)?;
    let resolved = state.keystore.resolve(kind, &client_key).await?;

    // base_url always comes from config (operator-controlled endpoints).
    let provider_cfg = state
        .cfg
        .provider(kind)
        .ok_or(AppError::ProviderNotConfigured(kind.as_str()))?;

    // --- Per-tenant request rate limit (fixed 60s window) ---
    if let Some(rate) = &state.rate {
        if !rate.allow(&resolved.tenant_id).await {
            return Err(AppError::RateLimited);
        }
    }

    // --- Per-tenant token budget pre-check (best-effort; up to cache-TTL stale) ---
    if let Some(budget) = resolved.token_budget {
        if resolved.tokens_used >= budget {
            return Err(AppError::QuotaExceeded);
        }
    }

    let mode = resolve_mode(&state.cfg, &headers);

    // --- Anonymize the request body for generation endpoints ---
    let mut deanon = Deanonymizer::default();
    let out_body: Bytes = if is_generation_family(kind, &rest) {
        let mut val: Value = serde_json::from_slice(&body)
            .map_err(|_| AppError::BadRequest("malformed JSON request body"))?;

        // Per-tenant model allowlist.
        if let Some(allowed) = &resolved.allowed_models {
            if let Some(model) = requested_model(kind, &rest, &val) {
                if !allowed.iter().any(|m| m == model) {
                    return Err(AppError::Forbidden("requested model is not allowed for this tenant"));
                }
            }
        }

        deanon = anonymize_body(kind, mode, &mut val);
        let bytes = serde_json::to_vec(&val).map_err(|e| AppError::Internal(e.to_string()))?;
        Bytes::from(bytes)
    } else {
        body
    };

    // --- Forward to the provider with the real key ---
    let url = build_upstream_url(provider_cfg, &rest, kind, query.as_deref());
    let mut req = state.http.request(method, &url).body(out_body);
    req = req.headers(forward_request_headers(&headers));
    req = apply_provider_auth(req, kind, &resolved.provider_key, &headers);

    let resp = req.send().await.map_err(AppError::Upstream)?;
    let status = resp.status();
    let content_type = resp.headers().get(header::CONTENT_TYPE).cloned();

    // --- Streaming response: de-anonymize lazily, account usage from the stream ---
    if status.is_success() && is_event_stream(content_type.as_ref()) {
        let sink = resolved
            .persistent
            .then(|| UsageSink::new(state.keystore.clone(), resolved.tenant_id.clone()));
        return Ok(crate::stream::relay_sse(kind, status, content_type, resp, deanon, sink));
    }

    let resp_bytes = resp.bytes().await.map_err(AppError::Upstream)?;

    // --- De-anonymize JSON responses (bracketed-only; safe on error bodies too) ---
    let final_bytes = if is_json(content_type.as_ref()) {
        match serde_json::from_slice::<Value>(&resp_bytes) {
            Ok(mut v) => {
                if !deanon.is_empty() {
                    deanonymize_body(kind, &mut v, &deanon);
                }
                // Best-effort token accounting from the response usage.
                if resolved.persistent && status.is_success() {
                    let tokens = extract_total_tokens(kind, &v);
                    if tokens > 0 {
                        state.keystore.account_tokens(&resolved.tenant_id, tokens).await;
                    }
                }
                match serde_json::to_vec(&v) {
                    Ok(b) => Bytes::from(b),
                    Err(_) => resp_bytes,
                }
            }
            Err(_) => resp_bytes,
        }
    } else {
        resp_bytes
    };

    build_response(status, content_type, final_bytes)
}

/// Endpoints whose JSON body we anonymize (and whose response we de-anonymize).
fn is_generation_family(kind: ProviderKind, rest: &str) -> bool {
    match kind {
        ProviderKind::OpenAi => rest == "v1/chat/completions",
        ProviderKind::Anthropic => rest == "v1/messages",
        ProviderKind::Gemini => {
            rest.contains(":generateContent") || rest.contains(":streamGenerateContent")
        }
    }
}

/// The model id the caller requested (for the allowlist check). For OpenAI/
/// Anthropic it's `body.model`; for Gemini it's the `{model}` path segment.
fn requested_model<'a>(kind: ProviderKind, rest: &'a str, body: &'a Value) -> Option<&'a str> {
    match kind {
        ProviderKind::Gemini => {
            let after = rest.split("models/").nth(1)?;
            after.split(':').next().filter(|s| !s.is_empty())
        }
        _ => body.get("model").and_then(Value::as_str),
    }
}

/// Total tokens billed, per provider, from a non-streaming response.
fn extract_total_tokens(kind: ProviderKind, v: &Value) -> i64 {
    match kind {
        ProviderKind::OpenAi => v
            .get("usage")
            .and_then(|u| u.get("total_tokens"))
            .and_then(Value::as_i64)
            .unwrap_or(0),
        ProviderKind::Anthropic => {
            let u = v.get("usage");
            let inp = u
                .and_then(|u| u.get("input_tokens"))
                .and_then(Value::as_i64)
                .unwrap_or(0);
            let out = u
                .and_then(|u| u.get("output_tokens"))
                .and_then(Value::as_i64)
                .unwrap_or(0);
            inp + out
        }
        ProviderKind::Gemini => v
            .get("usageMetadata")
            .and_then(|u| u.get("totalTokenCount"))
            .and_then(Value::as_i64)
            .unwrap_or(0),
    }
}

fn is_event_stream(content_type: Option<&HeaderValue>) -> bool {
    content_type
        .and_then(|v| v.to_str().ok())
        .map(|s| s.contains("text/event-stream"))
        .unwrap_or(false)
}

fn resolve_mode(cfg: &AppConfig, headers: &HeaderMap) -> Mode {
    match headers.get("x-dataveil-mode").and_then(|v| v.to_str().ok()) {
        Some(v) if v.eq_ignore_ascii_case("agent") => Mode::Agent,
        Some(v) if v.eq_ignore_ascii_case("full") => Mode::Full,
        _ => cfg.server.default_mode.into(),
    }
}

fn build_upstream_url(
    provider: &ProviderConfig,
    rest: &str,
    kind: ProviderKind,
    query: Option<&str>,
) -> String {
    let mut url = format!("{}/{}", provider.base_url.trim_end_matches('/'), rest);
    let mut q = sanitized_query(kind, query);
    // Gemini streaming must use SSE framing so the streaming de-anonymizer can
    // parse one complete JSON per event; force it if absent.
    if kind == ProviderKind::Gemini
        && rest.contains(":streamGenerateContent")
        && !q.split('&').any(|kv| kv.starts_with("alt="))
    {
        if !q.is_empty() {
            q.push('&');
        }
        q.push_str("alt=sse");
    }
    if !q.is_empty() {
        url.push('?');
        url.push_str(&q);
    }
    url
}

/// Strip the client's API key and our control params from the forwarded query.
fn sanitized_query(_kind: ProviderKind, query: Option<&str>) -> String {
    let Some(q) = query else {
        return String::new();
    };
    q.split('&')
        .filter(|kv| {
            let name = kv.split('=').next().unwrap_or("");
            !matches!(name, "key" | "dataveil_mode" | "dataveil_key")
        })
        .collect::<Vec<_>>()
        .join("&")
}

const DROP_REQUEST_HEADERS: &[&str] = &[
    "host",
    "authorization",
    "x-api-key",
    "x-goog-api-key",
    "x-dataveil-key",
    "x-dataveil-mode",
    "content-length",
    "connection",
    "transfer-encoding",
    "accept-encoding",
    "keep-alive",
    "proxy-authorization",
    "te",
    "trailer",
    "upgrade",
];

fn forward_request_headers(incoming: &HeaderMap) -> HeaderMap {
    let mut out = HeaderMap::new();
    for (name, val) in incoming.iter() {
        if DROP_REQUEST_HEADERS.contains(&name.as_str()) {
            continue;
        }
        out.append(name.clone(), val.clone());
    }
    out
}

fn apply_provider_auth(
    req: RequestBuilder,
    kind: ProviderKind,
    provider_key: &str,
    incoming: &HeaderMap,
) -> RequestBuilder {
    match kind {
        ProviderKind::OpenAi => req.header(header::AUTHORIZATION, format!("Bearer {provider_key}")),
        ProviderKind::Anthropic => {
            let mut req = req.header("x-api-key", provider_key);
            if !incoming.contains_key("anthropic-version") {
                req = req.header("anthropic-version", "2023-06-01");
            }
            req
        }
        ProviderKind::Gemini => req.header("x-goog-api-key", provider_key),
    }
}

fn extract_client_key(
    kind: ProviderKind,
    headers: &HeaderMap,
    query: Option<&str>,
) -> Option<String> {
    if let Some(v) = header_str(headers, "x-dataveil-key") {
        return Some(v);
    }
    match kind {
        ProviderKind::OpenAi => bearer(headers),
        ProviderKind::Anthropic => header_str(headers, "x-api-key").or_else(|| bearer(headers)),
        ProviderKind::Gemini => header_str(headers, "x-goog-api-key")
            .or_else(|| query.and_then(|q| query_param(q, "key"))),
    }
}

fn header_str(h: &HeaderMap, name: &str) -> Option<String> {
    h.get(name).and_then(|v| v.to_str().ok()).map(str::to_string)
}

fn bearer(h: &HeaderMap) -> Option<String> {
    h.get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(str::to_string)
}

fn query_param(q: &str, name: &str) -> Option<String> {
    q.split('&').find_map(|kv| {
        let mut it = kv.splitn(2, '=');
        if it.next() == Some(name) {
            it.next().map(str::to_string)
        } else {
            None
        }
    })
}

fn is_json(content_type: Option<&HeaderValue>) -> bool {
    content_type
        .and_then(|v| v.to_str().ok())
        .map(|s| s.contains("json"))
        .unwrap_or(false)
}

fn build_response(
    status: StatusCode,
    content_type: Option<HeaderValue>,
    body: Bytes,
) -> Result<Response, AppError> {
    let ct = content_type.unwrap_or_else(|| HeaderValue::from_static("application/json"));
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, ct)
        .body(Body::from(body))
        .map_err(|e| AppError::Internal(e.to_string()))
}
