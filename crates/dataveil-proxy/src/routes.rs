//! Router wiring: native passthrough routes per provider plus health checks.
//! Clients point each provider's SDK `base_url` at `/<provider>` and authenticate
//! with a proxy-issued `dv_…` key.

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, RawQuery, State};
use axum::http::{HeaderMap, Method};
use axum::response::Response;
use axum::routing::{any, get};
use axum::Router;
use dataveil_providers::ProviderKind;

use crate::error::AppError;
use crate::forward;
use crate::state::AppState;

pub fn build_router(state: AppState) -> Router {
    let limit = state.cfg.server.max_body_bytes;
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/readyz", get(|| async { "ok" }))
        .route("/openai/{*rest}", any(openai_handler))
        .route("/anthropic/{*rest}", any(anthropic_handler))
        .route("/gemini/{*rest}", any(gemini_handler))
        .layer(DefaultBodyLimit::max(limit))
        .layer(tower_http::trace::TraceLayer::new_for_http())
        .with_state(state)
}

async fn openai_handler(
    State(state): State<AppState>,
    Path(rest): Path<String>,
    method: Method,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, AppError> {
    forward::proxy(state, ProviderKind::OpenAi, rest, method, query, headers, body).await
}

async fn anthropic_handler(
    State(state): State<AppState>,
    Path(rest): Path<String>,
    method: Method,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, AppError> {
    forward::proxy(state, ProviderKind::Anthropic, rest, method, query, headers, body).await
}

async fn gemini_handler(
    State(state): State<AppState>,
    Path(rest): Path<String>,
    method: Method,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, AppError> {
    forward::proxy(state, ProviderKind::Gemini, rest, method, query, headers, body).await
}
