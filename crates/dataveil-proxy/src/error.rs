//! Proxy error type. Error messages are deliberately generic — they never embed
//! the request body, provider keys, or secret values (avoids log/response leaks).

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};

#[derive(Debug)]
pub enum AppError {
    Unauthorized,
    ProviderNotConfigured(&'static str),
    /// Generic 400 — the caller-supplied message must NOT contain request content.
    BadRequest(&'static str),
    Forbidden(&'static str),
    QuotaExceeded,
    RateLimited,
    Upstream(reqwest::Error),
    Internal(String),
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let (code, message) = match self {
            AppError::Unauthorized => (StatusCode::UNAUTHORIZED, "invalid or missing client key".to_string()),
            AppError::ProviderNotConfigured(p) => (
                StatusCode::BAD_GATEWAY,
                format!("provider `{p}` is not configured on this proxy"),
            ),
            AppError::BadRequest(m) => (StatusCode::BAD_REQUEST, m.to_string()),
            AppError::Forbidden(m) => (StatusCode::FORBIDDEN, m.to_string()),
            AppError::QuotaExceeded => (
                StatusCode::TOO_MANY_REQUESTS,
                "tenant token budget exceeded".to_string(),
            ),
            AppError::RateLimited => (
                StatusCode::TOO_MANY_REQUESTS,
                "rate limit exceeded; slow down".to_string(),
            ),
            AppError::Upstream(e) => {
                tracing::warn!(error = %e, "upstream request failed");
                (StatusCode::BAD_GATEWAY, "upstream request failed".to_string())
            }
            AppError::Internal(detail) => {
                tracing::error!(detail = %detail, "internal proxy error");
                (StatusCode::INTERNAL_SERVER_ERROR, "internal proxy error".to_string())
            }
        };
        let body = serde_json::json!({ "error": { "type": "dataveil_proxy_error", "message": message } });
        (code, axum::Json(body)).into_response()
    }
}
