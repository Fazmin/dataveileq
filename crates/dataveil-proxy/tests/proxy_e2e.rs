//! End-to-end relay tests: a mock upstream impersonates a provider; the proxy
//! sits in front. Verifies secrets are tokenized on the way out, the real key is
//! swapped in, the response is de-anonymized, auth is enforced, and non-
//! generation paths pass through.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use axum::body::Bytes;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use dataveil_proxy::{
    AppConfig, AppState, AuthConfig, ProviderConfig, ProviderKind, Providers, Secret, ServerConfig,
    Store, StoreConfig,
};
use serde_json::{json, Value};

const JWT: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkFBQSJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";

#[derive(Clone, Default)]
struct MockState {
    received: Arc<Mutex<Vec<(HeaderMap, Value)>>>,
}

async fn mock_chat(State(st): State<MockState>, headers: HeaderMap, body: Bytes) -> Json<Value> {
    let v: Value = serde_json::from_slice(&body).unwrap();
    st.received.lock().unwrap().push((headers, v));
    // Echo a token the model "saw" so the proxy must restore it.
    Json(json!({
        "id": "chatcmpl-1", "object": "chat.completion", "created": 1, "model": "gpt-x",
        "choices": [{"index": 0, "finish_reason": "stop", "message": {
            "role": "assistant", "content": "I authenticated with [JWT_1] successfully."
        }}],
        "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}
    }))
}

async fn mock_models(State(st): State<MockState>, headers: HeaderMap) -> Json<Value> {
    st.received.lock().unwrap().push((headers, json!({"path": "models"})));
    Json(json!({"object": "list", "data": [{"id": "gpt-x", "object": "model"}]}))
}

async fn spawn(app: Router) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    addr
}

fn cfg_with_openai(base_url: String) -> AppConfig {
    AppConfig {
        server: ServerConfig::default(),
        providers: Providers {
            openai: Some(ProviderConfig::new(base_url, "test-provider-key")),
            anthropic: None,
            gemini: None,
        },
        auth: AuthConfig {
            client_keys: vec!["dv_test".to_string()],
        },
        store: None,
    }
}

#[tokio::test]
async fn openai_round_trip_anonymizes_request_and_restores_response() {
    let mock_state = MockState::default();
    let mock = Router::new()
        .route("/v1/chat/completions", post(mock_chat))
        .with_state(mock_state.clone());
    let mock_addr = spawn(mock).await;

    let state = AppState::new(cfg_with_openai(format!("http://{mock_addr}"))).await.unwrap();
    let proxy_addr = spawn(dataveil_proxy::build_router(state)).await;

    let client = reqwest::Client::new();
    let resp = client
        .post(format!("http://{proxy_addr}/openai/v1/chat/completions"))
        .header("authorization", "Bearer dv_test")
        .json(&json!({
            "model": "gpt-x",
            "messages": [{"role": "user", "content": format!("my token {JWT}")}]
        }))
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.unwrap();
    let content = body["choices"][0]["message"]["content"].as_str().unwrap();
    assert!(content.contains(JWT), "response not de-anonymized: {content}");

    // The upstream saw the tokenized text and the REAL provider key.
    let recv = mock_state.received.lock().unwrap();
    let (hdrs, sent) = &recv[0];
    let sent_content = sent["messages"][0]["content"].as_str().unwrap();
    assert!(sent_content.contains("[JWT_1]"), "upstream should see a token: {sent_content}");
    assert!(!sent_content.contains(JWT), "raw JWT leaked to upstream");
    assert_eq!(
        hdrs.get("authorization").and_then(|v| v.to_str().ok()),
        Some("Bearer test-provider-key")
    );
    // The client's dv_ key must NOT reach the upstream.
    assert!(!hdrs
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap()
        .contains("dv_test"));
}

#[tokio::test]
async fn rejects_invalid_client_key() {
    // No upstream needed: auth fails before any forward.
    let state = AppState::new(cfg_with_openai("http://127.0.0.1:1".to_string())).await.unwrap();
    let proxy_addr = spawn(dataveil_proxy::build_router(state)).await;

    let client = reqwest::Client::new();
    let resp = client
        .post(format!("http://{proxy_addr}/openai/v1/chat/completions"))
        .header("authorization", "Bearer WRONG")
        .json(&json!({"model": "x", "messages": []}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);
}

async fn mock_chat_stream(headers: HeaderMap, _body: Bytes) -> axum::response::Response {
    // The token [JWT_1] is deliberately SPLIT across two content deltas
    // ("[JW" | "T_1]") to exercise cross-event carry in the StreamDeanonymizer.
    let _ = headers;
    let sse = concat!(
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\"}}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"using [JW\"}}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"T_1] now\"}}]}\n\n",
        "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n",
        "data: [DONE]\n\n",
    );
    ([(axum::http::header::CONTENT_TYPE, "text/event-stream")], sse).into_response()
}

#[tokio::test]
async fn openai_streaming_reassembles_split_token_and_deanonymizes() {
    let mock = Router::new().route("/v1/chat/completions", post(mock_chat_stream));
    let mock_addr = spawn(mock).await;

    let state = AppState::new(cfg_with_openai(format!("http://{mock_addr}"))).await.unwrap();
    let proxy_addr = spawn(dataveil_proxy::build_router(state)).await;

    let client = reqwest::Client::new();
    let resp = client
        .post(format!("http://{proxy_addr}/openai/v1/chat/completions"))
        .header("authorization", "Bearer dv_test")
        .json(&json!({
            "model": "gpt-x", "stream": true,
            "messages": [{"role": "user", "content": format!("token {JWT}")}]
        }))
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), 200);
    assert!(resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap()
        .contains("text/event-stream"));

    let text = resp.text().await.unwrap();
    // Concatenate the streamed content deltas and assert the split token was
    // reassembled and de-anonymized back to the original JWT.
    let mut content = String::new();
    for line in text.lines() {
        if let Some(payload) = line.strip_prefix("data: ") {
            if payload.trim() == "[DONE]" {
                continue;
            }
            if let Ok(v) = serde_json::from_str::<Value>(payload) {
                if let Some(c) = v["choices"][0]["delta"]["content"].as_str() {
                    content.push_str(c);
                }
            }
        }
    }
    assert_eq!(content, format!("using {JWT} now"), "got: {content}");
    assert!(!text.contains("[JWT_1]"), "token leaked to client: {text}");
}

#[tokio::test]
async fn non_generation_path_passes_through_with_swapped_auth() {
    let mock_state = MockState::default();
    let mock = Router::new()
        .route("/v1/models", get(mock_models))
        .with_state(mock_state.clone());
    let mock_addr = spawn(mock).await;

    let state = AppState::new(cfg_with_openai(format!("http://{mock_addr}"))).await.unwrap();
    let proxy_addr = spawn(dataveil_proxy::build_router(state)).await;

    let client = reqwest::Client::new();
    let resp = client
        .get(format!("http://{proxy_addr}/openai/v1/models"))
        .header("authorization", "Bearer dv_test")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["object"], json!("list"));

    let recv = mock_state.received.lock().unwrap();
    let (hdrs, _) = &recv[0];
    assert_eq!(
        hdrs.get("authorization").and_then(|v| v.to_str().ok()),
        Some("Bearer test-provider-key")
    );
}

// base64 of 32 zero bytes (a valid AEAD key for tests).
const ENC_KEY_B64: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

fn temp_db_url() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("sqlite://dv_test_{nanos}.db")
}

#[tokio::test]
async fn sqlite_backend_resolves_tenant_and_enforces_model_allowlist() {
    let mock_state = MockState::default();
    let mock = Router::new()
        .route("/v1/chat/completions", post(mock_chat))
        .with_state(mock_state.clone());
    let mock_addr = spawn(mock).await;

    let db = temp_db_url();
    let store_cfg = StoreConfig {
        enabled: true,
        database_url: db.clone(),
        pepper: Secret::new("unit-test-pepper"),
        encryption_key: Secret::new(ENC_KEY_B64),
    };

    // Seed the store the way the admin CLI would.
    let store = Store::from_config(&store_cfg).await.unwrap();
    let tenant = store.create_tenant("acme").await.unwrap();
    store
        .set_provider_key(&tenant, ProviderKind::OpenAi, "sk-real-key")
        .await
        .unwrap();
    store
        .set_allowed_models(&tenant, &["gpt-x".to_string()])
        .await
        .unwrap();
    let (_id, raw_key) = store.issue_client_key(&tenant, None).await.unwrap();

    let cfg = AppConfig {
        server: ServerConfig::default(),
        providers: Providers {
            openai: Some(ProviderConfig::endpoint(format!("http://{mock_addr}"))),
            anthropic: None,
            gemini: None,
        },
        auth: AuthConfig::default(),
        store: Some(store_cfg),
    };
    let state = AppState::new(cfg).await.unwrap();
    let proxy_addr = spawn(dataveil_proxy::build_router(state)).await;
    let client = reqwest::Client::new();

    // Allowed model + valid issued key → 200, upstream sees the decrypted real key.
    let ok = client
        .post(format!("http://{proxy_addr}/openai/v1/chat/completions"))
        .header("authorization", format!("Bearer {raw_key}"))
        .json(&json!({"model": "gpt-x", "messages": [{"role": "user", "content": format!("token {JWT}")}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), 200);
    {
        let recv = mock_state.received.lock().unwrap();
        let (hdrs, sent) = recv.last().unwrap();
        assert_eq!(
            hdrs.get("authorization").and_then(|v| v.to_str().ok()),
            Some("Bearer sk-real-key")
        );
        assert!(sent["messages"][0]["content"]
            .as_str()
            .unwrap()
            .contains("[JWT_1]"));
    }

    // Disallowed model → 403, never forwarded.
    let forbidden = client
        .post(format!("http://{proxy_addr}/openai/v1/chat/completions"))
        .header("authorization", format!("Bearer {raw_key}"))
        .json(&json!({"model": "not-allowed", "messages": []}))
        .send()
        .await
        .unwrap();
    assert_eq!(forbidden.status(), 403);

    // Unknown client key → 401.
    let unauthorized = client
        .post(format!("http://{proxy_addr}/openai/v1/chat/completions"))
        .header("authorization", "Bearer dv_live_unknown")
        .json(&json!({"model": "gpt-x", "messages": []}))
        .send()
        .await
        .unwrap();
    assert_eq!(unauthorized.status(), 401);

    let _ = std::fs::remove_file(db.trim_start_matches("sqlite://"));
}
