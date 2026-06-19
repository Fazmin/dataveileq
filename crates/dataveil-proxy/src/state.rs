//! Shared application state: parsed config, one pooled HTTP client, and the
//! resolved key store (config- or SQLite-backed).

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;

use moka::future::Cache;

use crate::config::AppConfig;
use crate::keystore::KeyStore;
use crate::store::Store;

/// A simple per-key fixed-window (60s) request limiter, backed by moka TTL.
#[derive(Clone)]
pub struct RateLimiter {
    cache: Cache<String, Arc<AtomicU32>>,
    limit: u32,
}

impl RateLimiter {
    fn new(limit: u32) -> Self {
        Self {
            cache: Cache::builder()
                .time_to_live(Duration::from_secs(60))
                .max_capacity(100_000)
                .build(),
            limit,
        }
    }

    /// Returns false when the key has exceeded its quota for the current window.
    pub async fn allow(&self, key: &str) -> bool {
        let counter = self
            .cache
            .get_with(key.to_string(), async { Arc::new(AtomicU32::new(0)) })
            .await;
        counter.fetch_add(1, Ordering::Relaxed) < self.limit
    }
}

#[derive(Clone)]
pub struct AppState {
    pub cfg: Arc<AppConfig>,
    /// One pooled client, shared (cloned) per request: keep-alive + HTTP/2 to each
    /// provider; `tcp_nodelay` cuts first-token latency.
    pub http: reqwest::Client,
    pub keystore: KeyStore,
    pub rate: Option<RateLimiter>,
}

impl AppState {
    pub async fn new(cfg: AppConfig) -> anyhow::Result<Self> {
        let http = reqwest::Client::builder()
            .pool_idle_timeout(Duration::from_secs(90))
            .tcp_nodelay(true)
            .build()?;

        let rate = (cfg.server.rpm_per_tenant > 0).then(|| RateLimiter::new(cfg.server.rpm_per_tenant));

        let keystore = if cfg.store_enabled() {
            let store_cfg = cfg.store.as_ref().expect("store_enabled implies store config");
            let store = Store::from_config(store_cfg).await?;
            tracing::info!("auth: SQLite multi-tenant store enabled");
            KeyStore::from_store(store)
        } else {
            tracing::info!("auth: config-based client keys");
            KeyStore::from_config(&cfg)
        };

        Ok(Self {
            cfg: Arc::new(cfg),
            http,
            keystore,
            rate,
        })
    }
}
