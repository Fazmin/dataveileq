//! Resolves a presented client key to a tenant + the real provider key, behind a
//! short-TTL cache. Two backends: `Config` (single-operator, keys from config)
//! and `Sqlite` (multi-tenant store).

use std::sync::Arc;
use std::time::Duration;

use dataveil_providers::ProviderKind;
use moka::future::Cache;

use crate::config::AppConfig;
use crate::error::AppError;
use crate::store::Store;

/// The outcome of authenticating a request.
#[derive(Clone)]
pub struct Resolved {
    /// The real upstream provider API key (exposed for forwarding only).
    pub provider_key: String,
    /// Tenant id (`"config"` for the config backend) — used for usage accounting.
    pub tenant_id: String,
    /// `Some(list)` restricts which models this tenant may call.
    pub allowed_models: Option<Vec<String>>,
    /// `Some(n)` caps total tokens for this tenant.
    pub token_budget: Option<i64>,
    /// Tokens already consumed (may be up to the cache TTL stale).
    pub tokens_used: i64,
    /// Whether usage should be persisted (true for the SQLite backend).
    pub persistent: bool,
}

#[derive(Clone)]
pub enum KeyStore {
    Config(Arc<ConfigKeys>),
    Sqlite {
        store: Store,
        cache: Cache<String, Arc<Resolved>>,
    },
}

pub struct ConfigKeys {
    client_keys: Vec<String>,
    openai: Option<String>,
    anthropic: Option<String>,
    gemini: Option<String>,
}

impl KeyStore {
    /// Build the config backend from inline config (client keys + provider keys).
    pub fn from_config(cfg: &AppConfig) -> Self {
        let get = |p: ProviderKind| {
            cfg.provider(p)
                .and_then(|c| c.api_key.as_ref())
                .map(|s| s.expose().to_string())
        };
        KeyStore::Config(Arc::new(ConfigKeys {
            client_keys: cfg.auth.client_keys.clone(),
            openai: get(ProviderKind::OpenAi),
            anthropic: get(ProviderKind::Anthropic),
            gemini: get(ProviderKind::Gemini),
        }))
    }

    /// Build the SQLite backend.
    pub fn from_store(store: Store) -> Self {
        let cache = Cache::builder()
            .max_capacity(10_000)
            .time_to_live(Duration::from_secs(60))
            .build();
        KeyStore::Sqlite { store, cache }
    }

    pub async fn resolve(&self, kind: ProviderKind, presented: &str) -> Result<Resolved, AppError> {
        match self {
            KeyStore::Config(c) => {
                if !c.client_keys.iter().any(|k| k == presented) {
                    return Err(AppError::Unauthorized);
                }
                let provider_key = match kind {
                    ProviderKind::OpenAi => c.openai.clone(),
                    ProviderKind::Anthropic => c.anthropic.clone(),
                    ProviderKind::Gemini => c.gemini.clone(),
                }
                .ok_or(AppError::ProviderNotConfigured(kind.as_str()))?;
                Ok(Resolved {
                    provider_key,
                    tenant_id: "config".to_string(),
                    allowed_models: None,
                    token_budget: None,
                    tokens_used: 0,
                    persistent: false,
                })
            }
            KeyStore::Sqlite { store, cache } => {
                let cache_key = format!("{}|{}", kind.as_str(), presented);
                if let Some(r) = cache.get(&cache_key).await {
                    return Ok((*r).clone());
                }
                let db = store
                    .resolve(presented, kind)
                    .await
                    .map_err(|e| AppError::Internal(e.to_string()))?
                    .ok_or(AppError::Unauthorized)?;
                let provider_key = db
                    .provider_key
                    .ok_or(AppError::ProviderNotConfigured(kind.as_str()))?;
                let resolved = Resolved {
                    provider_key,
                    tenant_id: db.tenant_id,
                    allowed_models: db.allowed_models,
                    token_budget: db.token_budget,
                    tokens_used: db.tokens_used,
                    persistent: true,
                };
                cache.insert(cache_key, Arc::new(resolved.clone())).await;
                Ok(resolved)
            }
        }
    }

    /// Persist token usage for a tenant (no-op for the config backend).
    pub async fn account_tokens(&self, tenant_id: &str, tokens: i64) {
        if let KeyStore::Sqlite { store, .. } = self {
            if tokens > 0 {
                if let Err(e) = store.add_tokens_used(tenant_id, tokens).await {
                    tracing::warn!(error = %e, "failed to record token usage");
                }
            }
        }
    }
}
