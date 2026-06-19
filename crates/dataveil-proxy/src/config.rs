//! Proxy configuration (figment: layered defaults -> TOML file -> `DATAVEIL_` env).
//!
//! Provider **base URLs** always live here (the operator decides endpoints, incl.
//! Azure/Vertex overrides). Provider **API keys** and **client keys** live here
//! only in the simple single-operator "config" auth mode; when `[store]` is
//! enabled they live in SQLite per tenant (see [`crate::store`]).

use dataveil_core::Mode;
use dataveil_providers::ProviderKind;
use serde::Deserialize;

/// A redacting secret string: never reveals its value via `Debug`, so it can't
/// leak into logs. (Provider keys at rest are additionally AEAD-encrypted in the
/// SQLite store.)
#[derive(Clone, Deserialize)]
#[serde(transparent)]
pub struct Secret(String);

impl Secret {
    pub fn new(s: impl Into<String>) -> Self {
        Self(s.into())
    }
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(***)")
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct AppConfig {
    #[serde(default)]
    pub server: ServerConfig,
    #[serde(default)]
    pub providers: Providers,
    #[serde(default)]
    pub auth: AuthConfig,
    /// When present and `enabled`, tenants/keys come from SQLite instead of `auth`/provider keys.
    #[serde(default)]
    pub store: Option<StoreConfig>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ServerConfig {
    #[serde(default = "default_bind")]
    pub bind: String,
    #[serde(default = "default_body")]
    pub max_body_bytes: usize,
    #[serde(default)]
    pub default_mode: ModeCfg,
    /// Requests per 60s window per tenant (0 = unlimited).
    #[serde(default)]
    pub rpm_per_tenant: u32,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind: default_bind(),
            max_body_bytes: default_body(),
            default_mode: ModeCfg::default(),
            rpm_per_tenant: 0,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ModeCfg {
    #[default]
    Full,
    Agent,
}

impl From<ModeCfg> for Mode {
    fn from(m: ModeCfg) -> Self {
        match m {
            ModeCfg::Full => Mode::Full,
            ModeCfg::Agent => Mode::Agent,
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Providers {
    pub openai: Option<ProviderConfig>,
    pub anthropic: Option<ProviderConfig>,
    pub gemini: Option<ProviderConfig>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ProviderConfig {
    pub base_url: String,
    /// Used only in config auth mode; in store mode the key comes from SQLite.
    #[serde(default)]
    pub api_key: Option<Secret>,
}

impl ProviderConfig {
    /// Endpoint + inline key (config auth mode).
    pub fn new(base_url: impl Into<String>, api_key: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into(),
            api_key: Some(Secret::new(api_key)),
        }
    }
    /// Endpoint only (store auth mode supplies the key).
    pub fn endpoint(base_url: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into(),
            api_key: None,
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct AuthConfig {
    /// Accepted client (`dv_…`) keys for config auth mode.
    #[serde(default)]
    pub client_keys: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct StoreConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_db")]
    pub database_url: String,
    /// Server pepper for HMAC-indexing client keys.
    pub pepper: Secret,
    /// Base64-encoded 32-byte AEAD key for encrypting provider keys at rest.
    pub encryption_key: Secret,
}

fn default_bind() -> String {
    "127.0.0.1:8080".into()
}
fn default_body() -> usize {
    25 * 1024 * 1024
}
fn default_db() -> String {
    "sqlite://dataveil.db".into()
}

impl AppConfig {
    /// Load from `$DATAVEIL_CONFIG` (default `dataveil.toml`) plus `DATAVEIL_` env vars.
    pub fn load() -> anyhow::Result<Self> {
        use figment::{
            providers::{Env, Format, Toml},
            Figment,
        };
        let path = std::env::var("DATAVEIL_CONFIG").unwrap_or_else(|_| "dataveil.toml".into());
        let cfg = Figment::new()
            .merge(Toml::file(path))
            .merge(Env::prefixed("DATAVEIL_").split("__"))
            .extract()?;
        Ok(cfg)
    }

    pub fn provider(&self, kind: ProviderKind) -> Option<&ProviderConfig> {
        match kind {
            ProviderKind::OpenAi => self.providers.openai.as_ref(),
            ProviderKind::Anthropic => self.providers.anthropic.as_ref(),
            ProviderKind::Gemini => self.providers.gemini.as_ref(),
        }
    }

    /// Whether the SQLite-backed multi-tenant store is enabled.
    pub fn store_enabled(&self) -> bool {
        self.store.as_ref().map(|s| s.enabled).unwrap_or(false)
    }
}
