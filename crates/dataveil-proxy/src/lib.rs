//! # dataveil-proxy
//!
//! The anonymizing LLM gateway: native passthrough routes per provider that
//! anonymize request text, forward to the real provider with a server-held key,
//! and de-anonymize the response.

pub mod config;
pub mod error;
pub mod forward;
pub mod keystore;
pub mod routes;
pub mod state;
pub mod store;
pub mod stream;

pub use config::{AppConfig, AuthConfig, ProviderConfig, Providers, Secret, ServerConfig, StoreConfig};
pub use error::AppError;
pub use dataveil_providers::ProviderKind;
pub use keystore::KeyStore;
pub use routes::build_router;
pub use state::AppState;
pub use store::Store;
