//! SQLite-backed multi-tenant store: tenants, client keys (HMAC-indexed), and
//! provider keys (AEAD-encrypted at rest). Used by both the proxy (read path) and
//! the admin CLI (write path).
//!
//! - **Client keys** are high-entropy random tokens. We persist only
//!   `HMAC-SHA256(pepper, key)` plus a display prefix — the raw key is shown once.
//! - **Provider keys** are encrypted with XChaCha20-Poly1305 (key from config),
//!   decrypted into memory only when a request is forwarded.

use base64::Engine;
use chacha20poly1305::aead::Aead;
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use sqlx::SqlitePool;
use std::str::FromStr;

use dataveil_providers::ProviderKind;

use crate::config::StoreConfig;

const NONCE_LEN: usize = 24;

#[derive(Clone)]
pub struct Store {
    pool: SqlitePool,
    pepper: Vec<u8>,
    enc_key: [u8; 32],
}

#[derive(Debug, Clone)]
pub struct TenantRow {
    pub id: String,
    pub name: String,
    pub status: String,
    pub allowed_models: Option<Vec<String>>,
    pub token_budget: Option<i64>,
    pub tokens_used: i64,
}

/// Result of resolving a presented client key for a given provider.
pub struct ResolvedDb {
    pub tenant_id: String,
    pub allowed_models: Option<Vec<String>>,
    pub token_budget: Option<i64>,
    pub tokens_used: i64,
    /// The decrypted provider key, or `None` if the tenant has none for this provider.
    pub provider_key: Option<String>,
}

#[derive(sqlx::FromRow)]
struct ResolveRow {
    id: String,
    allowed_models: Option<String>,
    token_budget: Option<i64>,
    tokens_used: i64,
    tstatus: String,
    kstatus: String,
}

impl Store {
    pub async fn from_config(cfg: &StoreConfig) -> anyhow::Result<Self> {
        let enc = base64::engine::general_purpose::STANDARD
            .decode(cfg.encryption_key.expose().trim())
            .map_err(|_| anyhow::anyhow!("store.encryption_key must be valid base64"))?;
        let enc_key: [u8; 32] = enc
            .try_into()
            .map_err(|_| anyhow::anyhow!("store.encryption_key must decode to exactly 32 bytes"))?;
        let pepper = cfg.pepper.expose().as_bytes().to_vec();
        if pepper.is_empty() {
            anyhow::bail!("store.pepper must not be empty");
        }
        let opts = SqliteConnectOptions::from_str(&cfg.database_url)?.create_if_missing(true);
        let pool = SqlitePoolOptions::new()
            .max_connections(5)
            .connect_with(opts)
            .await?;
        let store = Self {
            pool,
            pepper,
            enc_key,
        };
        store.init_schema().await?;
        Ok(store)
    }

    /// Build directly from a pool (tests).
    pub async fn from_pool(pool: SqlitePool, pepper: &str, enc_key: [u8; 32]) -> anyhow::Result<Self> {
        let store = Self {
            pool,
            pepper: pepper.as_bytes().to_vec(),
            enc_key,
        };
        store.init_schema().await?;
        Ok(store)
    }

    async fn init_schema(&self) -> anyhow::Result<()> {
        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS tenants (
                id             TEXT PRIMARY KEY,
                name           TEXT NOT NULL,
                status         TEXT NOT NULL DEFAULT 'active',
                allowed_models TEXT,
                token_budget   INTEGER,
                tokens_used    INTEGER NOT NULL DEFAULT 0,
                created_at     INTEGER NOT NULL
            );
            "#,
        )
        .execute(&self.pool)
        .await?;
        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS client_keys (
                id         TEXT PRIMARY KEY,
                tenant_id  TEXT NOT NULL REFERENCES tenants(id),
                key_hmac   TEXT NOT NULL UNIQUE,
                key_prefix TEXT NOT NULL,
                label      TEXT,
                status     TEXT NOT NULL DEFAULT 'active',
                created_at INTEGER NOT NULL
            );
            "#,
        )
        .execute(&self.pool)
        .await?;
        sqlx::query("CREATE INDEX IF NOT EXISTS idx_client_keys_hmac ON client_keys(key_hmac);")
            .execute(&self.pool)
            .await?;
        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS provider_keys (
                id         TEXT PRIMARY KEY,
                tenant_id  TEXT NOT NULL REFERENCES tenants(id),
                provider   TEXT NOT NULL,
                enc_key    TEXT NOT NULL,
                status     TEXT NOT NULL DEFAULT 'active',
                created_at INTEGER NOT NULL,
                UNIQUE(tenant_id, provider)
            );
            "#,
        )
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    // --- crypto helpers ---

    fn hmac(&self, key: &str) -> String {
        let mut mac =
            <Hmac<Sha256> as Mac>::new_from_slice(&self.pepper).expect("HMAC accepts any key length");
        mac.update(key.as_bytes());
        hex(&mac.finalize().into_bytes())
    }

    fn encrypt(&self, plaintext: &str) -> anyhow::Result<String> {
        let cipher = XChaCha20Poly1305::new_from_slice(&self.enc_key).expect("32-byte key");
        let mut nonce = [0u8; NONCE_LEN];
        getrandom::getrandom(&mut nonce).map_err(|e| anyhow::anyhow!("rng: {e}"))?;
        let ct = cipher
            .encrypt(XNonce::from_slice(&nonce), plaintext.as_bytes())
            .map_err(|_| anyhow::anyhow!("encryption failed"))?;
        let mut blob = nonce.to_vec();
        blob.extend_from_slice(&ct);
        Ok(base64::engine::general_purpose::STANDARD.encode(blob))
    }

    fn decrypt(&self, blob_b64: &str) -> anyhow::Result<String> {
        let blob = base64::engine::general_purpose::STANDARD
            .decode(blob_b64)
            .map_err(|_| anyhow::anyhow!("invalid stored key encoding"))?;
        if blob.len() <= NONCE_LEN {
            anyhow::bail!("stored key too short");
        }
        let (nonce, ct) = blob.split_at(NONCE_LEN);
        let cipher = XChaCha20Poly1305::new_from_slice(&self.enc_key).expect("32-byte key");
        let pt = cipher
            .decrypt(XNonce::from_slice(nonce), ct)
            .map_err(|_| anyhow::anyhow!("decryption failed (wrong key?)"))?;
        Ok(String::from_utf8(pt)?)
    }

    // --- admin (write) ---

    pub async fn create_tenant(&self, name: &str) -> anyhow::Result<String> {
        let id = format!("ten_{}", rand_hex(12));
        sqlx::query("INSERT INTO tenants (id, name, created_at) VALUES (?, ?, ?)")
            .bind(&id)
            .bind(name)
            .bind(now_secs())
            .execute(&self.pool)
            .await?;
        Ok(id)
    }

    pub async fn list_tenants(&self) -> anyhow::Result<Vec<TenantRow>> {
        let rows = sqlx::query_as::<_, (String, String, String, Option<String>, Option<i64>, i64)>(
            "SELECT id, name, status, allowed_models, token_budget, tokens_used FROM tenants ORDER BY created_at",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|(id, name, status, am, tb, tu)| TenantRow {
                id,
                name,
                status,
                allowed_models: parse_models(am.as_deref()),
                token_budget: tb,
                tokens_used: tu,
            })
            .collect())
    }

    pub async fn set_allowed_models(&self, tenant_id: &str, models: &[String]) -> anyhow::Result<()> {
        let json = if models.is_empty() {
            None
        } else {
            Some(serde_json::to_string(models)?)
        };
        sqlx::query("UPDATE tenants SET allowed_models = ? WHERE id = ?")
            .bind(json)
            .bind(tenant_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn set_token_budget(&self, tenant_id: &str, budget: Option<i64>) -> anyhow::Result<()> {
        sqlx::query("UPDATE tenants SET token_budget = ? WHERE id = ?")
            .bind(budget)
            .bind(tenant_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Issue a new client key, returning `(key_id, raw_key)`. The raw key is shown
    /// once; only its HMAC is stored.
    pub async fn issue_client_key(
        &self,
        tenant_id: &str,
        label: Option<&str>,
    ) -> anyhow::Result<(String, String)> {
        let raw = format!("dv_live_{}", rand_hex(24));
        let id = format!("ckey_{}", rand_hex(8));
        let prefix: String = raw.chars().take(16).collect();
        sqlx::query(
            "INSERT INTO client_keys (id, tenant_id, key_hmac, key_prefix, label, created_at) VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(tenant_id)
        .bind(self.hmac(&raw))
        .bind(&prefix)
        .bind(label)
        .bind(now_secs())
        .execute(&self.pool)
        .await?;
        Ok((id, raw))
    }

    pub async fn set_provider_key(
        &self,
        tenant_id: &str,
        provider: ProviderKind,
        raw_key: &str,
    ) -> anyhow::Result<()> {
        let enc = self.encrypt(raw_key)?;
        let id = format!("pkey_{}", rand_hex(8));
        // Upsert on (tenant_id, provider).
        sqlx::query(
            r#"
            INSERT INTO provider_keys (id, tenant_id, provider, enc_key, created_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(tenant_id, provider) DO UPDATE SET enc_key = excluded.enc_key, status = 'active'
            "#,
        )
        .bind(&id)
        .bind(tenant_id)
        .bind(provider.as_str())
        .bind(&enc)
        .bind(now_secs())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    // --- proxy (read) ---

    /// Resolve a presented client key for `provider`. Returns `None` if the key is
    /// unknown/inactive; `Some` (with `provider_key: None`) if the key is valid but
    /// the tenant has no key for this provider.
    pub async fn resolve(
        &self,
        presented: &str,
        provider: ProviderKind,
    ) -> anyhow::Result<Option<ResolvedDb>> {
        let hmac = self.hmac(presented);
        let row = sqlx::query_as::<_, ResolveRow>(
            r#"
            SELECT t.id            AS id,
                   t.allowed_models AS allowed_models,
                   t.token_budget   AS token_budget,
                   t.tokens_used    AS tokens_used,
                   t.status         AS tstatus,
                   ck.status        AS kstatus
            FROM client_keys ck
            JOIN tenants t ON t.id = ck.tenant_id
            WHERE ck.key_hmac = ?
            "#,
        )
        .bind(&hmac)
        .fetch_optional(&self.pool)
        .await?;

        let Some(row) = row else {
            return Ok(None);
        };
        if row.tstatus != "active" || row.kstatus != "active" {
            return Ok(None);
        }

        let enc = sqlx::query_scalar::<_, String>(
            "SELECT enc_key FROM provider_keys WHERE tenant_id = ? AND provider = ? AND status = 'active'",
        )
        .bind(&row.id)
        .bind(provider.as_str())
        .fetch_optional(&self.pool)
        .await?;

        let provider_key = match enc {
            Some(e) => Some(self.decrypt(&e)?),
            None => None,
        };

        Ok(Some(ResolvedDb {
            tenant_id: row.id,
            allowed_models: parse_models(row.allowed_models.as_deref()),
            token_budget: row.token_budget,
            tokens_used: row.tokens_used,
            provider_key,
        }))
    }

    /// Add to a tenant's used-token counter (best-effort usage accounting).
    pub async fn add_tokens_used(&self, tenant_id: &str, n: i64) -> anyhow::Result<()> {
        sqlx::query("UPDATE tenants SET tokens_used = tokens_used + ? WHERE id = ?")
            .bind(n)
            .bind(tenant_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }
}

fn parse_models(s: Option<&str>) -> Option<Vec<String>> {
    let s = s?;
    serde_json::from_str::<Vec<String>>(s).ok()
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn rand_hex(n_bytes: usize) -> String {
    let mut buf = vec![0u8; n_bytes];
    getrandom::getrandom(&mut buf).expect("OS RNG");
    hex(&buf)
}

fn now_secs() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn mem_store() -> Store {
        // Each in-memory DB is per-connection; cap at 1 so all queries share it.
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        Store::from_pool(pool, "test-pepper", [7u8; 32]).await.unwrap()
    }

    #[tokio::test]
    async fn encrypt_round_trips() {
        let s = mem_store().await;
        let blob = s.encrypt("sk-secret-VALUE/with+special\"chars").unwrap();
        assert!(!blob.contains("sk-secret"));
        assert_eq!(s.decrypt(&blob).unwrap(), "sk-secret-VALUE/with+special\"chars");
    }

    #[tokio::test]
    async fn issue_and_resolve_client_key() {
        let s = mem_store().await;
        let tenant = s.create_tenant("acme").await.unwrap();
        s.set_provider_key(&tenant, ProviderKind::OpenAi, "sk-real-openai")
            .await
            .unwrap();
        let (_id, raw) = s.issue_client_key(&tenant, Some("laptop")).await.unwrap();

        let r = s.resolve(&raw, ProviderKind::OpenAi).await.unwrap().unwrap();
        assert_eq!(r.tenant_id, tenant);
        assert_eq!(r.provider_key.as_deref(), Some("sk-real-openai"));

        // Wrong key -> None.
        assert!(s.resolve("dv_live_bogus", ProviderKind::OpenAi).await.unwrap().is_none());
        // Valid key, but no Anthropic key set -> Some with provider_key None.
        let r2 = s.resolve(&raw, ProviderKind::Anthropic).await.unwrap().unwrap();
        assert!(r2.provider_key.is_none());
    }

    #[tokio::test]
    async fn allowed_models_and_budget_persist() {
        let s = mem_store().await;
        let t = s.create_tenant("acme").await.unwrap();
        s.set_allowed_models(&t, &["gpt-5.5".to_string()]).await.unwrap();
        s.set_token_budget(&t, Some(1000)).await.unwrap();
        s.add_tokens_used(&t, 250).await.unwrap();
        let tenants = s.list_tenants().await.unwrap();
        let row = tenants.iter().find(|r| r.id == t).unwrap();
        assert_eq!(row.allowed_models.as_deref(), Some(&["gpt-5.5".to_string()][..]));
        assert_eq!(row.token_budget, Some(1000));
        assert_eq!(row.tokens_used, 250);
    }
}
