//! `dataveil-admin` — manage tenants, client keys, and provider keys in the
//! SQLite store. Reads the same `[store]` config as the proxy (config file +
//! `DATAVEIL_` env), so the pepper/encryption key match the server.

use anyhow::{anyhow, Context};
use clap::{Parser, Subcommand};
use dataveil_proxy::{AppConfig, ProviderKind, Store};

#[derive(Parser)]
#[command(name = "dataveil-admin", about = "DataVeil proxy admin")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create a new tenant; prints its id.
    CreateTenant { name: String },
    /// List all tenants.
    ListTenants,
    /// Issue a client key for a tenant; prints the raw key ONCE.
    IssueKey {
        tenant: String,
        #[arg(long)]
        label: Option<String>,
    },
    /// Store (or rotate) a tenant's provider API key (openai|anthropic|gemini).
    SetProviderKey {
        tenant: String,
        provider: String,
        key: String,
    },
    /// Restrict a tenant to a set of model ids (empty clears the restriction).
    SetAllowedModels {
        tenant: String,
        #[arg(trailing_var_arg = true)]
        models: Vec<String>,
    },
    /// Set or clear a tenant's total token budget.
    SetBudget {
        tenant: String,
        #[arg(long)]
        tokens: Option<i64>,
        #[arg(long)]
        unlimited: bool,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    let cfg = AppConfig::load().context("failed to load config (need a [store] section)")?;
    let store_cfg = cfg
        .store
        .ok_or_else(|| anyhow!("config has no [store] section; the admin CLI requires the SQLite store"))?;
    let store = Store::from_config(&store_cfg).await?;

    match cli.cmd {
        Cmd::CreateTenant { name } => {
            let id = store.create_tenant(&name).await?;
            println!("created tenant: {id}");
        }
        Cmd::ListTenants => {
            for t in store.list_tenants().await? {
                println!(
                    "{}\tname={}\tstatus={}\tmodels={:?}\tbudget={:?}\tused={}",
                    t.id, t.name, t.status, t.allowed_models, t.token_budget, t.tokens_used
                );
            }
        }
        Cmd::IssueKey { tenant, label } => {
            let (id, raw) = store.issue_client_key(&tenant, label.as_deref()).await?;
            println!("issued client key {id} for tenant {tenant}");
            println!("RAW KEY (store it now — it is not recoverable): {raw}");
        }
        Cmd::SetProviderKey {
            tenant,
            provider,
            key,
        } => {
            let kind = parse_provider(&provider)?;
            store.set_provider_key(&tenant, kind, &key).await?;
            println!("set {provider} key for tenant {tenant}");
        }
        Cmd::SetAllowedModels { tenant, models } => {
            store.set_allowed_models(&tenant, &models).await?;
            if models.is_empty() {
                println!("cleared model restriction for tenant {tenant}");
            } else {
                println!("allowed models for tenant {tenant}: {models:?}");
            }
        }
        Cmd::SetBudget {
            tenant,
            tokens,
            unlimited,
        } => {
            let budget = if unlimited { None } else { tokens };
            store.set_token_budget(&tenant, budget).await?;
            println!("token budget for tenant {tenant}: {budget:?}");
        }
    }
    Ok(())
}

fn parse_provider(s: &str) -> anyhow::Result<ProviderKind> {
    match s.to_ascii_lowercase().as_str() {
        "openai" => Ok(ProviderKind::OpenAi),
        "anthropic" => Ok(ProviderKind::Anthropic),
        "gemini" | "google" => Ok(ProviderKind::Gemini),
        other => Err(anyhow!("unknown provider `{other}` (use openai|anthropic|gemini)")),
    }
}
