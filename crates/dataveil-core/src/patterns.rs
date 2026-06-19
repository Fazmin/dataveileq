//! The curated detection catalog, ported verbatim (in spirit) from the DataVeil
//! desktop app. Each [`Pattern`] is a regex + a token prefix + an `agent_safe`
//! flag. Patterns are compiled exactly once into a `LazyLock`, and a parallel
//! [`RegexSet`] is used as a cheap "which patterns matched" prefilter so we only
//! run the individual capturing regexes for patterns that actually hit.
//!
//! Ordering is meaningful: more specific rules are listed before the broad
//! `API_KEY` catch-all (#29) and the Azure connection-string forms before the
//! inner `AccountKey` rule, so "first pattern wins" (by lowest index on an
//! offset tie) classifies a value under the most specific category.

use std::sync::LazyLock;

use regex::{Regex, RegexSet};

/// A single detection rule.
#[allow(dead_code)]
pub struct Pattern {
    /// Human label (used as the Token Map category title in UIs).
    pub name: &'static str,
    /// Short stable category id (used by UIs to pick a colour swatch).
    pub key: &'static str,
    /// Placeholder prefix, e.g. `JWT` -> `[JWT_1]`.
    pub token_prefix: &'static str,
    /// Compiled detection regex.
    pub regex: Regex,
    /// When `Some(n)`, only capture group `n` is tokenised (the surrounding
    /// keyword context is matched but preserved verbatim).
    pub capture_group: Option<usize>,
    /// `true` => fires in both chat and agent modes (pure secrets / financial /
    /// government IDs the agent never needs verbatim). `false` => skipped in
    /// agent mode (connection strings, URIs, hosts, IPs, identifiers, paths,
    /// contact PII the agent must act on literally).
    pub agent_safe: bool,
    /// The raw regex source (also fed into [`PATTERN_SET`]).
    pub source: &'static str,
}

fn pat(
    name: &'static str,
    key: &'static str,
    token_prefix: &'static str,
    source: &'static str,
    capture_group: Option<usize>,
    agent_safe: bool,
) -> Pattern {
    Pattern {
        name,
        key,
        token_prefix,
        regex: Regex::new(source).unwrap_or_else(|e| panic!("pattern `{name}` failed to compile: {e}")),
        capture_group,
        agent_safe,
        source,
    }
}

/// The full catalog, compiled once. Order is load-bearing (see module docs).
pub static PATTERNS: LazyLock<Vec<Pattern>> = LazyLock::new(build_patterns);

/// A `RegexSet` over the same sources, used as a single-pass prefilter to learn
/// which patterns match anywhere before running their individual capturing regexes.
pub static PATTERN_SET: LazyLock<RegexSet> = LazyLock::new(|| {
    RegexSet::new(PATTERNS.iter().map(|p| p.source)).expect("RegexSet failed to compile")
});

fn build_patterns() -> Vec<Pattern> {
    vec![
        // #1 Private Keys
        pat(
            "Private Keys", "priv", "PRIVATE_KEY",
            r#"(?s)-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----.*?-----END (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----"#,
            None, true,
        ),
        // #2 JWT Tokens
        pat(
            "JWT Tokens", "jwt", "JWT",
            r#"eyJ[A-Za-z0-9_-]{20,}\.eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}"#,
            None, true,
        ),
        // #3 Connection Strings
        pat(
            "Connection Strings", "conn", "CONN_STR",
            r#"(?i)(?:mongodb(?:\+srv)?|postgresql|postgres|mysql|redis|rediss|amqp|amqps|mssql|jdbc:[a-z]+)://[^\s"'<>]{10,}"#,
            None, false,
        ),
        // #4 S3 / Cloud URIs
        pat(
            "S3 / Cloud URIs", "s3", "S3_URI",
            r#"(?i)s3://[a-z0-9][\w.\-]{1,61}[a-z0-9](?:/[^\s"'<>]*)*"#,
            None, false,
        ),
        // #5 URLs with Secrets
        pat(
            "URLs with Secrets", "url", "SECRET_URL",
            r#"(?i)https?://[^\s"'<>]+(?:token|key|secret|api_key|apikey|access_token|auth|password|client_secret|session_id)=[^\s"'<>&]+"#,
            None, false,
        ),
        // #6 AWS Access Key IDs
        pat(
            "AWS Keys", "aws", "AWS_KEY",
            r#"(?:AKIA|ABIA|ACCA|ASIA)[A-Z0-9]{16}"#,
            None, true,
        ),
        // #7 GCP API Keys
        pat(
            "GCP API Keys", "gcp", "GCP_KEY",
            r#"AIza[A-Za-z0-9_-]{35}"#,
            None, true,
        ),
        // #8 Azure Storage / SAS Keys
        pat(
            "Azure Storage / SAS Keys", "az", "AZURE_KEY",
            r#"(?:AccountKey|SharedAccessKey|sig)=[A-Za-z0-9+/=]{40,}"#,
            None, true,
        ),
        // #8b Azure SAS Tokens (full query-string style)
        pat(
            "Azure SAS Tokens", "az_sas", "AZURE_SAS",
            r#"(?i)[?&](?:sv|se|sp|sig|srt|ss|spr)=[^&\s]{8,}(?:&(?:sv|se|sp|sig|srt|ss|spr)=[^&\s]+){2,}"#,
            None, true,
        ),
        // #8c Azure AD / Entra Client Secrets
        pat(
            "Azure AD Client Secrets", "az_ad", "AZURE_CLIENT_SECRET",
            r#"(?i)(?:client[_-]?secret|AZURE_CLIENT_SECRET)\s*[:=]\s*['"]?([A-Za-z0-9~._-]{34,})['"]?"#,
            Some(1), true,
        ),
        // #8d Azure Subscription / Tenant / Client IDs
        pat(
            "Azure Identifiers", "az_id", "AZURE_ID",
            r#"(?i)(?:AZURE_(?:SUBSCRIPTION|TENANT|CLIENT)_ID|(?:subscription|tenant|client)[_-]?id)\s*[:=]\s*['"]?([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})['"]?"#,
            Some(1), false,
        ),
        // #8e Azure Cognitive Services / AI Services Keys
        pat(
            "Azure Cognitive Services Keys", "az_cog", "AZURE_COG_KEY",
            r#"(?i)(?:Ocp-Apim-Subscription-Key|api[_-]?key|AZURE_(?:OPENAI|COGNITIVE|AI)_(?:API_)?KEY)\s*[:=]\s*['"]?([0-9a-fA-F]{32})['"]?"#,
            Some(1), true,
        ),
        // #8f Azure Connection Strings
        pat(
            "Azure Connection Strings", "az_conn", "AZURE_CONN_STR",
            r#"(?i)(?:Endpoint|DefaultEndpointsProtocol)=\S*(?:(?:SharedAccessKey|AccountKey)=[A-Za-z0-9+/=]{30,})[^\s;]*"#,
            None, false,
        ),
        // #8g Azure DevOps PAT
        pat(
            "Azure DevOps PAT", "az_pat", "AZURE_PAT",
            r#"(?i)(?:AZURE_DEVOPS_PAT|SYSTEM_ACCESSTOKEN)\s*[:=]\s*['"]?([a-z0-9]{52})['"]?"#,
            Some(1), true,
        ),
        // #8h Azure App Configuration Connection Strings
        pat(
            "Azure App Config", "az_cfg", "AZURE_APP_CFG",
            r#"(?i)Endpoint=https://[^;]+\.azconfig\.io;Id=[^;]+;Secret=[A-Za-z0-9+/=]+"#,
            None, false,
        ),
        // #8i OpenAI API Keys
        pat(
            "OpenAI API Keys", "oai", "OPENAI_KEY",
            r#"sk-(?:proj-)?[A-Za-z0-9]{20,}T3BlbkFJ[A-Za-z0-9]{20,}|sk-proj-[A-Za-z0-9_-]{40,}|sk-[A-Za-z0-9]{40,}"#,
            None, true,
        ),
        // #8j Anthropic / Claude API Keys
        pat(
            "Anthropic API Keys", "anth", "ANTHROPIC_KEY",
            r#"sk-ant-(?:api03-)?[A-Za-z0-9_-]{20,}"#,
            None, true,
        ),
        // #8k Google Gemini / AI Studio API Keys
        pat(
            "Gemini API Keys", "gem", "GEMINI_KEY",
            r#"AIzaSy[A-Za-z0-9_-]{33}"#,
            None, true,
        ),
        // #9 Slack Tokens
        pat(
            "Slack Tokens", "slk", "SLACK",
            r#"xox[bpoas]-[A-Za-z0-9-]{10,}"#,
            None, true,
        ),
        // #10 GitHub Tokens
        pat(
            "GitHub Tokens", "gh", "GITHUB_TOKEN",
            r#"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}"#,
            None, true,
        ),
        // #11 Google OAuth
        pat(
            "Google OAuth", "oa", "OAUTH_SECRET",
            r#"GOCSPX-[A-Za-z0-9_-]{20,}"#,
            None, true,
        ),
        // #12 Docker Tokens
        pat(
            "Docker Tokens", "dock", "DOCKER_TOKEN",
            r#"dkr_pat_[A-Za-z0-9_-]{20,}"#,
            None, true,
        ),
        // #13 Env Var Secrets
        pat(
            "Env Var Secrets", "env", "ENV_SECRET",
            r#"(?im)(?:^|[\n\r])[\t ]*(?:export\s+)?(?:(?:DATABASE|DB|MONGO|MYSQL|POSTGRES|REDIS|RABBIT|AMQP|ELASTIC|SMTP|S3|AZURE|STRIPE|TWILIO|SENDGRID|SLACK|DISCORD|WEBHOOK|DATADOG|SENTRY|NEWRELIC|PAGERDUTY|GRAFANA|VAULT)[_]?(?:URL|URI|DSN|PASSWORD|PASSWD|PWD|SECRET|TOKEN|KEY|CREDENTIALS|AUTH|API_KEY|ACCESS_KEY|SECRET_KEY|AUTH_TOKEN))=[^\s]{4,}"#,
            None, true,
        ),
        // #14 Password Hashes
        pat(
            "Password Hashes", "hash", "HASH",
            r#"\$(?:2[aby]|5|6|argon2[id]?|scrypt|pbkdf2-sha256)\$[^\s"':]{20,}"#,
            None, true,
        ),
        // #15 Base64 Secrets
        pat(
            "Base64 Secrets", "b64", "B64_SECRET",
            r#"(?i)(?:password|passwd|pwd|secret|token|key|auth|credential|api_key)\s*[:=]\s*['"]?[A-Za-z0-9+/]{40,}={0,2}['"]?"#,
            None, true,
        ),
        // #16 IBAN Numbers
        pat(
            "IBAN Numbers", "iban", "IBAN",
            r#"\b[A-Z]{2}\d{2}\s?[A-Z0-9]{4}\s?(?:[A-Z0-9]{4}\s?){2,7}[A-Z0-9]{1,4}\b"#,
            None, true,
        ),
        // #17 Credit Cards
        pat(
            "Credit Cards", "cc", "CC",
            r#"\b(?:4[0-9]{3}[\s-]?[0-9]{4}[\s-]?[0-9]{4}[\s-]?[0-9]{4}|5[1-5][0-9]{2}[\s-]?[0-9]{4}[\s-]?[0-9]{4}[\s-]?[0-9]{4}|3[47][0-9]{2}[\s-]?[0-9]{6}[\s-]?[0-9]{5}|6(?:011|5[0-9]{2})[\s-]?[0-9]{4}[\s-]?[0-9]{4}[\s-]?[0-9]{4})\b"#,
            None, true,
        ),
        // #18 Canadian SIN
        pat(
            "Canadian SIN", "sin", "CAN_SIN",
            r#"(?i)(?:sin|social\s*insurance(?:\s*number)?)[:\s#]*?(\b[1-9]\d{2}[-\s]?\d{3}[-\s]?\d{3}\b)"#,
            Some(1), true,
        ),
        // #19a SSN / Tax IDs
        pat(
            "SSN / Tax IDs", "ssn", "SSN",
            r#"\b\d{3}-\d{2}-\d{4}\b"#,
            None, true,
        ),
        // #19b Passport Numbers
        pat(
            "Passport Numbers", "pass", "PASSPORT",
            r#"(?i)passport[:\s#]*?([A-Z]{1,2}\d{6,9}[A-Z]?)\b"#,
            Some(1), true,
        ),
        // #20 Driver Licenses
        pat(
            "Driver Licenses", "dl", "DRIVER_LIC",
            r#"(?i)driver'?s?\s*(?:license|lic|licence)[:\s#]*?([A-Z]\d{7,14})\b"#,
            Some(1), true,
        ),
        // #21 IPv6 Addresses
        pat(
            "IPv6 Addresses", "ip6", "IPv6",
            r#"\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b|\b(?:[0-9a-fA-F]{1,4}:){1,7}:(?:[0-9a-fA-F]{1,4}:){0,5}[0-9a-fA-F]{1,4}\b"#,
            None, false,
        ),
        // #22 CIDR Ranges (before plain IPv4 so the longer form wins)
        pat(
            "CIDR Ranges", "cidr", "CIDR",
            r#"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)/(?:3[0-2]|[12]?\d)\b"#,
            None, false,
        ),
        // #23 IPv4 Addresses
        pat(
            "IPv4 Addresses", "ip4", "IP",
            r#"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"#,
            None, false,
        ),
        // #24 MAC Addresses
        pat(
            "MAC Addresses", "mac", "MAC",
            r#"\b[0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5}\b"#,
            None, false,
        ),
        // #25 Email Addresses
        pat(
            "Email Addresses", "email", "EMAIL",
            r#"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"#,
            None, false,
        ),
        // #26 Phone Numbers
        pat(
            "Phone Numbers", "phone", "PHONE",
            r#"(?:\+\d{1,3}[\s-]?)?(?:\(?\d{3}\)?[\s.\-]?)\d{3}[\s.\-]?\d{4}\b"#,
            None, false,
        ),
        // #27 UUIDs
        pat(
            "UUIDs", "uuid", "UUID",
            r#"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"#,
            None, false,
        ),
        // #28 Hostnames / FQDNs
        pat(
            "Hostnames / FQDNs", "host", "HOST",
            r#"(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.){2,}(?:com|net|org|io|dev|co|gov|edu|info|us|uk|de|fr|jp|au|ca|nl)\b"#,
            None, false,
        ),
        // #29 API Keys / Tokens (broad catch-all) — must stay AFTER all specific rules
        pat(
            "API Keys / Tokens", "api", "API_KEY",
            r#"(?i)\b(?:sk|pk|api|key|token|secret|access|auth)[_-]?(?:live|test|prod|dev)?[_-]?[A-Za-z0-9]{20,}\b"#,
            None, false,
        ),
        // #30 Canadian Postal Codes
        pat(
            "Canadian Postal Codes", "capost", "CAN_POSTAL",
            r#"\b[ABCEGHJ-NPRSTVXY]\d[ABCEGHJ-NPRSTV-Z][\s-]?\d[ABCEGHJ-NPRSTV-Z]\d\b"#,
            None, false,
        ),
        // #31 Sensitive Paths
        pat(
            "Sensitive Paths", "fp", "PATH",
            r#"(?:/(?:etc/(?:shadow|passwd|ssl/private|sudoers)|home/[^\s/]+/\.(?:ssh|aws|kube|docker|bash_history|gnupg)|var/(?:lib/(?:mysql|postgresql)[^\s"']*|log/(?:auth|secure))|root/\.(?:ssh|bash_history))[^\s"']*)"#,
            None, false,
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_compiles_and_set_aligns() {
        // Forces both LazyLocks; panics inside surface as test failures.
        assert!(PATTERNS.len() >= 35, "expected the full catalog");
        assert_eq!(PATTERN_SET.len(), PATTERNS.len());
    }

    #[test]
    fn api_key_catchall_is_after_specific_rules() {
        let oai = PATTERNS.iter().position(|p| p.token_prefix == "OPENAI_KEY").unwrap();
        let api = PATTERNS.iter().position(|p| p.token_prefix == "API_KEY").unwrap();
        assert!(oai < api, "OPENAI_KEY must be classified before the API_KEY catch-all");
    }

    #[test]
    fn cidr_is_before_plain_ipv4() {
        let cidr = PATTERNS.iter().position(|p| p.token_prefix == "CIDR").unwrap();
        let ip = PATTERNS.iter().position(|p| p.token_prefix == "IP").unwrap();
        assert!(cidr < ip);
    }
}
