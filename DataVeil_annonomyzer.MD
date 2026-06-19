# DataVeil Anonymizer

DataVeil is the local-only secret/PII anonymization layer that runs inside the Tauri desktop app (`1sidekickdesk/`) before any text leaves the user's machine and on the way back from the model. It detects sensitive values with a curated regex catalog, swaps them for deterministic placeholder tokens (`[JWT_1]`, `[CONN_STR_2]`, `[TABLE_3]`, ...), keeps the original->token map in memory per-conversation, and restores the originals in the AI's response.

This document covers what DataVeil does, where it lives in the code, how the detection pipeline works, every regex pattern currently registered, the agent-safe subset, deterministic schema/value registration, and the de-anonymization round-trip.

---

## 1. High-level Purpose

When a user enables **Secure Mode** in Settings, every outbound message is run through DataVeil first. The frontend store calls into a Tauri command, which delegates to the in-memory `DictionaryManager`. The model only ever sees the sanitized form. When the streamed response comes back, the same dictionary restores tokens to their original values before the message is rendered.

DataVeil aims for two goals at the same time:

1. Tokenize anything that is genuinely a secret or strong PII (private keys, JWTs, AWS/GCP/Azure keys, credit cards, SIN/SSN, ...).
2. Preserve any value the model needs to "act on" verbatim when used as an agent (connection strings, URIs, hosts, IPs, paths, identifiers, contact PII). Tokenizing those would break the agent's tool calls.

Goal #2 is implemented as an "agent-safe subset" of the same pattern list, selected with a per-pattern `agent_safe: bool` flag.

---

## 2. Code Layout

All DataVeil source lives under `1sidekickdesk/src-tauri/src/dataveil/`:

```1:6:1sidekickdesk/src-tauri/src/dataveil/mod.rs
pub mod patterns;
pub mod dictionary;
pub mod engine;

pub use engine::DictionaryManager;
```

| File | Responsibility |
|------|----------------|
| `patterns.rs` | The curated list of `Pattern` definitions (regex + token prefix + `agent_safe` flag). |
| `dictionary.rs` | `TokenDictionary` (the per-conversation forward/reverse maps) and the `anonymize` / `deanonymize` algorithms. |
| `engine.rs` | `DictionaryManager` -- the thread-safe wrapper that holds one `TokenDictionary` per `conversation_id`. |

Surrounding wiring:

- `1sidekickdesk/src-tauri/src/state.rs` -- `AppState` owns a `dictionary_manager: DictionaryManager`.
- `1sidekickdesk/src-tauri/src/commands/dataveil_commands.rs` -- Tauri commands exposed to JS.
- `1sidekickdesk/src-tauri/src/lib.rs` -- registers those commands in the Tauri builder.
- `1sidekickdesk/src/lib/tauri.ts` -- typed JS wrappers around the commands.
- `1sidekickdesk/src/stores/chatStore.ts` -- invokes anonymize/de-anonymize around each chat send/receive.
- `1sidekickdesk/src/components/center/TokenMapPanel.tsx` -- the "Token Map" UI in the center panel that visualizes every active mapping.

---

## 3. Data Model

### 3.1 `Pattern` (detection rule)

Every regex rule is a `Pattern`:

```4:18:1sidekickdesk/src-tauri/src/dataveil/patterns.rs
pub struct Pattern {
    pub name: &'static str,
    pub key: &'static str,
    pub token_prefix: &'static str,
    pub regex: Regex,
    /// If Some(n), use capture group n instead of the full match
    pub capture_group: Option<usize>,
    /// Safe to redact in AGENT mode. `true` for pure secrets/credentials and
    /// financial/government IDs the agent never needs verbatim to do its job.
    /// `false` for values the agent must act on literally (connection strings,
    /// URIs/URLs, hosts, IPs, identifiers, file paths, contact PII) -- tokenizing
    /// those would break its tool calls. Only the `true` subset is applied by
    /// `anonymize_for_agent`; normal chat anonymization uses every pattern.
    pub agent_safe: bool,
}
```

- `name`: Human label (shown in the Token Map UI as the category title).
- `key`: Short stable identifier used by the UI to pick a color swatch.
- `token_prefix`: The prefix used to build the placeholder (e.g. `JWT` -> `[JWT_1]`, `[JWT_2]`, ...).
- `regex`: The detection regex (compiled once at startup).
- `capture_group`: When `Some(n)`, only group `n` of the match is tokenized -- used for rules whose regex anchors on context (e.g. `client_secret=...`) but should only redact the value itself, not the surrounding keyword.
- `agent_safe`: If `true`, the rule fires in both the chat path and the agent path. If `false`, the rule is skipped in agent mode so the model still sees the literal value (needed for tool calls).

The full list is built once into a `lazy_static`:

```20:22:1sidekickdesk/src-tauri/src/dataveil/patterns.rs
lazy_static! {
    pub static ref PATTERNS: Vec<Pattern> = build_patterns();
}
```

### 3.2 `TokenDictionary` (per-conversation state)

```22:29:1sidekickdesk/src-tauri/src/dataveil/dictionary.rs
pub struct TokenDictionary {
    /// original_value -> token (e.g., "10.10.5.20" -> "[IP_1]")
    forward: HashMap<String, String>,
    /// token -> original_value (e.g., "[IP_1]" -> "10.10.5.20")
    reverse: HashMap<String, String>,
    /// per-category counters for generating sequential tokens
    counters: HashMap<String, usize>,
}
```

- `forward` is used to anonymize (replace originals with tokens).
- `reverse` is used to de-anonymize (replace tokens with originals).
- `counters` keeps a separate sequence per `token_prefix` so we get `[JWT_1]`, `[JWT_2]`, `[CONN_STR_1]`, `[IP_1]`, ... independently.

### 3.3 `AnonymizeResult` (returned to the frontend)

```15:20:1sidekickdesk/src-tauri/src/dataveil/dictionary.rs
#[derive(Debug, Serialize)]
pub struct AnonymizeResult {
    pub sanitized_text: String,
    pub new_entries: usize,
    pub total_entries: usize,
}
```

### 3.4 `TokenMapEntry` (one row in the UI panel)

```7:13:1sidekickdesk/src-tauri/src/dataveil/dictionary.rs
#[derive(Debug, Clone, Serialize)]
pub struct TokenMapEntry {
    pub category: String,
    pub category_name: String,
    pub original: String,
    pub token: String,
}
```

The TypeScript mirror:

```1:13:1sidekickdesk/src/types/dataveil.ts
export interface AnonymizeResult {
  sanitized_text: string;
  new_entries: number;
  total_entries: number;
}

export interface TokenMapEntry {
  category: string;
  category_name: string;
  original: string;
  token: string;
}
```

---

## 4. Detection Pipeline

`TokenDictionary::anonymize_inner` is the single algorithm shared by chat-mode and agent-mode anonymization. The only difference between the two paths is whether non-`agent_safe` patterns are skipped.

```91:131:1sidekickdesk/src-tauri/src/dataveil/dictionary.rs
fn anonymize_inner(&mut self, text: &str, agent_only: bool) -> AnonymizeResult {
    let entries_before = self.forward.len();

    // Phase 1: Scan for all sensitive values using regex patterns
    // Collect all matches with their positions to handle overlaps
    let mut found: HashMap<String, &str> = HashMap::new(); // value -> token_prefix

    for pattern in PATTERNS.iter() {
        if agent_only && !pattern.agent_safe {
            continue;
        }
        for caps in pattern.regex.captures_iter(text) {
            let value = if let Some(group) = pattern.capture_group {
                caps.get(group).map(|m| m.as_str().to_string())
            } else {
                caps.get(0).map(|m| m.as_str().to_string())
            };

            if let Some(v) = value {
                if !v.is_empty() {
                    found.entry(v).or_insert(pattern.token_prefix);
                }
            }
        }
    }

    // Phase 2: Register all found values into the dictionary
    for (value, prefix) in &found {
        self.register(prefix, value);
    }

    // Phase 3: Replace all known values using Aho-Corasick for single-pass replacement
    let sanitized = self.replace_forward(text);

    let new_entries = self.forward.len() - entries_before;
    AnonymizeResult {
        sanitized_text: sanitized,
        new_entries,
        total_entries: self.forward.len(),
    }
}
```

Three phases:

**Phase 1 -- Detection.** Iterate every pattern in `PATTERNS` order. For each pattern, walk every capture in the text. If `capture_group` is set, take that group; otherwise take group 0 (the whole match). Insert into a `value -> token_prefix` map using `entry().or_insert()` so the first pattern to claim a value "wins". Pattern ordering in `patterns.rs` is therefore meaningful: more specific patterns (private keys, full connection strings) are listed first so they capture before the generic catch-all `API Keys / Tokens` rule at the bottom can grab a fragment of them.

**Phase 2 -- Registration.** Each unique value is registered into the dictionary:

```42:54:1sidekickdesk/src-tauri/src/dataveil/dictionary.rs
fn register(&mut self, token_prefix: &str, value: &str) -> String {
    if let Some(existing) = self.forward.get(value) {
        return existing.clone();
    }

    let counter = self.counters.entry(token_prefix.to_string()).or_insert(0);
    *counter += 1;
    let token = format!("[{}_{}]", token_prefix, counter);

    self.forward.insert(value.to_string(), token.clone());
    self.reverse.insert(token.clone(), value.to_string());
    token
}
```

If the same raw value reappears in a later message, the existing token is reused -- the model sees a stable identifier for the lifetime of the conversation.

**Phase 3 -- Replacement.** Instead of running every regex again to substitute, `replace_forward` builds an Aho-Corasick automaton over the dictionary keys (longest-first) and does a single-pass replace:

```229:248:1sidekickdesk/src-tauri/src/dataveil/dictionary.rs
fn replace_forward(&self, text: &str) -> String {
    if self.forward.is_empty() {
        return text.to_string();
    }

    // Sort keys longest-first so longer matches take precedence
    let mut keys: Vec<&String> = self.forward.keys().collect();
    keys.sort_by(|a, b| b.len().cmp(&a.len()));

    let tokens: Vec<&str> = keys.iter().map(|k| self.forward[*k].as_str()).collect();
    let patterns: Vec<&str> = keys.iter().map(|k| k.as_str()).collect();

    match AhoCorasick::builder()
        .match_kind(aho_corasick::MatchKind::LeftmostLongest)
        .build(&patterns)
    {
        Ok(ac) => ac.replace_all(text, &tokens),
        Err(_) => text.to_string(),
    }
}
```

Two important properties come from `LeftmostLongest` + longest-first sorting:

- Overlapping rules can't double-tokenize. If `Azure Connection Strings` captured a string that also contains an `AccountKey=...` substring, the long string replaces first and the inner fragment never gets a chance.
- Old values from earlier turns are also replaced. The dictionary remembers everything seen so far in the conversation, so if a user pastes the same secret twice in two different messages, they end up with the same token both times.

---

## 5. The Two Public Entry Points

```76:88:1sidekickdesk/src-tauri/src/dataveil/dictionary.rs
/// Anonymize text using every pattern (normal chat path).
pub fn anonymize(&mut self, text: &str) -> AnonymizeResult {
    self.anonymize_inner(text, false)
}

/// Anonymize text using only the agent-safe pattern subset (agent path).
/// Pure secrets/credentials and financial/government IDs are tokenized;
/// values the agent must act on literally (connection strings, URIs/URLs,
/// hosts, IPs, identifiers, paths, contact PII) are left intact so tool
/// calls keep working. De-anonymization is unchanged.
pub fn anonymize_agent(&mut self, text: &str) -> AnonymizeResult {
    self.anonymize_inner(text, true)
}
```

- `anonymize` runs all 35 patterns.
- `anonymize_agent` skips every pattern with `agent_safe: false` so the model still sees real connection strings, URIs, IPs, hosts, paths, emails, phones, UUIDs etc. -- which the agent needs to forward into its tool calls (database queries, HTTP fetches, file ops).

De-anonymization is identical for both -- whatever was tokenized goes through the same reverse map.

---

## 6. Full Regex Pattern Catalog

The full catalog lives in `patterns.rs` (35 entries, numbered 1..31 with sub-letters under #8 for the Azure family). Each entry is reproduced below verbatim with its name, key, token prefix, capture group, agent-safe flag, and the raw regex.

> **Convention:** unless noted, `agent_safe = true` means the rule fires in both chat and agent modes; `agent_safe = false` means the rule fires only in the normal chat path (skipped in agent mode).

### #1 Private Keys

- key: `priv`, prefix: `PRIVATE_KEY`, capture group: full match, agent_safe: **true**.

```text
(?s)-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----.*?-----END (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----
```

```27:34:1sidekickdesk/src-tauri/src/dataveil/patterns.rs
Pattern {
    name: "Private Keys",
    key: "priv",
    token_prefix: "PRIVATE_KEY",
    regex: Regex::new(r"(?s)-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----.*?-----END (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----").unwrap(),
    capture_group: None,
    agent_safe: true,
},
```

`(?s)` enables dotall so `.` matches newlines -- private keys span many lines. Non-greedy `.*?` so adjacent keys in one blob don't merge.

### #2 JWT Tokens

- key: `jwt`, prefix: `JWT`, agent_safe: **true**.

```text
eyJ[A-Za-z0-9_-]{20,}\.eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}
```

Three base64url segments separated by literal dots. The leading `eyJ` is the base64 of `{"` which is the start of every JWT header. The 20-character minimum on each segment is intentionally conservative to avoid catching short tokens that happen to begin with `eyJ`.

### #3 Connection Strings (agent_safe = **false**)

```text
(?i)(?:mongodb(?:\+srv)?|postgresql|postgres|mysql|redis|rediss|amqp|amqps|mssql|jdbc:[a-z]+)://[^\s"'<>]{10,}
```

Case-insensitive, covers `mongodb`, `mongodb+srv`, `postgresql`/`postgres`, `mysql`, `redis`/`rediss`, `amqp`/`amqps`, `mssql`, and any JDBC subprotocol. Body must be 10+ chars of non-whitespace, non-quote characters so we don't accept stubs. Skipped in agent mode -- the agent needs to actually connect.

### #4 S3 / Cloud URIs (agent_safe = **false**)

```text
(?i)s3://[a-z0-9][\w.\-]{1,61}[a-z0-9](?:/[^\s"'<>]*)*
```

Validates the bucket portion (must start and end with alphanumeric, total 3..63 chars per S3 naming rules) and allows any non-quoted path. Agent needs the literal URI for `aws s3 ...` calls.

### #5 URLs with Secrets (agent_safe = **false**)

```text
(?i)https?://[^\s"'<>]+(?:token|key|secret|api_key|apikey|access_token|auth|password|client_secret|session_id)=[^\s"'<>&]+
```

Any HTTP/HTTPS URL that contains a known sensitive query-string param. Agent-unsafe so the agent can still fetch the URL; even though it contains a secret, replacing it with `[SECRET_URL_1]` would break the call.

### #6 AWS Access Key IDs

- prefix: `AWS_KEY`, agent_safe: **true**.

```text
(?:AKIA|ABIA|ACCA|ASIA)[A-Z0-9]{16}
```

Anchored on the four AWS key ID prefixes (`AKIA` long-term, `ABIA` STS, `ACCA` service-specific, `ASIA` temporary). The 16-character body matches AWS's fixed length.

### #7 GCP API Keys

- prefix: `GCP_KEY`, agent_safe: **true**.

```text
AIza[A-Za-z0-9_-]{35}
```

Google API keys are always `AIza` + 35 base64url chars (total 39).

### #8 Azure Storage / SAS Keys

- prefix: `AZURE_KEY`, agent_safe: **true**.

```text
(?:AccountKey|SharedAccessKey|sig)=[A-Za-z0-9+/=]{40,}
```

### #8b Azure SAS Tokens (full query-string style)

- prefix: `AZURE_SAS`, agent_safe: **true**.

```text
(?i)[?&](?:sv|se|sp|sig|srt|ss|spr)=[^&\s]{8,}(?:&(?:sv|se|sp|sig|srt|ss|spr)=[^&\s]+){2,}
```

Looks for a `?sv=...&se=...&sig=...` style chain -- requires at least three of the canonical SAS params back-to-back so we don't false-positive on unrelated query strings.

### #8c Azure AD / Entra Client Secrets

- prefix: `AZURE_CLIENT_SECRET`, capture group: 1, agent_safe: **true**.

```text
(?i)(?:client[_-]?secret|AZURE_CLIENT_SECRET)\s*[:=]\s*['"]?([A-Za-z0-9~._-]{34,})['"]?
```

The leading keyword (and optional surrounding quotes) is matched only as context. Only the secret value (group 1) is tokenized; the `client_secret=` part is preserved verbatim.

### #8d Azure Subscription / Tenant / Client IDs (agent_safe = **false**)

- prefix: `AZURE_ID`, capture group: 1.

```text
(?i)(?:AZURE_(?:SUBSCRIPTION|TENANT|CLIENT)_ID|(?:subscription|tenant|client)[_-]?id)\s*[:=]\s*['"]?([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})['"]?
```

These are GUIDs the agent may need verbatim (to call Azure CLI), so they are non-agent-safe.

### #8e Azure Cognitive Services / AI Services Keys

- prefix: `AZURE_COG_KEY`, capture group: 1, agent_safe: **true**.

```text
(?i)(?:Ocp-Apim-Subscription-Key|api[_-]?key|AZURE_(?:OPENAI|COGNITIVE|AI)_(?:API_)?KEY)\s*[:=]\s*['"]?([0-9a-fA-F]{32})['"]?
```

32 hex chars is the canonical Azure key length.

### #8f Azure Connection Strings (agent_safe = **false**)

- prefix: `AZURE_CONN_STR`.

```text
(?i)(?:Endpoint|DefaultEndpointsProtocol)=\S*(?:(?:SharedAccessKey|AccountKey)=[A-Za-z0-9+/=]{30,})[^\s;]*
```

Tokenizes the **whole** connection string so the inner key never leaks even after Aho-Corasick replacement, but only when an embedded `SharedAccessKey`/`AccountKey` is present.

### #8g Azure DevOps PAT

- prefix: `AZURE_PAT`, capture group: 1, agent_safe: **true**.

```text
(?i)(?:AZURE_DEVOPS_PAT|SYSTEM_ACCESSTOKEN)\s*[:=]\s*['"]?([a-z0-9]{52})['"]?
```

### #8h Azure App Configuration Connection Strings (agent_safe = **false**)

- prefix: `AZURE_APP_CFG`.

```text
(?i)Endpoint=https://[^;]+\.azconfig\.io;Id=[^;]+;Secret=[A-Za-z0-9+/=]+
```

### #8i OpenAI API Keys

- prefix: `OPENAI_KEY`, agent_safe: **true**.

```text
sk-(?:proj-)?[A-Za-z0-9]{20,}T3BlbkFJ[A-Za-z0-9]{20,}|sk-proj-[A-Za-z0-9_-]{40,}|sk-[A-Za-z0-9]{40,}
```

Three alternations:

1. Classic OpenAI keys (`sk-...T3BlbkFJ...`) -- the `T3BlbkFJ` marker is the literal middle of every legacy key.
2. New project-scoped keys (`sk-proj-...`).
3. Generic `sk-` + 40+ alnum fallback for newer or self-hosted formats.

### #8j Anthropic / Claude API Keys

- prefix: `ANTHROPIC_KEY`, agent_safe: **true**.

```text
sk-ant-(?:api03-)?[A-Za-z0-9_-]{20,}
```

### #8k Google Gemini / AI Studio API Keys

- prefix: `GEMINI_KEY`, agent_safe: **true**.

```text
AIzaSy[A-Za-z0-9_-]{33}
```

More specific than the generic GCP rule (#7) because Gemini keys always start `AIzaSy` and have the full 39-char length.

### #9 Slack Tokens

- prefix: `SLACK`, agent_safe: **true**.

```text
xox[bpoas]-[A-Za-z0-9-]{10,}
```

Covers `xoxb` (bot), `xoxp` (user), `xoxo` (legacy OAuth), `xoxa` (workspace), `xoxs` (admin/oauth).

### #10 GitHub Tokens

- prefix: `GITHUB_TOKEN`, agent_safe: **true**.

```text
(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}
```

Personal, OAuth, user-to-server, server-to-server, refresh.

### #11 Google OAuth

- prefix: `OAUTH_SECRET`, agent_safe: **true**.

```text
GOCSPX-[A-Za-z0-9_-]{20,}
```

### #12 Docker Tokens

- prefix: `DOCKER_TOKEN`, agent_safe: **true**.

```text
dkr_pat_[A-Za-z0-9_-]{20,}
```

### #13 Env Var Secrets

- prefix: `ENV_SECRET`, agent_safe: **true**.

```text
(?im)(?:^|[\n\r])[\t ]*(?:export\s+)?(?:(?:DATABASE|DB|MONGO|MYSQL|POSTGRES|REDIS|RABBIT|AMQP|ELASTIC|SMTP|S3|AZURE|STRIPE|TWILIO|SENDGRID|SLACK|DISCORD|WEBHOOK|DATADOG|SENTRY|NEWRELIC|PAGERDUTY|GRAFANA|VAULT)[_]?(?:URL|URI|DSN|PASSWORD|PASSWD|PWD|SECRET|TOKEN|KEY|CREDENTIALS|AUTH|API_KEY|ACCESS_KEY|SECRET_KEY|AUTH_TOKEN))=[^\s]{4,}
```

Catches `.env`-style lines like `DATABASE_URL=...` or `STRIPE_SECRET_KEY=...`. The leading `(?im)` enables case-insensitive matching and multiline mode so `^` anchors to a line start; `(?:^|[\n\r])` makes sure we only match at the start of a line (so a key like `URL=xxx` embedded in prose is ignored).

The "service" half (left side of the underscore) lists the most common dotenv prefixes used by the targeted families. The "kind" half (right side) is the typical secret-bearing suffix vocabulary.

### #14 Password Hashes

- prefix: `HASH`, agent_safe: **true**.

```text
\$(?:2[aby]|5|6|argon2[id]?|scrypt|pbkdf2-sha256)\$[^\s"':]{20,}
```

Recognizes the Modular Crypt Format used by bcrypt (`$2a`/`$2b`/`$2y`), SHA-256 (`$5$`), SHA-512 (`$6$`), Argon2 (`$argon2i$`, `$argon2d$`, `$argon2id$`), `$scrypt$`, and `$pbkdf2-sha256$`.

### #15 Base64 Secrets

- prefix: `B64_SECRET`, agent_safe: **true**.

```text
(?i)(?:password|passwd|pwd|secret|token|key|auth|credential|api_key)\s*[:=]\s*['""]?[A-Za-z0-9+/]{40,}={0,2}['""]?
```

Generic catch for `password = base64(...)` style lines that escape the more specific rules above.

### #16 IBAN Numbers

- prefix: `IBAN`, agent_safe: **true**.

```text
\b[A-Z]{2}\d{2}\s?[A-Z0-9]{4}\s?(?:[A-Z0-9]{4}\s?){2,7}[A-Z0-9]{1,4}\b
```

Country code (2 letters) + check digits + 3..8 four-char groups + 1..4 trailing chars, with optional spaces between groups.

### #17 Credit Cards

- prefix: `CC`, agent_safe: **true**.

```text
\b(?:4[0-9]{3}[\s-]?[0-9]{4}[\s-]?[0-9]{4}[\s-]?[0-9]{4}|5[1-5][0-9]{2}[\s-]?[0-9]{4}[\s-]?[0-9]{4}[\s-]?[0-9]{4}|3[47][0-9]{2}[\s-]?[0-9]{6}[\s-]?[0-9]{5}|6(?:011|5[0-9]{2})[\s-]?[0-9]{4}[\s-]?[0-9]{4}[\s-]?[0-9]{4})\b
```

Covers Visa (`4...`), MasterCard (`51..55`), American Express (`34`/`37`, 15 digits, 4-6-5), and Discover (`6011` or `65xx`). Accepts spaces or hyphens as separators.

### #18 Canadian SIN

- prefix: `CAN_SIN`, capture group: 1, agent_safe: **true**.

```text
(?i)(?:sin|social\s*insurance(?:\s*number)?)[:\s#]*?(\b[1-9]\d{2}[-\s]?\d{3}[-\s]?\d{3}\b)
```

Anchored on the keyword to avoid catching any 9-digit number; only the digits themselves (group 1) are tokenized. First digit must be 1..9 (matches the official Canadian SIN format).

### #19 SSN / Tax IDs

- prefix: `SSN`, agent_safe: **true**.

```text
\b\d{3}-\d{2}-\d{4}\b
```

Strict `123-45-6789` format. No keyword anchor; relies on the dash-grouping being distinctive enough.

### #19 (cont.) Passport Numbers

- prefix: `PASSPORT`, capture group: 1, agent_safe: **true**.

```text
(?i)passport[:\s#]*?([A-Z]{1,2}\d{6,9}[A-Z]?)\b
```

(There are two entries labeled `// 19.` in the file -- this is the second one. Keyword-anchored just like SIN.)

### #20 Driver Licenses

- prefix: `DRIVER_LIC`, capture group: 1, agent_safe: **true**.

```text
(?i)driver'?s?\s*(?:license|lic|licence)[:\s#]*?([A-Z]\d{7,14})\b
```

### #21 IPv6 Addresses (agent_safe = **false**)

- prefix: `IPv6`.

```text
\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b|\b(?:[0-9a-fA-F]{1,4}:){1,7}:(?:[0-9a-fA-F]{1,4}:){0,5}[0-9a-fA-F]{1,4}\b
```

Two alternations: the canonical 8-group form, and a compressed-form fallback with `::`.

### #22 CIDR Ranges (agent_safe = **false**)

- prefix: `CIDR`.

```text
\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)/(?:3[0-2]|[12]?\d)\b
```

A proper IPv4 octet validator (0..255) + `/0`..`/32` prefix. Listed **before** the plain IPv4 rule so the longer form matches first.

### #23 IPv4 Addresses (agent_safe = **false**)

- prefix: `IP`.

```text
\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b
```

Same octet validator without the CIDR suffix. Token prefix is just `IP` (not `IP4`) so the token map shows `[IP_1]`, `[IP_2]`, ... in the UI.

### #24 MAC Addresses (agent_safe = **false**)

- prefix: `MAC`.

```text
\b[0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5}\b
```

Six hex pairs separated by `:` or `-`.

### #25 Email Addresses (agent_safe = **false**)

- prefix: `EMAIL`.

```text
\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b
```

Pragmatic email regex -- not strict RFC 5322 but good enough for redaction.

### #26 Phone Numbers (agent_safe = **false**)

- prefix: `PHONE`.

```text
(?:\+\d{1,3}[\s-]?)?(?:\(?\d{3}\)?[\s.\-]?)\d{3}[\s.\-]?\d{4}\b
```

Optional `+` country code (1..3 digits), then NANP-style `(XXX) XXX-XXXX` allowing spaces, dots, dashes, or no separator at all.

### #27 UUIDs (agent_safe = **false**)

- prefix: `UUID`.

```text
\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b
```

### #28 Hostnames / FQDNs (agent_safe = **false**)

- prefix: `HOST`.

```text
(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.){2,}(?:com|net|org|io|dev|co|gov|edu|info|us|uk|de|fr|jp|au|ca|nl)\b
```

Requires **at least two** labels before a known TLD, so plain `example.com` is matched (one subdomain `example`, plus the TLD `com`) but a bare top-level word is not. The label rule enforces RFC 1035 (start/end alphanumeric, hyphens allowed in the middle, max 63 chars).

### #29 API Keys / Tokens (broad catch-all, agent_safe = **false**)

- prefix: `API_KEY`.

```text
(?i)\b(?:sk|pk|api|key|token|secret|access|auth)[_-]?(?:live|test|prod|dev)?[_-]?[A-Za-z0-9]{20,}\b
```

Deliberately permissive. This is positioned at the end of the catalog so that all the specific rules above get a chance to claim the value first. In agent mode it's disabled outright because it would over-tokenize ordinary identifiers (long commit hashes, IDs, etc.) the agent needs verbatim.

### #30 Canadian Postal Codes (agent_safe = **false**)

- prefix: `CAN_POSTAL`.

```text
\b[ABCEGHJ-NPRSTVXY]\d[ABCEGHJ-NPRSTV-Z][\s-]?\d[ABCEGHJ-NPRSTV-Z]\d\b
```

Implements Canada Post's first-letter restriction (no D, F, I, O, Q, U, W, Z to start) and the inner-letter restriction (no D, F, I, O, Q, U).

### #31 Sensitive Paths (agent_safe = **false**)

- prefix: `PATH`.

```text
(?:/(?:etc/(?:shadow|passwd|ssl/private|sudoers)|home/[^\s/]+/\.(?:ssh|aws|kube|docker|bash_history|gnupg)|var/(?:lib/(?:mysql|postgresql)[^\s"']*|log/(?:auth|secure))|root/\.(?:ssh|bash_history))[^\s"']*)
```

Specific high-value system paths: `/etc/shadow`, `/etc/passwd`, `/etc/ssl/private/...`, `/etc/sudoers`, every user's `~/.ssh`, `~/.aws`, `~/.kube`, `~/.docker`, `~/.bash_history`, `~/.gnupg`, MySQL/Postgres data dirs, `/var/log/auth*`, `/var/log/secure*`, and root's `~/.ssh`/`~/.bash_history`. Agent-unsafe so the agent can still operate on real paths.

---

## 7. Deterministic Registration (DB schema / forced values)

Not everything DataVeil hides is regex-detected. Database schema identifiers are registered up front by the backend so the model never sees real table or column names.

```43:61:1sidekickdesk/src-tauri/src/dataveil/engine.rs
pub fn register_schema_terms(
    &self,
    conversation_id: &str,
    tables: &[String],
    columns: &[String],
) -> AppResult<usize> {
    let mut dicts = self.dictionaries.lock()
        .map_err(|_| AppError::General("Dictionary lock error".into()))?;
    let dict = dicts.entry(conversation_id.to_string())
        .or_insert_with(TokenDictionary::new);
    let before = dict.entry_count();
    for name in tables {
        dict.register_term("TABLE", name);
    }
    for name in columns {
        dict.register_term("COLUMN", name);
    }
    Ok(dict.entry_count() - before)
}
```

`register_term` is the same code path as a regex hit, but skips very short names so plain English isn't garbled:

```56:68:1sidekickdesk/src-tauri/src/dataveil/dictionary.rs
/// Register a deterministic identifier (DB table/column name, or a known
/// sensitive value) under a fixed `token_prefix` and return its token. Unlike
/// `anonymize`, this does not rely on a regex PATTERN matching the value.
///
/// Very short identifiers (<= 2 chars, e.g. `id`) are skipped and returned
/// unchanged -- tokenizing them would garble ordinary prose. Prefixes in use:
/// `TABLE`, `COLUMN`, `DBVALUE` (surfaced in the Token Map via `get_map`).
pub fn register_term(&mut self, token_prefix: &str, value: &str) -> String {
    if value.chars().count() <= 2 {
        return value.to_string();
    }
    self.register(token_prefix, value)
}
```

Three deterministic prefixes are surfaced in the UI: `TABLE`, `COLUMN`, `DBVALUE`. These don't have a `Pattern` entry, so the `get_map` loop has a second pass that labels them by prefix:

```197:217:1sidekickdesk/src-tauri/src/dataveil/dictionary.rs
// Deterministically-registered terms (DB schema tables/columns, forced DB
// values via `register_term`) use prefixes that no regex PATTERN owns, so
// the loop above misses them. Surface them too so every registered term
// stays auditable in the Token Map UI.
for (original, token) in &self.forward {
    let (category, category_name) = if token.starts_with("[TABLE_") {
        ("table", "Database Table")
    } else if token.starts_with("[COLUMN_") {
        ("column", "Database Column")
    } else if token.starts_with("[DBVALUE_") {
        ("dbvalue", "Database Value")
    } else {
        continue;
    };
    entries.push(TokenMapEntry {
        category: category.to_string(),
        category_name: category_name.to_string(),
        original: original.clone(),
        token: token.clone(),
    });
}
```

Where `register_schema_terms` is called from the backend:

```163:166:1sidekickdesk/src-tauri/src/commands/database_commands.rs
if let Some(cid) = conversation_id.filter(|c| !c.is_empty()) {
    let (tables, columns) = schema.all_identifiers();
    let _ = state.dictionary_manager.register_schema_terms(&cid, &tables, &columns);
}
```

And when building the schema digest sent to the agent:

```296:301:1sidekickdesk/src-tauri/src/commands/database_commands.rs
let (tables, columns) = schema.all_identifiers();
let _ = state.dictionary_manager.register_schema_terms(&conversation_id, &tables, &columns);

// Anonymize the real-name digest -> tokenized digest for the model.
let real = schema.real_digest();
let tokenized = state.dictionary_manager.anonymize(&conversation_id, &real)?.sanitized_text;
```

Because tables/columns are already registered before `anonymize` is called, the `replace_forward` pass picks them up alongside regex hits and emits `[TABLE_n]` / `[COLUMN_n]` tokens.

---

## 8. De-anonymization

The reverse is more permissive than the forward path to account for LLMs that sometimes strip brackets off tokens:

```136:176:1sidekickdesk/src-tauri/src/dataveil/dictionary.rs
pub fn deanonymize(&self, text: &str) -> String {
    if self.reverse.is_empty() {
        return text.to_string();
    }

    // Build patterns for both bracketed and unbracketed token forms.
    // Bracketed tokens are longer so LeftmostLongest will prefer them
    // when both brackets are present, falling back to unbracketed matches.
    let mut patterns: Vec<String> = Vec::new();
    let mut values: Vec<String> = Vec::new();

    let mut tokens: Vec<&String> = self.reverse.keys().collect();
    tokens.sort_by(|a, b| b.len().cmp(&a.len()));

    for token in &tokens {
        let original = self.reverse[*token].clone();

        // Add the bracketed form (e.g., "[CONN_STR_1]")
        patterns.push((*token).clone());
        values.push(original.clone());

        // Also add the unbracketed form (e.g., "CONN_STR_1") for LLM responses
        // that strip brackets
        if token.starts_with('[') && token.ends_with(']') {
            let unbracketed = &token[1..token.len() - 1];
            patterns.push(unbracketed.to_string());
            values.push(original);
        }
    }

    let pattern_refs: Vec<&str> = patterns.iter().map(|p| p.as_str()).collect();
    let value_refs: Vec<&str> = values.iter().map(|v| v.as_str()).collect();

    match AhoCorasick::builder()
        .match_kind(aho_corasick::MatchKind::LeftmostLongest)
        .build(&pattern_refs)
    {
        Ok(ac) => ac.replace_all(text, &value_refs),
        Err(_) => text.to_string(),
    }
}
```

Both `[JWT_1]` and `JWT_1` are accepted. `LeftmostLongest` matching ensures that when the brackets are present we still consume them along with the inner identifier rather than leaving stray `[]` behind.

The de-anonymization round-trip is verified by tests:

```283:295:1sidekickdesk/src-tauri/src/dataveil/dictionary.rs
/// anonymize -> deanonymize restores the exact original (also when the LLM
/// strips the brackets off the token).
#[test]
fn anonymize_deanonymize_round_trips() {
    let original = format!(
        "Connect with postgres://user:pass@db.example.com:5432/app and token {JWT}."
    );
    let mut d = TokenDictionary::new();
    let sanitized = d.anonymize(&original).sanitized_text;
    assert_ne!(sanitized, original);
    assert_eq!(d.deanonymize(&sanitized), original);
    // Brackets stripped by the model still de-anonymize.
    let unbracketed = sanitized.replace('[', "").replace(']', "");
    assert_eq!(d.deanonymize(&unbracketed), original);
}
```

---

## 9. Lifecycle & Isolation

`DictionaryManager` keeps one `TokenDictionary` per `conversation_id`, behind a single `Mutex<HashMap<...>>`:

```7:17:1sidekickdesk/src-tauri/src/dataveil/engine.rs
pub struct DictionaryManager {
    /// conversation_id -> TokenDictionary
    dictionaries: Mutex<HashMap<String, TokenDictionary>>,
}

impl DictionaryManager {
    pub fn new() -> Self {
        Self {
            dictionaries: Mutex::new(HashMap::new()),
        }
    }
```

Manager API surface (all backed by Tauri commands):

| Method | Purpose |
|--------|---------|
| `anonymize(cid, text)` | Full pattern set; used for normal chat. |
| `anonymize_for_agent(cid, text)` | Agent-safe subset only. Shares the same dictionary so the same de-anonymization works. |
| `register_schema_terms(cid, tables, columns)` | Register `TABLE_` / `COLUMN_` tokens up front. |
| `deanonymize(cid, text)` | Restore tokens in an AI response. Returns the text unchanged if no dictionary exists yet. |
| `get_map(cid)` | Return every active mapping for the UI panel. |
| `clear(cid)` | Wipe a single conversation's mappings. |
| `remove(cid)` | Drop the dictionary entirely (called when a conversation is deleted). |
| `clear_all()` | Wipe every conversation's mappings (called on logout to prevent cross-session leaks). |

The cross-session wipe is verified by a test:

```153:162:1sidekickdesk/src-tauri/src/dataveil/engine.rs
#[test]
fn clear_all_prevents_cross_session_leak() {
    let m = DictionaryManager::new();
    m.anonymize("c1", &format!("token {JWT}")).unwrap();
    assert!(!m.get_map("c1").unwrap().is_empty());
    // Logout wipes every conversation's mapping.
    m.clear_all();
    assert!(m.get_map("c1").unwrap().is_empty());
}
```

Per-conversation isolation is verified too -- a different conversation has its own (empty) dictionary, and a token registered under `c1` cannot be de-anonymized as part of `c2`:

```115:123:1sidekickdesk/src-tauri/src/dataveil/engine.rs
#[test]
fn anonymize_is_isolated_per_conversation() {
    let m = DictionaryManager::new();
    let r = m.anonymize("c1", &format!("token {JWT}")).unwrap();
    assert!(r.sanitized_text.contains("[JWT_1]"));
    // A different conversation has its own (empty) dictionary.
    assert!(m.get_map("c2").unwrap().is_empty());
    assert_eq!(m.deanonymize("c1", &r.sanitized_text).unwrap(), format!("token {JWT}"));
}
```

---

## 10. Tauri Command Surface

```1:65:1sidekickdesk/src-tauri/src/commands/dataveil_commands.rs
use tauri::State;
use crate::dataveil::dictionary::{AnonymizeResult, TokenMapEntry};
use crate::error::AppResult;
use crate::state::AppState;

#[tauri::command]
pub fn anonymize_text(
    state: State<'_, AppState>,
    conversation_id: String,
    text: String,
) -> AppResult<AnonymizeResult> {
    state.dictionary_manager.anonymize(&conversation_id, &text)
}

/// Anonymize using only the agent-safe pattern subset (used before sending an
/// /agent prompt). Redacts pure secrets/credentials and financial/government
/// IDs while leaving connection strings, URIs, hosts, IPs, identifiers, and
/// paths intact so the agent's tool calls keep working.
#[tauri::command]
pub fn anonymize_text_for_agent(
    state: State<'_, AppState>,
    conversation_id: String,
    text: String,
) -> AppResult<AnonymizeResult> {
    state.dictionary_manager.anonymize_for_agent(&conversation_id, &text)
}

#[tauri::command]
pub fn deanonymize_text(
    state: State<'_, AppState>,
    conversation_id: String,
    text: String,
) -> AppResult<String> {
    state.dictionary_manager.deanonymize(&conversation_id, &text)
}

#[tauri::command]
pub fn get_token_map(
    state: State<'_, AppState>,
    conversation_id: String,
) -> AppResult<Vec<TokenMapEntry>> {
    state.dictionary_manager.get_map(&conversation_id)
}

#[tauri::command]
pub fn clear_token_map(
    state: State<'_, AppState>,
    conversation_id: String,
) -> AppResult<()> {
    state.dictionary_manager.clear(&conversation_id)
}
```

The matching JS wrappers:

```449:462:1sidekickdesk/src/lib/tauri.ts
// DataVeil commands
export const anonymizeText = (conversationId: string, text: string) =>
  invoke<AnonymizeResult>("anonymize_text", { conversationId, text });
// Agent-safe subset: redacts pure secrets/credentials and financial/government
// IDs but keeps connection strings, URIs, hosts, IPs, identifiers, and paths
// intact so the agent's tool calls keep working.
export const anonymizeTextForAgent = (conversationId: string, text: string) =>
  invoke<AnonymizeResult>("anonymize_text_for_agent", { conversationId, text });
export const deanonymizeText = (conversationId: string, text: string) =>
  invoke<string>("deanonymize_text", { conversationId, text });
export const getTokenMap = (conversationId: string) =>
  invoke<TokenMapEntry[]>("get_token_map", { conversationId });
export const clearTokenMap = (conversationId: string) =>
  invoke<void>("clear_token_map", { conversationId });
```

---

## 11. Where DataVeil Is Called From

### 11.1 Chat send (`chatStore.ts`)

When **Secure Mode** is on, the chat store anonymizes the outgoing message before persisting/streaming. Agent commands use the agent-safe subset; everything else uses the full subset.

```209:222:1sidekickdesk/src/stores/chatStore.ts
const agentMode = isAgentCommand(content) || (isAgentConversation && !startsOtherCommand);

// Secure Mode: anonymize content before sending to AI. In agent mode we use
// the agent-safe subset (pure secrets/credentials and financial/government
// IDs only) so connection strings, URIs, hosts, IPs, identifiers, and paths
const { settings } = useSettingsStore.getState();
const secureMode = settings.secure_mode;
let messageToSend = content;
if (secureMode && conversationId) {
  try {
    const result = agentMode
      ? await api.anonymizeTextForAgent(conversationId, content)
      : await api.anonymizeText(conversationId, content);
    messageToSend = result.sanitized_text;
```

### 11.2 Chat receive (`chatStore.ts`)

The streamed/full AI response is de-anonymized before being shown:

```617:623:1sidekickdesk/src/stores/chatStore.ts
// Secure Mode: de-anonymize AI response before displaying
const finalize = async (rawContent: string) => {
  let finalContent = rawContent;
  if (secureMode && conversationId) {
    try {
      finalContent = await api.deanonymizeText(conversationId, rawContent);
    } catch (e) {
```

### 11.3 Agent: connected-database schema digest

The agent prompt builder anonymizes the real-name schema digest into a tokenized digest using the full pattern set, so the model only ever sees `[TABLE_n]`/`[COLUMN_n]`:

```666:679:1sidekickdesk/src-tauri/src/ai/agent.rs
let schema: crate::database::SchemaCache = serde_json::from_str(&schema_json).ok()?;
let tokenized = state
    .dictionary_manager
    .anonymize(conversation_id, &schema.real_digest())
    .ok()?
    .sanitized_text;
```

### 11.4 Agent: ambient terminal context

Recent terminal output is folded into the system prompt only when explicitly enabled. In Secure Mode it passes through the agent-safe anonymizer before it can leave the machine:

```713:723:1sidekickdesk/src-tauri/src/ai/agent.rs
let mut digest = state
    .terminal_manager
    .command_history()
    .digest(session_id)?;
if secure_mode {
    digest = state
        .dictionary_manager
        .anonymize_for_agent(conversation_id, &digest)
        .ok()?
        .sanitized_text;
}
```

### 11.5 Documentation generation

The documentation generator also runs anonymize/deanonymize around its prompt and response so the model never sees secrets present in source files:

```257:300:1sidekickdesk/src-tauri/src/commands/documentation_commands.rs
prompt = state
    .dictionary_manager
    .anonymize(&conversation_id, &prompt)?
    .sanitized_text;
...
state
    .dictionary_manager
    .deanonymize(&conversation_id, &raw)
    .unwrap_or(raw)
```

---

## 12. UI: Token Map Panel

The center panel exposes a "Token Map" tab that lists every active mapping for the current conversation, grouped by category with a colored swatch. Clearing it calls `clearTokenMap`:

```64:90:1sidekickdesk/src/components/center/TokenMapPanel.tsx
const fetchMap = useCallback(async () => {
  if (!conversationId) {
    setEntries([]);
    return;
  }
  try {
    const map = await api.getTokenMap(conversationId);
    setEntries(map);
  } catch {
    // Ignore errors
  }
}, [conversationId]);

// Fetch on mount, conversation change, and after streaming ends
useEffect(() => {
  fetchMap();
}, [fetchMap, isStreaming]);

const handleClear = async () => {
  if (!conversationId) return;
  try {
    await api.clearTokenMap(conversationId);
    setEntries([]);
  } catch {
    // Ignore
  }
};
```

The category colors map to the pattern `key`s in `patterns.rs`:

```14:55:1sidekickdesk/src/components/center/TokenMapPanel.tsx
const CATEGORY_COLORS: Record<string, string> = {
  priv: "bg-red-400",
  jwt: "bg-pink-400",
  conn: "bg-teal-400",
  s3: "bg-amber-400",
  url: "bg-purple-400",
  aws: "bg-amber-400",
  gcp: "bg-emerald-400",
  az: "bg-sky-400",
  az_sas: "bg-sky-400",
  az_ad: "bg-sky-300",
  az_id: "bg-sky-300",
  az_cog: "bg-sky-500",
  az_conn: "bg-sky-400",
  az_pat: "bg-sky-300",
  az_cfg: "bg-sky-400",
  oai: "bg-emerald-500",
  anth: "bg-amber-500",
  gem: "bg-blue-500",
  slk: "bg-fuchsia-400",
  gh: "bg-purple-400",
  oa: "bg-rose-400",
  dock: "bg-cyan-400",
  env: "bg-yellow-400",
  hash: "bg-slate-400",
  b64: "bg-indigo-400",
  iban: "bg-lime-400",
  cc: "bg-emerald-400",
  ssn: "bg-orange-400",
  pass: "bg-fuchsia-400",
  dl: "bg-violet-400",
  ip6: "bg-cyan-400",
  cidr: "bg-sky-400",
  ip4: "bg-cyan-400",
  mac: "bg-purple-400",
  email: "bg-amber-400",
  phone: "bg-blue-400",
  uuid: "bg-orange-400",
  host: "bg-cyan-300",
  api: "bg-red-400",
  fp: "bg-green-400",
};
```

---

## 13. Quick Reference: Pattern -> Token Prefix -> Agent Safety

| # | Name | `key` | Token Prefix | `agent_safe` |
|---|------|------|--------------|--------------|
| 1 | Private Keys | `priv` | `PRIVATE_KEY` | true |
| 2 | JWT Tokens | `jwt` | `JWT` | true |
| 3 | Connection Strings | `conn` | `CONN_STR` | false |
| 4 | S3 / Cloud URIs | `s3` | `S3_URI` | false |
| 5 | URLs with Secrets | `url` | `SECRET_URL` | false |
| 6 | AWS Keys | `aws` | `AWS_KEY` | true |
| 7 | GCP API Keys | `gcp` | `GCP_KEY` | true |
| 8 | Azure Storage / SAS Keys | `az` | `AZURE_KEY` | true |
| 8b | Azure SAS Tokens | `az_sas` | `AZURE_SAS` | true |
| 8c | Azure AD Client Secrets | `az_ad` | `AZURE_CLIENT_SECRET` | true |
| 8d | Azure Identifiers | `az_id` | `AZURE_ID` | false |
| 8e | Azure Cognitive Services Keys | `az_cog` | `AZURE_COG_KEY` | true |
| 8f | Azure Connection Strings | `az_conn` | `AZURE_CONN_STR` | false |
| 8g | Azure DevOps PAT | `az_pat` | `AZURE_PAT` | true |
| 8h | Azure App Config | `az_cfg` | `AZURE_APP_CFG` | false |
| 8i | OpenAI API Keys | `oai` | `OPENAI_KEY` | true |
| 8j | Anthropic API Keys | `anth` | `ANTHROPIC_KEY` | true |
| 8k | Gemini API Keys | `gem` | `GEMINI_KEY` | true |
| 9 | Slack Tokens | `slk` | `SLACK` | true |
| 10 | GitHub Tokens | `gh` | `GITHUB_TOKEN` | true |
| 11 | Google OAuth | `oa` | `OAUTH_SECRET` | true |
| 12 | Docker Tokens | `dock` | `DOCKER_TOKEN` | true |
| 13 | Env Var Secrets | `env` | `ENV_SECRET` | true |
| 14 | Password Hashes | `hash` | `HASH` | true |
| 15 | Base64 Secrets | `b64` | `B64_SECRET` | true |
| 16 | IBAN Numbers | `iban` | `IBAN` | true |
| 17 | Credit Cards | `cc` | `CC` | true |
| 18 | Canadian SIN | `sin` | `CAN_SIN` | true |
| 19a | SSN / Tax IDs | `ssn` | `SSN` | true |
| 19b | Passport Numbers | `pass` | `PASSPORT` | true |
| 20 | Driver Licenses | `dl` | `DRIVER_LIC` | true |
| 21 | IPv6 Addresses | `ip6` | `IPv6` | false |
| 22 | CIDR Ranges | `cidr` | `CIDR` | false |
| 23 | IPv4 Addresses | `ip4` | `IP` | false |
| 24 | MAC Addresses | `mac` | `MAC` | false |
| 25 | Email Addresses | `email` | `EMAIL` | false |
| 26 | Phone Numbers | `phone` | `PHONE` | false |
| 27 | UUIDs | `uuid` | `UUID` | false |
| 28 | Hostnames / FQDNs | `host` | `HOST` | false |
| 29 | API Keys / Tokens (catch-all) | `api` | `API_KEY` | false |
| 30 | Canadian Postal Codes | `capost` | `CAN_POSTAL` | false |
| 31 | Sensitive Paths | `fp` | `PATH` | false |
| -- | DB tables (deterministic) | `table` | `TABLE` | n/a |
| -- | DB columns (deterministic) | `column` | `COLUMN` | n/a |
| -- | DB values (deterministic) | `dbvalue` | `DBVALUE` | n/a |

---

## 14. Tests

`dataveil/dictionary.rs` and `dataveil/engine.rs` ship with unit tests that lock in the contract:

- `redacts_each_secret_category` -- each of the high-value categories produces the expected token and the raw secret no longer appears in the output.
- `anonymize_deanonymize_round_trips` -- a mixed-content string round-trips exactly, including when the LLM has stripped the brackets off tokens.
- `benign_text_is_untouched` -- plain prose is unchanged and registers nothing.
- `agent_mode_redacts_secrets_but_keeps_actionable_values` -- in agent mode, JWTs/keys are redacted but connection strings and paths pass through verbatim, and the full original is still restorable.
- `clear_empties_the_dictionary` -- clearing wipes the mapping and previously-tokenized text can no longer be restored.
- `anonymize_is_isolated_per_conversation` -- a second conversation starts with an empty dictionary.
- `schema_terms_tokenize_and_round_trip` -- `TABLE`/`COLUMN` registration round-trips through SQL, and very short identifiers (`id`) are deliberately skipped.
- `clear_all_prevents_cross_session_leak` -- logout wipes every conversation's mapping.

Run them with:

```bash
cd 1sidekickdesk
cargo test --manifest-path src-tauri/Cargo.toml dataveil
```

---

## 15. Extending DataVeil

To add a new sensitive-value category:

1. Add a new `Pattern { ... }` entry inside `build_patterns()` in `1sidekickdesk/src-tauri/src/dataveil/patterns.rs`. Pick a unique `key`, a distinctive `token_prefix`, and decide `agent_safe`.
2. Place the entry above the broad `API Keys / Tokens` catch-all (#29) so the specific rule claims the value first.
3. Add a color swatch entry under the new `key` in `CATEGORY_COLORS` inside `1sidekickdesk/src/components/center/TokenMapPanel.tsx` so the Token Map UI renders it nicely.
4. Add a unit test in `dictionary.rs` (extend the `redacts_each_secret_category` cases or add a new `#[test]`) that proves the value is detected, replaced with the right token, and round-trips through `deanonymize`.

No frontend type changes are required -- new categories surface automatically through `getTokenMap`.
