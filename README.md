# DataVeil Proxy

A high-performance Rust **anonymizing LLM gateway**. It sits in front of OpenAI,
Anthropic, and Google Gemini as a transparent proxy: it detects secrets/PII in
every request, swaps each value for a deterministic placeholder token
(`[JWT_1]`, `[CONN_STR_2]`, …), forwards the sanitized request to the real
provider using a server-held key, and restores the originals in the response —
**including streaming (SSE) responses**, where a token split across chunks is
reassembled before it reaches the client.

Application developers point each provider's own SDK at the proxy (changing only
the `base_url`) and authenticate with a proxy-issued `dv_…` key. The real
provider keys never leave the server.

> **Trust boundary.** To anonymize, the proxy necessarily sees plaintext. It is a
> privacy boundary against the *upstream provider*, not a zero-knowledge system,
> and holds tenants' provider keys — run it as a trusted, hardened component
> (TLS in/out, least privilege). Detection is heuristic regex with known false
> negatives; it reduces, not eliminates, provider exposure.

## Workspace layout

| Crate | What it is |
|-------|------------|
| `dataveil-core` | The engine: detection catalog, deterministic tokenization, whole-string + streaming de-anonymization. No async/HTTP. |
| `dataveil-providers` | Default-deny per-provider JSON walkers + SSE delta adapters (OpenAI / Anthropic / Gemini). |
| `dataveil-proxy` | The axum server: auth, anonymize → forward → de-anonymize, streaming relay, SQLite store, quotas. |
| `dataveil-cli` | `dataveil-admin` — manage tenants, client keys, provider keys. |

## Build & test

```sh
cargo build --workspace
cargo test  --workspace      # engine round-trips, split-chunk streaming, provider walkers, e2e
```

## Run

```sh
cp dataveil.example.toml dataveil.toml   # then edit / set DATAVEIL_* env vars
cargo run -p dataveil-proxy              # listens on 127.0.0.1:8080 by default
```

### Point a client at it

OpenAI SDK example — just change the base URL and use your `dv_…` key:

```python
from openai import OpenAI
client = OpenAI(base_url="http://localhost:8080/openai/v1", api_key="dv_live_...")
client.chat.completions.create(model="gpt-5.5", messages=[...])      # streaming works too
```

Routes: `/openai/v1/...`, `/anthropic/v1/...`, `/gemini/v1beta/...` mirror each
provider's native paths. Per-request anonymization mode: header
`x-dataveil-mode: full|agent` (agent mode keeps connection strings, URIs, IPs,
and paths literal so tool-using agents still work).

## Auth modes

- **Config** (single operator): list `dv_…` keys and inline provider keys in
  `dataveil.toml`. No database.
- **SQLite store** (multi-tenant): set `[store].enabled = true`. Client keys are
  stored as `HMAC(pepper, key)`; provider keys are AEAD-encrypted at rest. Manage
  with the admin CLI:

```sh
export DATAVEIL_CONFIG=dataveil.toml
TENANT=$(dataveil-admin create-tenant acme | awk '{print $3}')
dataveil-admin set-provider-key "$TENANT" openai sk-real-openai-key
dataveil-admin set-allowed-models "$TENANT" gpt-5.5 gpt-5.5-mini   # optional allowlist
dataveil-admin set-budget "$TENANT" --tokens 5000000              # optional token cap
dataveil-admin issue-key "$TENANT"                                # prints the dv_ key ONCE
```

Per-tenant controls: model allowlist (403 on disallowed), token budget (429 when
exceeded, usage accounted from both non-streaming and streaming responses), and
`server.rpm_per_tenant` request-rate limiting.

## Design

See [`DataVeil_annonomyzer.MD`](DataVeil_annonomyzer.MD) for the original
on-device technique this is built from, and the implementation plan for the
full architecture, the streaming split-token algorithm, and the security model.
