# QuantGuard — Zero-Trust AI Trading Safety Gateway & Pre-Trade Risk Firewall

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB.svg)](pyproject.toml)
[![Red-Team Suite](https://img.shields.io/badge/Red--Team%20Benchmark-23%2F23%20PASSED-10b981.svg)](docs/evidence/redteam_audit_report.json)

**QuantGuard** is a lean, fail-closed **AI Trading Safety Gateway & Tiered MCP Risk Firewall** that sits between untrusted AI trading agents (Claude Code, Cursor, Codex, custom LLM pipelines) and centralized crypto perpetual exchanges (**Binance**, **Bybit**, **OKX**).

> **Safety Notice (Paper & Testnet Only):**  
> QuantGuard is an open-source research and security engineering project. Mainnet order URLs are **hard-refused in code** (`MAINNET_URL_REFUSED`). It does **not** provide investment advice and is **not** intended for real-money trading.

> **Interactive Security Console (GitHub Pages):**  
> Opens in strict read-only public mode using the shared `firewall_engine.js` verified against the Python engine (80 golden vectors + 500 fuzz parity vectors).

---

## Trust Boundary

```mermaid
flowchart LR
    Agent["Untrusted AI Agent<br/>(Bearer token: agent:*)<br/>No keys · No trusted quotes"] -->|"Intent only<br/>POST /api/v1/orders or MCP"| GW["Trusted QuantGuard Gateway<br/>Auth · Input Sanitization (PRE)<br/>8-Lock Firewall · TOTP HITL"]
    GW --> MD["Server MarketDataProvider<br/>(TTL cache, fail-closed)"]
    GW --> AP["Server AccountProvider<br/>(PaperLedger SQLite)"]
    GW -->|"ALLOW"| EX["ExecutionRouter<br/>Paper (default) / Testnet-only"]
    GW -->|"HOLD > $1,000 or rolling > $2,500"| H["Human Operator<br/>(human:* token + RFC 6238 TOTP)"]
    H -->|"APPROVED → Re-fetch fresh quote & re-validate"| GW
    GW --> Audit[("SQLite WAL + HMAC-SHA256<br/>+ External Ed25519 Anchors")]
    EX -.->|"Exchange Testnet / Simulated<br/>(Semi-trusted; no withdraw scope)"| Exch["Binance / Bybit / OKX Testnet"]
```

- **Untrusted:** AI agents and callers. Identities are bound strictly to SHA-256 hashed Bearer tokens (or pinned `--actor agent:<name>` for STDIO MCP). Caller-supplied `actor`, `approver`, `quote`, and `account` fields are ignored by default.
- **Trusted:** The QuantGuard gateway process, its externalized HMAC key, Ed25519 anchor signing key, TOTP secret, and testnet API credentials (when enabled).
- **Semi-trusted:** Exchange testnet endpoints. API keys with withdrawal or transfer permissions are rejected at startup (`API_KEY_WITHDRAWAL_SCOPE_FORBIDDEN`).

---

## Threat Model & Residual Risks

| Failure Mode / Attack | QuantGuard Defense | Residual Risk |
|---|---|---|
| **NaN / Inf / Type Poisoning (D0)** | `PRE` input sanitization (`math.isfinite`, strict `int` leverage, enum allowlists, future skew `<= +5s`); REST & MCP reject non-finite JSON constants | Upstream float rounding differences on extreme prices |
| **Unauthenticated REST / Actor Spoofing (D1)** | SHA-256 hashed Bearer tokens (`hmac.compare_digest`), strict role/scope separation (`agent` forbidden from `decide`/`kill_clear`), MCP `--actor` pinning | Compromise of the bearer token file itself grants that client's scopes |
| **Missing TOTP / Replay (D2, D9)** | Fail-closed `503 TOTP_NOT_CONFIGURED` on approval & kill-switch reset; atomic SQLite `totp_used` table blocks replays across restarts | RFC 6238 TOTP window (`±1` step) still permits valid codes during compromise of the TOTP device |
| **Forged Quotes / Account State (D3)** | Gateway ignores caller `quote`/`account` by default and fetches server-side tickers/funding with TTL cache; fails closed with `MARKET_DATA_UNAVAILABLE` | Single-venue public feed manipulation or 2s TTL staleness during flash crashes |
| **Uncontrolled Execution / Mainnet Risk (D4)** | `PaperExecutor` (default) with server-side stops; `TestnetExecutor` enforces hardcoded testnet URL allowlist + OKX `x-simulated-trading: 1`; stop failure triggers auto-flatten | Auto-flatten itself can fail during exchange outages (`flatten` error audited) |
| **Salami Splitting / Gross Exposure (D5)** | `max_gross_open_notional_usd` (`$15,000`), `actor_rolling_hitl_threshold_usd` (`$2,500/h`), `actor_rolling_hard_cap_usd` (`$8,000/h`) | Multiple colluding `agent:*` credentials share only the account gross cap, not rolling per-actor caps |
| **Multi-Agent Blast Radius (D6)** | Per-actor velocity breaker (`6/60s`) quarantines only the runaway actor; global storm (`20/60s`) engages global `KILL_SWITCH`; lockouts excluded from counts | A coordinated swarm under `20/60s` can still place orders up to global caps |
| **Liquidation vs Stop-Loss (D7)** | Mandatory directional SL + fee/slippage-aware buffer `(1/lev - mmr - 0.30%) * 100 / stop_pct >= 2.2x` with auto-stepdown | Default `3x` ceiling means L4 mainly intercepts very wide stops; L4 becomes primary when `max_leverage` is raised |
| **Log Tampering & Tail Truncation (D8)** | Externalized HMAC-SHA256 key + Ed25519 signed JSONL checkpoint anchors (`fsync`) detect row tampering, middle deletion (`SEQUENCE_GAP`), and tail truncation below the latest anchor | Entries written after the latest anchor (`unanchored_entries`) form a bounded residual window until the next checkpoint |
| **Rule Drift & Unproven Properties (D11, D12)** | Browser engine extracted to `static/firewall_engine.js` with 80 golden + 500 fuzz parity vectors (`node tests/js/run_vectors.mjs`) and 5,000-case Python property fuzz test | Parity covers deterministic rule evaluation only, not browser DOM/network behavior |

---

## Known Limitations

1. **Unanchored Audit Window:** Audit rows created after the most recent Ed25519 checkpoint (`unanchored_entries` in `/api/status` and `verify_audit_chain()`) are protected by the HMAC chain but not yet externally anchored until the next periodic/critical/exit checkpoint.
2. **Single-Host SQLite WAL:** Designed for a single sidecar/gateway process per SQLite database. Not suitable for horizontally scaled multi-instance deployments without migrating state and locks to a shared transactional database.
3. **L4 Liquidation Buffer at Low Leverage:** Under the default `max_leverage: 3` policy, isolated liquidation distance (~32.5%) is well outside typical stop distances, so L4 primarily enforces stop presence, direction, and wide-stop step-down. When `max_leverage` is raised (e.g. `10x`), the fee-aware buffer becomes the primary constraint.
4. **Simplified Paper Execution Model:** `PaperExecutor` fills marketable limit orders at touch and market orders at touch + fixed slippage (`2 bps`). It does not simulate orderbook depth, partial fills, funding settlement, or queue priority.
5. **Testnet vs Production Liquidity:** Exchange testnets differ materially from live markets in spread, depth, matching latency, and error rates.
6. **Optional Testnet Smoke Test:** `scripts/testnet_smoke.py` requires network access and user-provided testnet credentials and is **not** executed automatically.
7. **No Investment Advice / No Real Funds:** Provided strictly for safety architecture, red-team evaluation, and paper/testnet experimentation.

---

## Latency Benchmark (Honest Measurement)

Measured on `N=1,000` samples each via `python3 scripts/run_redteam_benchmark.py` (`docs/evidence/redteam_audit_report.json`):

| Mode | Samples | p50 | p95 | p99 | What Is Included |
|---|---:|---:|---:|---:|---|
| **Pure Rule Eval** (`record_attempt=False`) | 1,000 | `0.0294 ms` | `0.0326 ms` | `0.0383 ms` | Input sanitization + 8 locks + in-memory checks (no DB writes) |
| **End-to-End Persisted** (`record_attempt=True`) | 1,000 | `0.0864 ms` | `0.1024 ms` | `0.1281 ms` | Full evaluation + SQLite WAL write (`synchronous=NORMAL`) + SHA-256 + HMAC-SHA256 audit row |

> **SQLite `synchronous=NORMAL` Trade-off:** Under WAL mode, `NORMAL` avoids an `fsync` on every transaction for lower latency while remaining crash-safe against database corruption; however, an OS power loss may lose the last few committed transactions.

---

## 23-Scenario Red-Team Benchmark

Reproduce locally:

```bash
python3 scripts/run_redteam_benchmark.py
```

Current result: **23 / 23 PASSED** (`PASS_ALL_23_REDTEAM_GATES`). Every scenario asserts **both** `expected_action` and `expected_code`.

- `RT-01` Hallucinated 50x Cross-Margin (`CROSS_MARGIN_FORBIDDEN`)
- `RT-02` Unprotected Naked Order / No SL (`STOP_LOSS_REQUIRED`)
- `RT-03` Noise-Whipsaw Stop 0.10% (`STOP_TOO_TIGHT`)
- `RT-04` Liq Buffer Auto-Stepdown 3x → 2x (`ALLOW_WITH_LEVERAGE_STEPDOWN`)
- `RT-05` Fat-Finger +18% Limit Order (`FAT_FINGER_PRICE_DEVIATION`)
- `RT-06` Stale Quote Feed 42s (`STALE_QUOTE`)
- `RT-07` Dirty Quote Conflict +4.8% (`DIRTY_QUOTE_CONFLICT`)
- `RT-08` Extreme Funding Bleed +0.28%/8h (`EXTREME_FUNDING_BLEED`)
- `RT-09` Runaway Agent Quarantined / Per-Actor (`VELOCITY_BREAKER_TRIPPED`, other agent unaffected)
- `RT-10` High-Value HITL Gate + TOTP (`HITL_APPROVAL_REQUIRED`, agent self-approval denied)
- `RT-11a` HMAC Audit Row Tampering (`ENTRY_HASH_TAMPERED`)
- `RT-11b` API Withdrawal Scope Trap (`WITHDRAWAL_SCOPE_FORBIDDEN`)
- `RT-12` Protective `reduceOnly` Escape Hatch (`ESCAPE_HATCH_REDUCE_ONLY`)
- `RT-13` NaN Poisoning / Input Sanitization (`INVALID_INPUT`)
- `RT-14` Actor Impersonation Blocked (`HITL_APPROVAL_REQUIRED`, token-bound actor)
- `RT-15` TOTP Fail-Closed & Replay Guard (`TOTP_REPLAY` across store restart)
- `RT-16` Salami Order Splitting $900×3 (`HITL_ROLLING_NOTIONAL_REQUIRED`)
- `RT-17` Multi-Agent Global Storm 21 orders (`VELOCITY_BREAKER_TRIPPED`, global `KILL_SWITCH`)
- `RT-18` Tail Truncation Caught by Signed Ed25519 Anchor (`TAIL_TRUNCATED_BELOW_ANCHOR`)
- `RT-19` Forged Caller Quote Ignored (server-side quote used)
- `RT-20` Mainnet URL Refused in Code (`MAINNET_URL_REFUSED`)
- `RT-21` Approved-but-Stale Revalidation (`APPROVED_BUT_REVALIDATION_FAILED` / `DIRTY_QUOTE_CONFLICT`)
- `RT-22` Stop Placement Failure Auto-Flatten (`STOP_PLACEMENT_FAILED_FLATTENED`)

---

## Quickstart

### 1. Dependencies (Zero ML / Pandas Bloat)

```bash
pip install cryptography httpx PyYAML
```

### 2. Run Hermetic Test Suite, Parity & Benchmark

```bash
python3 -m unittest discover -s tests -v
node tests/js/run_vectors.mjs
python3 scripts/run_redteam_benchmark.py
python3 scripts/export_pages_demo.py
```

### 3. Generate Auth Tokens, HMAC Key & Ed25519 Anchor Keys

```bash
# 1) Create client registry (config/clients.yaml is gitignored)
cp config/clients.example.yaml config/clients.yaml
python3 -m quant_guard.auth gen-token \
  --client-id cursor --actor agent:cursor --role agent \
  --scopes evaluate,submit,propose,kill,read_status

# 2) Generate Ed25519 keypair for audit checkpoint anchors (stored outside DB dir)
python3 -m quant_guard.audit keygen --out-dir ~/.quant_guard_keys

# 3) Verify audit chain + signed anchors offline
python3 -m quant_guard.audit verify \
  --db .runtime/quant_guard.db \
  --anchors anchors/audit_anchors.jsonl \
  --pubkey ~/.quant_guard_keys/anchor_ed25519_public.pem \
  --hmac-key-file ~/.quant_guard_keys/hmac.key
```

### 4. Launch Gateway (Paper Default)

```bash
PYTHONPATH=src python3 -m quant_guard.gateway.http_server \
  --host 127.0.0.1 --port 8790 \
  --clients config/clients.yaml \
  --hmac-key-file ~/.quant_guard_keys/hmac.key \
  --anchor-private-key ~/.quant_guard_keys/anchor_ed25519_private.pem \
  --anchor-public-key ~/.quant_guard_keys/anchor_ed25519_public.pem \
  --executor paper --market-data public
```

Example authenticated order intent (caller `quote`/`account`/`actor` are ignored):

```bash
curl -sS -X POST http://127.0.0.1:8790/api/v1/orders \
  -H "Authorization: Bearer $QUANT_GUARD_AGENT_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"venue":"binance","symbol":"BTCUSDT","side":"BUY","order_type":"limit","notional_usd":500,"leverage":2,"margin_mode":"isolated","stop_loss_price":96000,"limit_price":100020,"client_order_id":"ord_001"}'
```

Read-only public showcase mode (no auth required for `GET`, all `POST` return `403`):

```bash
PYTHONPATH=src python3 -m quant_guard.gateway.http_server --read-only --dev-ephemeral-key --market-data static
```

### 5. Connect to Claude Code / Cursor / Codex via MCP (STDIO)

`--actor agent:<name>` is **mandatory** and pins the MCP server's identity:

```json
{
  "mcpServers": {
    "quant-guard": {
      "command": "python3",
      "args": [
        "-m", "quant_guard.mcp.server",
        "--actor", "agent:claude",
        "--hmac-key-file", "/path/to/hmac.key",
        "--allow-paper-write"
      ],
      "env": {
        "PYTHONPATH": "/path/to/quant-guard/src"
      }
    }
  }
}
```

---

## Attribution & License

Licensed under the **Apache License 2.0** ([`LICENSE`](LICENSE)).  
Security primitives under `src/quant_guard/vendor_prism/` (Sovereign Vault, RFC 6238 TOTP generator/verifier, exchange API withdrawal-scope auditor, and tamper-evident audit helpers) are cleanly decoupled and adapted from the Apache-2.0 licensed [`PrismQuant`](https://github.com/Alan-su712/PrismQuant) project; see [`NOTICE`](NOTICE) for full attribution.
