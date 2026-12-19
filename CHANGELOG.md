# Changelog

All notable changes to QuantGuard are documented here.

## [0.3.1] — 2026-12-19

Security hardening patch addressing independent red-team audit findings.

### Security Fixes
- **Concurrency Atomicity**: Serialized `OrderFirewall.evaluate()` and `ExecutionRouter.submit_order()` critical sections under `store._lock` so concurrent threads cannot bypass per-actor rolling, velocity, or gross exposure caps.
- **Rolling Double-Count Fix**: Added `proposals.executed_at` tracking and `exclude_proposal_id` during HITL revalidation so approved orders > \$4,000 (up to \$5,000) execute without being double-counted against the \$8,000 rolling hard cap.
- **Atomic Intent-Bound Idempotency**: Keyed `executions` by `(actor, client_order_id)` with SHA-256 `intent_hash` pre-reservation (`IN_FLIGHT`), returning `409 IDEMPOTENCY_CONFLICT` on payload mismatch and avoiding terminal caching of transient `ERROR` results.
- **Anchor Verification Fail-Closed & Restart Continuity**: `verify_audit_chain()` rejects unverified anchors (`ANCHOR_VERIFIER_REQUIRED`) when `verifier` is missing, supports `require_anchor=True` (enforced by CLI `verify`), handles malformed JSONL without HTTP 500, hydrates `_last_emitted_anchor_seq` on startup to prevent duplicate checkpoint sequences, and surfaces `anchors_enabled` in `/api/status`.
- **Docker & Key Hardening**: Added `.dockerignore` (excluding `config/clients.yaml`, `.env`, keys, DBs), rejected placeholder/`< 32`-byte HMAC keys in `ENV`/`KEY_FILE` modes, and raised `HMAC_KEY_SOURCE_CONFLICT` when both env and key file are set.
- **Mainnet Guard & Network Isolation**: Enforced `TESTNET_BASE_URL_ALLOWLIST` inside `verify_testnet_key_permissions()`, added `VENUE_MISMATCH` check in `TestnetExecutor.place()`, and disabled proxy env-var hijacking (`httpx.Client(trust_env=False)`).
- **TOTP Rate-Limiting & `/evaluate` Guard**: Added persistent 5-failures / 5-minute TOTP lockout (`429 TOTP_RATE_LIMITED`), `AUTH_FAILED` / `AUTH_SCOPE_DENIED` audit logging, and forced `simulate=True` on `/api/v1/evaluate` whenever an authoritative router is active (unless `--trust-caller-market-data`).
- **Evidence & Documentation Alignment**: Added `expected_code` to all 23 self-authored red-team scenarios and tightened README/limitation wording (paper stops recorded-only, testnet execution experimental, latency excludes HTTP/auth/market-data).

## [0.3.0] — 2026-12-19

Gateway upgrade resolving D3 and D4: server-side market data, key custody, and Paper/Testnet execution router.

### Added
- **D3 (P6 — Authoritative Market Data)**: Added `quant_guard.market` (`MarketDataProvider`, `StaticMarketData`, `PublicExchangeFeed` with Binance/Bybit/OKX parsing, OKX `BTC-USDT-SWAP` mapping, 2s TTL cache, 3s timeout, and fail-closed `MarketDataUnavailable`). Gateway ignores caller `quote`/`account` unless `--trust-caller-market-data` is explicitly passed.
- **D4 (P6 — Execution Router & Paper Ledger)**: Added `quant_guard.execution` (`PaperLedger`, `PaperExecutor` with server-side `paper_stop_orders` auto-exit, `TestnetExecutor` with hardcoded testnet URL allowlist + OKX `x-simulated-trading: 1` guard + stop-placement failure auto-flatten + secret redaction, SQLite `executions` idempotency, and `verify_testnet_key_permissions`).
- **New Endpoints & Tools**: Added REST `POST /api/v1/orders`, `GET /api/v1/positions`, approved-proposal fresh re-validation (`APPROVED_BUT_REVALIDATION_FAILED`), MCP `qg_place_order`, and optional `scripts/testnet_smoke.py` (not run without user consent).
- **Red-Team Expansion**: Added `RT-19` through `RT-22` (total **23/23** scenarios passing).
- **Docs & Console (P7)**: Rewrote `README.md` with trust boundary, residual risks, Known Limitations, and honest latency table; added `SECURITY.md`; updated Pages console to display auth mode, audit key mode, anchor status, executor mode, and paper positions.

## [0.2.0] — 2026-12-19

Security hardening release fixing defects D0–D2 and D5–D12.

### Security & Risk Hardening
- **D0 (P0 — Input Sanitization)**: Added fail-closed `PRE` lock validating `math.isfinite()` on all numeric fields, strict `int` leverage in `[1, 125]`, enum whitelists (`side`, `order_type`, `margin_mode`), limit price presence, and future timestamp skew (`<= now + 5s`). JSON parsers in REST and MCP reject `NaN`/`Infinity`/`-Infinity` literals. `ProposalStore.record_decision()` guards against non-finite values without crashing SQLite.
- **D1 (P1 — Authentication & Identity Binding)**: Added `quant_guard.auth.ClientRegistry` with SHA-256 hashed bearer tokens, constant-time verification, role/scope separation (`agent` forbidden from `decide`/`kill_clear`), and `config/clients.example.yaml`. REST gateway requires bearer auth on all mutating POST endpoints and ignores caller-supplied `actor`/`approver` fields. Non-read-only gateway refuses startup without `clients.yaml`.
- **D2 (P1 — TOTP Fail-Closed)**: Removed silent bypass when `QUANT_GUARD_TOTP_SECRET` is unset. Missing secret returns `503 TOTP_NOT_CONFIGURED` for proposal approval (`approve=true`) and kill-switch reset; proposal rejection (`approve=false`) remains allowed.
- **D9 (P1 — Persistent TOTP Replay Guard)**: Added SQLite `totp_used` table checked and written atomically in the approval/reset transaction, hydrated on startup so replays are blocked across restarts.
- **D6 (P1/P2 — Identity Pinning & Per-Actor Quarantine)**: MCP server requires `--actor agent:<name>`, ignores caller-supplied `actor`, and removes `actor` from tool schemas. Velocity breaker now quarantines only the offending actor (`ACTOR_QUARANTINED`) for per-actor bursts (`6/60s`) and reserves global `KILL_SWITCH` for global storms (`20/60s`). Lockout/invalid rejections are excluded from velocity counters.
- **D5 (P2 — Gross Exposure & Rolling Caps)**: Enforced `max_gross_open_notional_usd` (`15,000`), `actor_rolling_hitl_threshold_usd` (`2,500`), and `actor_rolling_hard_cap_usd` (`8,000`) to close salami order-splitting bypasses.
- **D7 (P2 — Fee-Aware Liquidation Model)**: Added `liq_fee_slippage_buffer_pct` (`0.30%`) to L4 liquidation distance computation.
- **D8 (P3 — Key Separation & Ed25519 Anchors)**: Removed default side-by-side `*.hmac.key` creation. Added `quant_guard.audit` with Ed25519 signed JSONL checkpoint anchors (`fsync`), periodic/critical triggers, truncation detection (`TAIL_TRUNCATED_BELOW_ANCHOR`), and `EPHEMERAL_DEV` flag for development.

### Verification & Benchmarking
- **D11 / D12 (P4 — Single Rule Source, Parity & Fuzzing)**: Extracted browser JS engine to `src/quant_guard/gateway/static/firewall_engine.js` with strict whitelisted serving and Pages export. Added 80 golden vectors + 500 fuzz parity vectors (`tests/js/run_vectors.mjs`) and a 5,000-case property fuzz test (`tests/test_fuzz_invariants.py`).
- **D10 (P5 — Honest Latency Benchmark)**: Split `FirewallDecision` latency into `eval_latency_ms` (pure compute) and `total_latency_ms` (persisted SQLite + HMAC). Updated `scripts/run_redteam_benchmark.py` to N=1000 for both modes with environment metadata.

## [0.1.0] — 2026-12-18

Initial public showcase release: 8-Lock Pre-Trade Order Firewall, SQLite WAL proposal store, HMAC audit chain, tiered STDIO MCP server, sidecar REST gateway, read-only GitHub Pages console, and 12-scenario red-team suite.
