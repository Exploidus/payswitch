# PaySwitch Specification

## Scope

PaySwitch is a single-node Rust settlement engine and HTTP API (`payswitch-node`) for multi-currency double-entry accounting, FX routing, compliance checks, and external rail formatting (ISO 20022, NPSB, Bitcoin L1, Lightning BOLT-11).

## Core Guarantees

1. **Integer-only accounting:** No `f32`/`f64` in balances, fees, or FX conversion (`CrossBorderRoute` uses integer `rate_numerator / rate_denominator` and `fee_bps`).
2. **Currency isolation:** Direct transfers fail with `PaySwitchError::CurrencyMismatch` unless both accounts share the same `Currency`.
3. **Audit trail:** Every committed transfer extends `latest_hash` via SHA-256 and can be appended to the CRC32-checked WAL.
4. **Idempotency & holds:** `execute_transfer_idempotent` deduplicates retries; `reserve_hold` / `commit_hold` / `void_hold` model pending external settlements.

## HTTP Endpoints (`src/server.rs`)

- `GET /health`
- `POST /api/v1/accounts`
- `GET /api/v1/accounts/:id`
- `POST /api/v1/accounts/:id/credit`
- `POST /api/v1/transfers`
- `POST /api/v1/settlements/cross-border`
- `POST /api/v1/btc/payout`
- `POST /api/v1/lightning/pay`
- `GET /api/v1/audit/tip`

## Current Limitations

- State lives in-memory (`RwLock<HashMap>`) with local WAL; multi-node consensus (Raft) is not implemented.
- Bitcoin/Lightning adapters validate addresses, select UTXOs, parse BOLT-11 invoices, and manage ledger holds; live `bitcoind` RPC broadcast and LND gRPC calls are left to external callers/future adapters.
