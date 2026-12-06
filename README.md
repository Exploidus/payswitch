# payswitch

Double-entry ledger, write-ahead log, and multi-rail settlement switch in Rust.

Supports fiat minor units (`USD`, `EUR`, `GBP`, `BDT`, `SGD`), `USDC` ($10^{-6}$), and `BTC` satoshis ($10^{-8}$) with ISO 20022, NPSB, Bitcoin L1 (Bech32/Bech32m + UTXO coin selection), and Lightning BOLT-11 adapters behind an Axum HTTP API.

## Build and Test

```sh
cargo test
cargo bench --bench engine_throughput
cargo run --bin payswitch-node
```

## Layout

- `src/ledger.rs`: `RwLock`-backed double-entry accounts, `reserve_hold`/`commit_hold`/`void_hold`, idempotency keys, and SHA-256 hash-chained transfers.
- `src/wal.rs`: CRC32-framed append-only WAL for crash recovery.
- `src/router.rs`: integer-ratio FX conversion and fee routing (`CrossBorderRoute`).
- `src/compliance.rs`: watchlist screening and velocity/amount checks.
- `src/adapters/`: `iso20022.rs`, `npsb.rs`, and `bitcoin.rs` (Bech32/Bech32m validation, UTXO selection, BOLT-11 parsing, HTLC preimage check).
- `src/server.rs`: Axum REST ingress (`/health`, `/api/v1/accounts`, `/api/v1/transfers`, `/api/v1/settlements/cross-border`, `/api/v1/btc/payout`, `/api/v1/lightning/pay`, `/api/v1/audit/tip`).

## Benchmark

Measured on Windows x86_64 (`cargo bench --bench engine_throughput`, 100 samples, 8.2M iterations):

```
ledger_transfer_throughput: [504.09 ns  798.75 ns  1.4211 us]
```

## License

`AGPL-3.0-or-later` (see `LICENSE` and `LICENSE-COMMERCIAL.md`).
