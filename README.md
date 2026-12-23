# payswitch

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.24886517.svg)](https://doi.org/10.5281/zenodo.24886517)
[![Crates.io](https://img.shields.io/crates/v/payswitch.svg)](https://crates.io/crates/payswitch)

Double-entry ledger, write-ahead log, and multi-rail settlement switch in Rust (research prototype).

> **Disclaimer:** PaySwitch is an independent open-source project and is **not** affiliated with, endorsed by, or certified by bKash, Nagad, UPI, Pix, M-Pesa, FedNow, or Bangladesh Bank. All product names and trademarks belong to their respective owners.

Supports fiat minor units (`USD`, `EUR`, `GBP`, `BDT`, `SGD`, `KES`, `UGX`, `TZS`, `GHS`), `USDC` ($10^{-6}$), and `BTC` satoshis ($10^{-8}$) with ISO 8583, ISO 20022 (`pacs.008`/`pacs.002`/`camt.053`), NPSB, Safaricom M-Pesa Daraja & MTN MoMo sandbox/statement adapters (`mpesa_momo.rs`), generic instant/MFS webhook verification adapters, Bitcoin L1 (Bech32/Bech32m + UTXO coin selection), Lightning BOLT-11, and EVM/Solana `USDC` adapters behind an Axum HTTP API and optional async RPC/TCP transports.

## Build and Test

```sh
cargo test
cargo bench --bench engine_throughput
cargo run --bin payswitch-node
cargo run --bin payswitch-node -- reconcile --wal payswitch.wal --statement stmt.csv --provider mpesa --currency KES --format csv
```

## Layout

- `src/ledger.rs`: `RwLock`-backed double-entry accounts, `reserve_hold`/`commit_hold`/`void_hold`, idempotency keys, and SHA-256 hash-chained transfers.
- `src/wal.rs`: CRC32-framed append-only WAL for crash recovery.
- `src/router.rs`: integer-ratio FX conversion and fee routing (`CrossBorderRoute`).
- `src/compliance.rs`: watchlist screening and velocity/amount checks.
- `src/adapters/`: `iso8583.rs`, `iso20022.rs`, `npsb.rs`, `instant_mfs.rs`, `bitcoin.rs`, `stablecoin.rs`, and `transport.rs` (`BitcoindRpcClient`, `LndRestClient`, `EvmJsonRpcClient`, `Iso8583TcpClient`).
- `src/server.rs`: Axum REST ingress (`/health`, `/api/v1/accounts`, `/api/v1/transfers`, `/api/v1/settlements/cross-border`, `/api/v1/btc/payout`, `/api/v1/lightning/pay`, `/api/v1/iso8583/{pack,unpack}`, `/api/v1/iso20022/{pacs008,camt053}`, `/api/v1/mfs/webhook/verify`, `/api/v1/stablecoin/payout`, `/api/v1/audit/tip`).

## Benchmark

In-memory ledger transfer microbenchmark on Windows x86_64 (`cargo bench --bench engine_throughput`, Criterion 0.5, 100 samples, 7.1M iterations; excludes WAL `fsync` and HTTP/network I/O):

```
ledger_transfer_throughput: [469.99 ns  908.44 ns  1.8782 us]
lock_contention_4_writers_plus_sweeper: [11.837 ms  12.248 ms  12.645 ms]
```

(`lock_contention_4_writers_plus_sweeper` spawns 4 concurrent transfer threads × 25 transfers + 1 concurrent TTL sweeper thread × 5 reserve/sweep cycles per sample under the single ledger `RwLock`.)

## License

`AGPL-3.0-or-later` (see `LICENSE` and `LICENSE-COMMERCIAL.md`).

## Configuration

The node is configured through environment variables:

| Variable | Default | Purpose |
| --- | --- | --- |
| `PAYSWITCH_WAL_PATH` | `payswitch.wal` | Write-ahead log file. The node refuses to start if it cannot be opened or replayed. |
| `PAYSWITCH_ALLOW_IN_MEMORY` | unset | Set to `1` to run without durability (all state is lost on exit). |
| `PAYSWITCH_API_KEY` | unset | Required for every `/api/v1/*` request (`Authorization: Bearer <key>` or `X-API-Key`), min. 16 characters. |
| `PAYSWITCH_BIND` | `127.0.0.1` | Listen address. A non-loopback address requires `PAYSWITCH_API_KEY`. |
| `PORT` | `8080` | Listen port. |
| `PAYSWITCH_BTC_NETWORK` | `mainnet` | `mainnet`, `testnet` or `regtest` for the BTC/Lightning payout endpoints. |
| `PAYSWITCH_WEBHOOK_SECRET_<RAIL>` | unset | Server-side webhook signing secret per rail (`UPI`, `PIX`, `BKASH`, `NAGAD`, `MPESA`, `FEDNOW`). |
| `PAYSWITCH_DEMO` | unset | Set to `1` to provision fixed demo accounts with a $100,000 USD nostro reserve. |
| `PAYSWITCH_SNAPSHOT_KEY` | unset | Min. 16 chars. Enables signed full snapshots: the node boots from the newest snapshot plus the WAL written after it. If a snapshot exists next to the WAL and no key is set, startup is refused. |
| `PAYSWITCH_CHECKPOINT_INTERVAL_SECS` | unset | With a snapshot key, writes a signed snapshot and compacts the WAL every N seconds (one atomic checkpoint; the ledger lock is held while it runs). |
| `PAYSWITCH_FEE_ACCOUNT_ID` | unset | Account that always receives the FX platform fee on capture; a caller-supplied `platform_fee_id` that differs is rejected. |
| `PAYSWITCH_QUEUE_PATH` | `payswitch.queue.json` | Durable settlement-worker queue. Jobs are added via `POST /api/v1/settlements/btc/confirm` (destination and amount come from the server-side payout record; one on-chain transaction can settle only one hold). `credit` and manual hold `commit`/`void` require the Admin role in HMAC mode. |
| `PAYSWITCH_BITCOIND_RPC` / `_USER` / `_PASS`, `PAYSWITCH_EVM_RPC` | unset | RPC endpoints for the settlement worker. Without them the worker does not run and confirmations stay queued. |

BTC payouts (`/api/v1/btc/payout`) create a *pending hold*; finalise it with `POST /api/v1/holds/:id/commit` or release it with `POST /api/v1/holds/:id/void`.
