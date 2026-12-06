# payswitch

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.24886517.svg)](https://doi.org/10.5281/zenodo.24886517)
[![Crates.io](https://img.shields.io/crates/v/payswitch.svg)](https://crates.io/crates/payswitch)

Double-entry ledger, write-ahead log, and multi-rail settlement switch in Rust.

Supports fiat minor units (`USD`, `EUR`, `GBP`, `BDT`, `SGD`), `USDC` ($10^{-6}$), and `BTC` satoshis ($10^{-8}$) with ISO 8583, ISO 20022 (`pacs.008`/`pacs.002`/`camt.053`), NPSB, instant/MFS webhooks (UPI, Pix, bKash, Nagad, M-Pesa, FedNow), Bitcoin L1 (Bech32/Bech32m + UTXO coin selection), Lightning BOLT-11, and EVM/Solana `USDC` adapters behind an Axum HTTP API and async RPC/TCP transports.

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
- `src/adapters/`: `iso8583.rs`, `iso20022.rs`, `npsb.rs`, `instant_mfs.rs`, `bitcoin.rs`, `stablecoin.rs`, and `transport.rs` (`BitcoindRpcClient`, `LndRestClient`, `EvmJsonRpcClient`, `Iso8583TcpClient`).
- `src/server.rs`: Axum REST ingress (`/health`, `/api/v1/accounts`, `/api/v1/transfers`, `/api/v1/settlements/cross-border`, `/api/v1/btc/payout`, `/api/v1/lightning/pay`, `/api/v1/iso8583/{pack,unpack}`, `/api/v1/iso20022/{pacs008,camt053}`, `/api/v1/mfs/webhook/verify`, `/api/v1/stablecoin/payout`, `/api/v1/audit/tip`).

## Benchmark

Measured on Windows x86_64 (`cargo bench --bench engine_throughput`, 100 samples, 7.1M iterations):

```
ledger_transfer_throughput: [469.99 ns  908.44 ns  1.8782 us]
```

## License

`AGPL-3.0-or-later` (see `LICENSE` and `LICENSE-COMMERCIAL.md`).
