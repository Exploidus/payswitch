# PaySwitch: Multi-Rail Fiat and Bitcoin Settlement Engine

Rahad Bhuiya (`rahadbhuiya2021@gmail.com`)  
https://github.com/Exploidus/payswitch

## Summary

PaySwitch is a single-node double-entry ledger, write-ahead log (WAL), and settlement router in Rust. It handles fiat minor units (`USD`, `EUR`, `GBP`, `BDT`, `SGD`), `USDC` ($10^{-6}$), and `BTC` satoshis ($10^{-8}$) in one integer-only state machine (`Amount(pub u128)`), with adapters for ISO 20022, NPSB, Bitcoin L1 (Bech32/Bech32m + UTXO selection), and Lightning BOLT-11 invoices.

## 1. Ledger and Accounting (`src/ledger.rs`, `src/currency.rs`)

Balances and transfers use `u128` atomic units (`Currency::precision()`): `2` for fiat, `6` for `USDC`, and `8` for `BTC`. Floating-point types are not used anywhere in the accounting path.

Accounts belong to `Asset`, `SettlementEscrow`, `Liability`, or `Equity`. Direct transfers require identical currencies on both legs, active accounts, and `available_balance() >= amount` (`settled_balance - pending_hold`). `verify_ledger_invariants()` checks:

```text
sum(Asset + SettlementEscrow) == sum(Liability + Equity)
```

Each committed transfer appends a SHA-256 hash chaining `previous_entry_hash`, transfer `id`, account IDs, `amount`, and `currency`. Mutations can also be written to a CRC32-framed WAL (`src/wal.rs`) for crash replay.

## 2. Idempotency and Pending Holds

External payment rails fail mid-flight or settle asynchronously. `Ledger` provides:

- `execute_transfer_idempotent`: maps caller idempotency keys to transfer UUIDs so duplicate retries return the original `Transfer` without double-debiting.
- `reserve_hold`: locks funds in `pending_hold` and records `TransferStatus::Pending`.
- `commit_hold`: moves `settled_balance`, clears `pending_hold`, and appends the SHA-256 chain entry once external finality is confirmed.
- `void_hold`: releases `pending_hold` and marks the transfer `Voided` on timeout or Bitcoin chain reorganization.

## 3. Rail Adapters and HTTP API (`src/adapters/`, `src/server.rs`)

- **ISO 20022 & NPSB:** `pain.001` / `pacs.008` and domestic clearing message builders.
- **Bitcoin L1 (`BitcoinOnChainAdapter`):** BIP-173/350 Bech32/Bech32m checksum validation (`bc1q`, `bc1p`, `tb1`, `bcrt1`), Base58 check, and confirmed-only UTXO selection (`select_utxos`) with vbyte fee estimation and 546-satoshi dust absorption.
- **Lightning (`LightningAdapter`):** BOLT-11 HRP amount decoding (`m`, `u`, `n`, `p` multipliers) and SHA-256 HTLC preimage verification.
- **Axum Ingress:** `/api/v1/transfers`, `/api/v1/settlements/cross-border`, `/api/v1/btc/payout`, and `/api/v1/lightning/pay`.

## 4. Benchmark

Single-threaded in-memory ledger microbenchmark on Windows x86_64 (`cargo bench --bench engine_throughput`, Criterion 0.5, 100 samples, 7.1M iterations; excludes WAL `fsync` and HTTP/network I/O):

| Benchmark | Lower | Median | Upper |
|---|---:|---:|---:|
| `ledger_transfer_throughput` | 469.99 ns | 908.44 ns | 1.8782 us |

## 5. Current Scope and Limits

PaySwitch currently runs as a single-node in-memory `RwLock<HashMap>` ledger with local WAL persistence (`src/wal.rs`) and optional async RPC/TCP transport clients (`src/adapters/transport.rs`). Multi-node replication (Raft) and certified production rail credentials (e.g. bKash tokenized / Nagad RSA APIs) are outside the current single-node core.
