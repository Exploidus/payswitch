# PaySwitch Architecture

## 1. Ledger (`src/ledger.rs`)

All monetary values are stored in `Amount(pub u128)` atomic units (`Currency::precision()`):

- `USD`, `EUR`, `GBP`, `BDT`, `SGD`: `2` (cents/paisa)
- `USDC`: `6`
- `BTC`: `8` (satoshis)

Accounts are classified as `Asset`, `SettlementEscrow`, `Liability`, or `Equity`. Transfers require matching currencies on both legs, active accounts, and `available_balance() >= amount` (`settled_balance - pending_hold`).

`verify_ledger_invariants()` checks:

```
sum(Asset + SettlementEscrow) == sum(Liability + Equity)
```

Each committed transfer appends a SHA-256 digest chaining `previous_entry_hash`, `id`, `debit_account_id`, `credit_account_id`, `amount`, and `currency`.

## 2. Two-Phase Holds & Idempotency

- `execute_transfer_idempotent`: maps caller idempotency keys to transfer UUIDs to avoid double-debits on retries.
- `reserve_hold`: increments `pending_hold` on the debit account and creates a `TransferStatus::Pending` record.
- `commit_hold`: moves `settled_balance`, clears `pending_hold`, and appends the SHA-256 chain entry.
- `void_hold`: releases `pending_hold` and marks the transfer `Voided` (used on external rail failure or chain reorg).

## 3. Write-Ahead Log (`src/wal.rs`)

`WriteAheadLog` frames serialized `WalRecord` entries with a length prefix and CRC32 checksum so state can be replayed on startup.

## 4. Rail Adapters (`src/adapters/`)

- `iso20022.rs`: `pain.001` / `pacs.008` message builders.
- `npsb.rs`: domestic clearing payload formatter.
- `bitcoin.rs`:
  - `validate_btc_address`: BIP-173/350 Bech32/Bech32m checksum check and Base58 prefix check.
  - `select_utxos`: confirmed-only UTXO selection, vbyte fee estimate, 546-sat dust absorption.
  - `parse_bolt11_invoice` & `verify_htlc_preimage`: BOLT-11 HRP amount decoding and SHA-256 preimage check.
