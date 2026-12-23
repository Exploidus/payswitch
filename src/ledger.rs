use chrono::{DateTime, Utc};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Arc;
use uuid::Uuid;

use crate::currency::Currency;
use crate::error::PaySwitchError;
use crate::ha::ReplicationFeed;
use crate::wal::{WalRecord, WriteAheadLog};

/// High-precision non-floating-point monetary value in atomic units (e.g. cents).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Amount(pub u128);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AccountType {
    /// Assets owned by the platform or clearing house.
    Asset,
    /// Liabilities owed to customers, merchants, or partners.
    Liability,
    /// Retained earnings, fees collected, and platform equity.
    Equity,
    /// Inbound settlement escrow before final clearance.
    SettlementEscrow,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Account {
    pub id: Uuid,
    pub account_type: AccountType,
    pub currency: Currency,
    pub settled_balance: Amount,
    pub pending_hold: Amount,
    pub is_active: bool,
    pub created_at: DateTime<Utc>,
}

impl Account {
    pub fn new(id: Uuid, account_type: AccountType, currency: Currency) -> Self {
        Self {
            id,
            account_type,
            currency,
            settled_balance: Amount(0),
            pending_hold: Amount(0),
            is_active: true,
            created_at: Utc::now(),
        }
    }

    pub fn available_balance(&self) -> Amount {
        Amount(self.settled_balance.0.saturating_sub(self.pending_hold.0))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransferStatus {
    Pending,
    Committed,
    Voided,
}

/// Atomic double-entry transfer between two accounts.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Transfer {
    pub id: Uuid,
    pub debit_account_id: Uuid,
    pub credit_account_id: Uuid,
    pub amount: Amount,
    pub currency: Currency,
    pub status: TransferStatus,
    pub timestamp: DateTime<Utc>,
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
    pub previous_entry_hash: [u8; 32],
    pub entry_hash: [u8; 32],
}

/// Crash-safe record of an outbound call to an external mobile money / bank rail.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboundDispatch {
    pub key: String,
    pub transfer_id: Uuid,
    pub rail: String,
    pub external_ref: String,
    pub confirmed: bool,
    pub recorded_at: DateTime<Utc>,
}

/// What an idempotency key was first used for, so a reused key with different
/// parameters can be rejected instead of silently returning an unrelated result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum IdemEntry {
    Transfer {
        transfer_id: Uuid,
        debit: Uuid,
        credit: Uuid,
        amount: Amount,
        currency: Currency,
    },
    Credit {
        account: Uuid,
        amount: Amount,
        currency: Currency,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LedgerSnapshot {
    pub accounts: Vec<Account>,
    pub transfers: Vec<Transfer>,
    pub idempotency: HashMap<String, IdemEntry>,
    pub merkle_tip: [u8; 32],
    pub total_inbound: u128,
    /// Id shared with the `Checkpoint` marker at the start of the compacted WAL.
    #[serde(default)]
    pub checkpoint_id: Option<Uuid>,
    /// Checkpoint id the WAL started with when this snapshot was taken.
    #[serde(default)]
    pub previous_checkpoint_id: Option<Uuid>,
    #[serde(default)]
    pub outbound_dispatches: HashMap<String, OutboundDispatch>,
}

const MAX_IDEMPOTENCY_KEY_LEN: usize = 128;

fn compute_entry_hash(
    prev: &[u8; 32],
    id: Uuid,
    debit: Uuid,
    credit: Uuid,
    amount: Amount,
    currency: Currency,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(prev);
    hasher.update(id.as_bytes());
    hasher.update(debit.as_bytes());
    hasher.update(credit.as_bytes());
    hasher.update(amount.0.to_be_bytes());
    hasher.update([currency as u8]);
    hasher.finalize().into()
}

#[derive(Clone, Copy, Default)]
struct JournalSink<'a> {
    wal: Option<&'a WriteAheadLog>,
    feed: Option<&'a ReplicationFeed>,
}

fn journal(sink: JournalSink<'_>, record: &WalRecord) -> Result<(), PaySwitchError> {
    if let Some(w) = sink.wal {
        w.append(record)?;
    }
    if let Some(f) = sink.feed {
        f.publish(record.clone());
    }
    Ok(())
}

fn check_key(key: &str) -> Result<(), PaySwitchError> {
    if key.is_empty() || key.len() > MAX_IDEMPOTENCY_KEY_LEN {
        return Err(PaySwitchError::InvalidIdempotencyKey);
    }
    Ok(())
}

/// All mutable ledger state lives behind ONE lock, so there is exactly one lock order
/// (none) and no possibility of lock-order deadlocks. Every mutation is
/// validate -> journal (write-ahead) -> apply, so a failed journal write leaves memory untouched
/// and the WAL order always equals the execution order.
#[derive(Default)]
struct State {
    accounts: HashMap<Uuid, Account>,
    transfers: HashMap<Uuid, Transfer>,
    idempotency: HashMap<String, IdemEntry>,
    outbound_dispatches: HashMap<String, OutboundDispatch>,
    latest_hash: [u8; 32],
    /// Total value ever credited from outside the ledger. Internal transfers conserve value,
    /// so the sum of all balances must always equal this number.
    total_inbound: u128,
}

impl State {
    fn active_account(&self, id: Uuid, currency: Currency) -> Result<&Account, PaySwitchError> {
        let account = self
            .accounts
            .get(&id)
            .ok_or(PaySwitchError::AccountNotFound(id))?;
        if !account.is_active {
            return Err(PaySwitchError::AccountSuspended(id));
        }
        if account.currency != currency {
            return Err(PaySwitchError::CurrencyMismatch(
                account.currency.to_string(),
                currency.to_string(),
            ));
        }
        Ok(account)
    }

    /// Pure validation shared by live execution, holds and WAL replay.
    fn validate_transfer(
        &self,
        debit: Uuid,
        credit: Uuid,
        amount: Amount,
        currency: Currency,
    ) -> Result<(), PaySwitchError> {
        if debit == credit {
            return Err(PaySwitchError::IdenticalAccounts(debit));
        }
        if amount.0 == 0 {
            return Err(PaySwitchError::InvalidAmount);
        }
        let debit_account = self.active_account(debit, currency)?;
        let available = debit_account.available_balance().0;
        if available < amount.0 {
            return Err(PaySwitchError::InsufficientFunds(
                debit, amount.0, available,
            ));
        }
        let credit_account = self.active_account(credit, currency)?;
        credit_account
            .settled_balance
            .0
            .checked_add(amount.0)
            .ok_or(PaySwitchError::Overflow)?;
        Ok(())
    }

    /// Infallible by construction: callers have already run `validate_transfer`.
    fn apply_committed(&mut self, t: &Transfer) {
        if let Some(d) = self.accounts.get_mut(&t.debit_account_id) {
            d.settled_balance.0 -= t.amount.0;
        }
        if let Some(c) = self.accounts.get_mut(&t.credit_account_id) {
            c.settled_balance.0 += t.amount.0;
        }
        self.latest_hash = t.entry_hash;
        self.transfers.insert(t.id, t.clone());
    }

    fn apply_hold(&mut self, t: &Transfer) {
        if let Some(d) = self.accounts.get_mut(&t.debit_account_id) {
            d.pending_hold.0 += t.amount.0;
        }
        self.transfers.insert(t.id, t.clone());
    }

    fn do_create_account(
        &mut self,
        sink: JournalSink<'_>,
        id: Uuid,
        account_type: AccountType,
        currency: Currency,
    ) -> Result<(), PaySwitchError> {
        if self.accounts.contains_key(&id) {
            return Err(PaySwitchError::DuplicateAccount(id));
        }
        journal(
            sink,
            &WalRecord::CreateAccount {
                id,
                account_type,
                currency,
            },
        )?;
        self.accounts
            .insert(id, Account::new(id, account_type, currency));
        Ok(())
    }

    fn do_set_active(
        &mut self,
        sink: JournalSink<'_>,
        id: Uuid,
        active: bool,
    ) -> Result<(), PaySwitchError> {
        if !self.accounts.contains_key(&id) {
            return Err(PaySwitchError::AccountNotFound(id));
        }
        journal(sink, &WalRecord::SetAccountActive { id, active })?;
        if let Some(a) = self.accounts.get_mut(&id) {
            a.is_active = active;
        }
        Ok(())
    }

    fn do_credit(
        &mut self,
        sink: JournalSink<'_>,
        account_id: Uuid,
        amount: Amount,
        currency: Currency,
        key: Option<&str>,
    ) -> Result<(), PaySwitchError> {
        if amount.0 == 0 {
            return Err(PaySwitchError::InvalidAmount);
        }
        let account = self.active_account(account_id, currency)?;
        let new_balance = account
            .settled_balance
            .0
            .checked_add(amount.0)
            .ok_or(PaySwitchError::Overflow)?;
        let new_total = self
            .total_inbound
            .checked_add(amount.0)
            .ok_or(PaySwitchError::Overflow)?;

        let record = match key {
            Some(k) => WalRecord::CreditInboundWithKey {
                key: k.to_string(),
                account_id,
                amount,
                currency,
            },
            None => WalRecord::CreditInbound {
                account_id,
                amount,
                currency,
            },
        };
        journal(sink, &record)?;

        if let Some(a) = self.accounts.get_mut(&account_id) {
            a.settled_balance.0 = new_balance;
        }
        self.total_inbound = new_total;
        if let Some(k) = key {
            self.idempotency.insert(
                k.to_string(),
                IdemEntry::Credit {
                    account: account_id,
                    amount,
                    currency,
                },
            );
        }
        Ok(())
    }

    fn do_transfer(
        &mut self,
        sink: JournalSink<'_>,
        debit: Uuid,
        credit: Uuid,
        amount: Amount,
        currency: Currency,
        key: Option<&str>,
    ) -> Result<Transfer, PaySwitchError> {
        self.validate_transfer(debit, credit, amount, currency)?;

        let id = Uuid::new_v4();
        let prev = self.latest_hash;
        let transfer = Transfer {
            id,
            debit_account_id: debit,
            credit_account_id: credit,
            amount,
            currency,
            status: TransferStatus::Committed,
            timestamp: Utc::now(),
            expires_at: None,
            previous_entry_hash: prev,
            entry_hash: compute_entry_hash(&prev, id, debit, credit, amount, currency),
        };

        let record = match key {
            Some(k) => WalRecord::TransferWithKey {
                key: k.to_string(),
                transfer: transfer.clone(),
            },
            None => WalRecord::Transfer(transfer.clone()),
        };
        journal(sink, &record)?;

        self.apply_committed(&transfer);
        if let Some(k) = key {
            self.idempotency.insert(
                k.to_string(),
                IdemEntry::Transfer {
                    transfer_id: id,
                    debit,
                    credit,
                    amount,
                    currency,
                },
            );
        }
        Ok(transfer)
    }

    fn do_batch(
        &mut self,
        sink: JournalSink<'_>,
        debit: Uuid,
        legs: &[(Uuid, Amount)],
        currency: Currency,
    ) -> Result<Vec<Transfer>, PaySwitchError> {
        if legs.is_empty() {
            return Err(PaySwitchError::InvalidAmount);
        }

        let mut total: u128 = 0;
        let mut additions: HashMap<Uuid, u128> = HashMap::new();
        for (credit, amount) in legs {
            if *credit == debit {
                return Err(PaySwitchError::IdenticalAccounts(debit));
            }
            if amount.0 == 0 {
                return Err(PaySwitchError::InvalidAmount);
            }
            total = total
                .checked_add(amount.0)
                .ok_or(PaySwitchError::Overflow)?;
            self.active_account(*credit, currency)?;
            let entry = additions.entry(*credit).or_insert(0u128);
            *entry = entry
                .checked_add(amount.0)
                .ok_or(PaySwitchError::Overflow)?;
        }

        let debit_account = self.active_account(debit, currency)?;
        let available = debit_account.available_balance().0;
        if available < total {
            return Err(PaySwitchError::InsufficientFunds(debit, total, available));
        }
        for (credit, added) in &additions {
            let balance = self.active_account(*credit, currency)?.settled_balance.0;
            balance
                .checked_add(*added)
                .ok_or(PaySwitchError::Overflow)?;
        }

        let mut prev = self.latest_hash;
        let mut transfers = Vec::with_capacity(legs.len());
        for (credit, amount) in legs {
            let id = Uuid::new_v4();
            let entry_hash = compute_entry_hash(&prev, id, debit, *credit, *amount, currency);
            transfers.push(Transfer {
                id,
                debit_account_id: debit,
                credit_account_id: *credit,
                amount: *amount,
                currency,
                status: TransferStatus::Committed,
                timestamp: Utc::now(),
                expires_at: None,
                previous_entry_hash: prev,
                entry_hash,
            });
            prev = entry_hash;
        }

        journal(sink, &WalRecord::Batch(transfers.clone()))?;
        for t in &transfers {
            self.apply_committed(t);
        }
        Ok(transfers)
    }

    fn do_hold(
        &mut self,
        sink: JournalSink<'_>,
        debit: Uuid,
        credit: Uuid,
        amount: Amount,
        currency: Currency,
        expires_at: Option<DateTime<Utc>>,
    ) -> Result<Transfer, PaySwitchError> {
        self.validate_transfer(debit, credit, amount, currency)?;
        let transfer = Transfer {
            id: Uuid::new_v4(),
            debit_account_id: debit,
            credit_account_id: credit,
            amount,
            currency,
            status: TransferStatus::Pending,
            timestamp: Utc::now(),
            expires_at,
            previous_entry_hash: [0u8; 32],
            entry_hash: [0u8; 32],
        };
        journal(sink, &WalRecord::Hold(transfer.clone()))?;
        self.apply_hold(&transfer);
        Ok(transfer)
    }

    fn do_commit(
        &mut self,
        sink: JournalSink<'_>,
        transfer_id: Uuid,
        enforce_expiry: bool,
    ) -> Result<Transfer, PaySwitchError> {
        let tr = self
            .transfers
            .get(&transfer_id)
            .cloned()
            .ok_or(PaySwitchError::InvalidTransferState(transfer_id))?;
        if tr.status != TransferStatus::Pending {
            return Err(PaySwitchError::InvalidTransferState(transfer_id));
        }
        if enforce_expiry {
            if let Some(exp) = tr.expires_at {
                if Utc::now() > exp {
                    return Err(PaySwitchError::HoldExpired(transfer_id));
                }
            }
        }

        // Validate BOTH legs before mutating either, so a failure can never destroy value.
        let debit = self.active_account(tr.debit_account_id, tr.currency)?;
        if debit.settled_balance.0 < tr.amount.0 {
            return Err(PaySwitchError::InsufficientFunds(
                tr.debit_account_id,
                tr.amount.0,
                debit.settled_balance.0,
            ));
        }
        let credit = self.active_account(tr.credit_account_id, tr.currency)?;
        credit
            .settled_balance
            .0
            .checked_add(tr.amount.0)
            .ok_or(PaySwitchError::Overflow)?;

        let prev = self.latest_hash;
        let entry_hash = compute_entry_hash(
            &prev,
            tr.id,
            tr.debit_account_id,
            tr.credit_account_id,
            tr.amount,
            tr.currency,
        );

        journal(sink, &WalRecord::CommitHold { transfer_id })?;

        if let Some(d) = self.accounts.get_mut(&tr.debit_account_id) {
            d.pending_hold.0 = d.pending_hold.0.saturating_sub(tr.amount.0);
            d.settled_balance.0 -= tr.amount.0;
        }
        if let Some(c) = self.accounts.get_mut(&tr.credit_account_id) {
            c.settled_balance.0 += tr.amount.0;
        }
        self.latest_hash = entry_hash;

        let committed = {
            let stored = self
                .transfers
                .get_mut(&transfer_id)
                .ok_or(PaySwitchError::InvalidTransferState(transfer_id))?;
            stored.status = TransferStatus::Committed;
            stored.previous_entry_hash = prev;
            stored.entry_hash = entry_hash;
            stored.clone()
        };
        Ok(committed)
    }

    fn do_void(
        &mut self,
        sink: JournalSink<'_>,
        transfer_id: Uuid,
    ) -> Result<Transfer, PaySwitchError> {
        let tr = self
            .transfers
            .get(&transfer_id)
            .ok_or(PaySwitchError::InvalidTransferState(transfer_id))?;
        if tr.status != TransferStatus::Pending {
            return Err(PaySwitchError::InvalidTransferState(transfer_id));
        }
        let (debit_id, amount) = (tr.debit_account_id, tr.amount);

        journal(sink, &WalRecord::VoidHold { transfer_id })?;

        if let Some(d) = self.accounts.get_mut(&debit_id) {
            d.pending_hold.0 = d.pending_hold.0.saturating_sub(amount.0);
        }
        let voided = {
            let stored = self
                .transfers
                .get_mut(&transfer_id)
                .ok_or(PaySwitchError::InvalidTransferState(transfer_id))?;
            stored.status = TransferStatus::Voided;
            stored.clone()
        };
        Ok(voided)
    }

    /// Re-applies a transfer exactly as it was originally executed (WAL replay).
    /// Keeps the recorded id/timestamp/hashes and verifies the hash chain.
    fn restore_transfer(&mut self, t: Transfer, key: Option<String>) -> Result<(), PaySwitchError> {
        if t.status != TransferStatus::Committed {
            return Err(PaySwitchError::InvalidTransferState(t.id));
        }
        if self.transfers.contains_key(&t.id) {
            return Err(PaySwitchError::DuplicateTransfer(t.id));
        }
        if t.previous_entry_hash != self.latest_hash {
            return Err(PaySwitchError::Internal(format!(
                "WAL replay: audit hash chain discontinuity at transfer {}",
                t.id
            )));
        }
        let expected = compute_entry_hash(
            &t.previous_entry_hash,
            t.id,
            t.debit_account_id,
            t.credit_account_id,
            t.amount,
            t.currency,
        );
        if expected != t.entry_hash {
            return Err(PaySwitchError::Internal(format!(
                "WAL replay: entry hash mismatch at transfer {}",
                t.id
            )));
        }
        self.validate_transfer(
            t.debit_account_id,
            t.credit_account_id,
            t.amount,
            t.currency,
        )?;
        self.apply_committed(&t);
        if let Some(k) = key {
            self.idempotency.insert(
                k,
                IdemEntry::Transfer {
                    transfer_id: t.id,
                    debit: t.debit_account_id,
                    credit: t.credit_account_id,
                    amount: t.amount,
                    currency: t.currency,
                },
            );
        }
        Ok(())
    }

    fn restore_hold(&mut self, t: Transfer) -> Result<(), PaySwitchError> {
        if t.status != TransferStatus::Pending {
            return Err(PaySwitchError::InvalidTransferState(t.id));
        }
        if self.transfers.contains_key(&t.id) {
            return Err(PaySwitchError::DuplicateTransfer(t.id));
        }
        self.validate_transfer(
            t.debit_account_id,
            t.credit_account_id,
            t.amount,
            t.currency,
        )?;
        self.apply_hold(&t);
        Ok(())
    }
}

/// In-memory double-entry financial ledger with write-ahead journaling.
///
/// Value only enters through `credit_inbound_settlement*` and is otherwise conserved by
/// transfers. All state sits behind a single lock; operations are linearizable.
pub struct Ledger {
    state: RwLock<State>,
    wal: RwLock<Option<Arc<WriteAheadLog>>>,
    replication_feed: RwLock<Option<Arc<ReplicationFeed>>>,
}

impl Default for Ledger {
    fn default() -> Self {
        Self::new()
    }
}

impl Ledger {
    pub fn new() -> Self {
        Self {
            state: RwLock::new(State::default()),
            wal: RwLock::new(None),
            replication_feed: RwLock::new(None),
        }
    }

    /// Attaches a write-ahead log. From now on every mutation is journaled *before* it is
    /// applied, and fails (leaving state untouched) if the journal write fails.
    /// Attach it only AFTER replaying existing records with `apply_wal_record`.
    pub fn attach_wal(&self, wal: Arc<WriteAheadLog>) {
        *self.wal.write() = Some(wal);
    }

    /// Attaches a primary-to-replica `ReplicationFeed`. Every committed mutation is
    /// published to the feed after WAL persistence succeeds.
    pub fn attach_replication_feed(&self, feed: Arc<ReplicationFeed>) {
        *self.replication_feed.write() = Some(feed);
    }

    fn current_wal_and_feed(&self) -> (Option<Arc<WriteAheadLog>>, Option<Arc<ReplicationFeed>>) {
        (
            self.wal.read().clone(),
            self.replication_feed.read().clone(),
        )
    }

    /// Atomically commits a pending hold AND transfers a platform fee under the single ledger lock.
    pub fn commit_hold_with_fee(
        &self,
        hold_id: Uuid,
        fee_source_id: Uuid,
        fee_account_id: Uuid,
        fee_amount: Amount,
        fee_currency: Currency,
    ) -> Result<Transfer, PaySwitchError> {
        let (wal, feed) = self.current_wal_and_feed();
        let mut st = self.state.write();

        // Validate hold commit preconditions
        let hold = st
            .transfers
            .get(&hold_id)
            .ok_or(PaySwitchError::InvalidTransferState(hold_id))?
            .clone();
        if hold.status != TransferStatus::Pending {
            return Err(PaySwitchError::InvalidTransferState(hold_id));
        }
        if let Some(exp) = hold.expires_at {
            if Utc::now() > exp {
                return Err(PaySwitchError::HoldExpired(hold_id));
            }
        }
        let hold_credit = st.active_account(hold.credit_account_id, hold.currency)?;
        hold_credit
            .settled_balance
            .0
            .checked_add(hold.amount.0)
            .ok_or(PaySwitchError::Overflow)?;
        // Mirror every precondition of `do_commit` so it cannot fail after the journal write.
        let hold_debit = st.active_account(hold.debit_account_id, hold.currency)?;
        if hold_debit.settled_balance.0 < hold.amount.0 {
            return Err(PaySwitchError::InsufficientFunds(
                hold.debit_account_id,
                hold.amount.0,
                hold_debit.settled_balance.0,
            ));
        }

        // Validate fee transfer preconditions (accounting for the pending hold being settled)
        if fee_amount.0 > 0 {
            if fee_source_id == fee_account_id {
                return Err(PaySwitchError::IdenticalAccounts(fee_source_id));
            }
            let src = st.active_account(fee_source_id, fee_currency)?;
            let mut src_available = src.available_balance().0;
            if fee_source_id == hold.credit_account_id && fee_currency == hold.currency {
                src_available = src_available.saturating_add(hold.amount.0);
            }
            if src_available < fee_amount.0 {
                return Err(PaySwitchError::InsufficientFunds(
                    fee_source_id,
                    fee_amount.0,
                    src_available,
                ));
            }
            let dst = st.active_account(fee_account_id, fee_currency)?;
            dst.settled_balance
                .0
                .checked_add(fee_amount.0)
                .ok_or(PaySwitchError::Overflow)?;
        }

        // Journal ONE record that covers both effects, then apply both under the same lock.
        //    A failed journal write leaves memory untouched; a crash replays both or neither.
        let sink = JournalSink {
            wal: wal.as_deref(),
            feed: feed.as_deref(),
        };
        if fee_amount.0 > 0 {
            // The fee leg chains after the commit's own audit entry.
            let commit_hash = compute_entry_hash(
                &st.latest_hash,
                hold.id,
                hold.debit_account_id,
                hold.credit_account_id,
                hold.amount,
                hold.currency,
            );
            let fee_id = Uuid::new_v4();
            let entry_hash = compute_entry_hash(
                &commit_hash,
                fee_id,
                fee_source_id,
                fee_account_id,
                fee_amount,
                fee_currency,
            );
            let fee_tr = Transfer {
                id: fee_id,
                debit_account_id: fee_source_id,
                credit_account_id: fee_account_id,
                amount: fee_amount,
                currency: fee_currency,
                status: TransferStatus::Committed,
                timestamp: Utc::now(),
                expires_at: None,
                previous_entry_hash: commit_hash,
                entry_hash,
            };
            journal(
                sink,
                &WalRecord::CommitHoldWithFee {
                    transfer_id: hold_id,
                    fee: fee_tr.clone(),
                },
            )?;
            let committed = st.do_commit(JournalSink::default(), hold_id, false)?;
            st.apply_committed(&fee_tr);
            Ok(committed)
        } else {
            st.do_commit(sink, hold_id, true)
        }
    }

    /// Re-applies one recovered WAL record without journaling it again.
    pub fn apply_wal_record(&self, record: WalRecord) -> Result<(), PaySwitchError> {
        let mut st = self.state.write();
        match record {
            WalRecord::CreateAccount {
                id,
                account_type,
                currency,
            } => st.do_create_account(JournalSink::default(), id, account_type, currency),
            WalRecord::CreditInbound {
                account_id,
                amount,
                currency,
            } => st.do_credit(JournalSink::default(), account_id, amount, currency, None),
            WalRecord::CreditInboundWithKey {
                key,
                account_id,
                amount,
                currency,
            } => st.do_credit(
                JournalSink::default(),
                account_id,
                amount,
                currency,
                Some(key.as_str()),
            ),
            WalRecord::Transfer(t) => st.restore_transfer(t, None),
            WalRecord::TransferWithKey { key, transfer } => {
                st.restore_transfer(transfer, Some(key))
            }
            WalRecord::Batch(transfers) => {
                for t in transfers {
                    st.restore_transfer(t, None)?;
                }
                Ok(())
            }
            WalRecord::Hold(t) => st.restore_hold(t),
            WalRecord::CommitHold { transfer_id } => st
                .do_commit(JournalSink::default(), transfer_id, false)
                .map(|_| ()),
            WalRecord::VoidHold { transfer_id } => {
                st.do_void(JournalSink::default(), transfer_id).map(|_| ())
            }
            WalRecord::SetAccountActive { id, active } => {
                st.do_set_active(JournalSink::default(), id, active)
            }
            WalRecord::CommitHoldWithFee { transfer_id, fee } => {
                st.do_commit(JournalSink::default(), transfer_id, false)?;
                st.restore_transfer(fee, None)
            }
            WalRecord::Checkpoint { .. } => Ok(()),
            WalRecord::SweepExpiredHolds { transfer_ids } => {
                for tid in transfer_ids {
                    if let Some(tr) = st.transfers.get(&tid) {
                        if tr.status == TransferStatus::Pending {
                            st.do_void(JournalSink::default(), tid)?;
                        }
                    }
                }
                Ok(())
            }
            WalRecord::RecordOutboundDispatch {
                key,
                transfer_id,
                rail,
                external_ref,
                confirmed,
            } => {
                let entry = OutboundDispatch {
                    key: key.clone(),
                    transfer_id,
                    rail,
                    external_ref,
                    confirmed,
                    recorded_at: Utc::now(),
                };
                st.outbound_dispatches.insert(key, entry);
                Ok(())
            }
        }
    }

    /// Registers a new financial account; fails if the journal write fails.
    pub fn try_create_account(
        &self,
        account_type: AccountType,
        currency: Currency,
    ) -> Result<Uuid, PaySwitchError> {
        let id = Uuid::new_v4();
        self.create_account_with_id(id, account_type, currency)?;
        Ok(id)
    }

    /// Convenience for journal-less (test / embedded) ledgers.
    ///
    /// # Panics
    /// Panics if an attached journal fails; services should use [`Ledger::try_create_account`].
    pub fn create_account(&self, account_type: AccountType, currency: Currency) -> Uuid {
        self.try_create_account(account_type, currency)
            .expect("account creation failed (journal error)")
    }

    /// Registers an account with a caller-supplied ID. Fails if the ID already exists
    /// (it never silently resets an existing account).
    pub fn create_account_with_id(
        &self,
        id: Uuid,
        account_type: AccountType,
        currency: Currency,
    ) -> Result<(), PaySwitchError> {
        let (wal, feed) = self.current_wal_and_feed();
        self.state.write().do_create_account(
            JournalSink {
                wal: wal.as_deref(),
                feed: feed.as_deref(),
            },
            id,
            account_type,
            currency,
        )
    }

    /// Freezes (`false`) or re-activates (`true`) an account.
    pub fn set_account_active(&self, id: Uuid, active: bool) -> Result<(), PaySwitchError> {
        let (wal, feed) = self.current_wal_and_feed();
        self.state.write().do_set_active(
            JournalSink {
                wal: wal.as_deref(),
                feed: feed.as_deref(),
            },
            id,
            active,
        )
    }

    /// Fetches an immutable snapshot of an account.
    pub fn get_account(&self, id: Uuid) -> Result<Account, PaySwitchError> {
        self.state
            .read()
            .accounts
            .get(&id)
            .cloned()
            .ok_or(PaySwitchError::AccountNotFound(id))
    }

    /// Direct atomic deposit for external bank settlement ingress.
    pub fn credit_inbound_settlement(
        &self,
        account_id: Uuid,
        amount: Amount,
        currency: Currency,
    ) -> Result<(), PaySwitchError> {
        let (wal, feed) = self.current_wal_and_feed();
        self.state.write().do_credit(
            JournalSink {
                wal: wal.as_deref(),
                feed: feed.as_deref(),
            },
            account_id,
            amount,
            currency,
            None,
        )
    }

    /// Idempotent deposit. Returns `Ok(true)` when applied, `Ok(false)` when the same key
    /// was already applied with identical parameters (a safe client retry).
    pub fn credit_inbound_settlement_idempotent(
        &self,
        idempotency_key: &str,
        account_id: Uuid,
        amount: Amount,
        currency: Currency,
    ) -> Result<bool, PaySwitchError> {
        check_key(idempotency_key)?;
        let (wal, feed) = self.current_wal_and_feed();
        let mut st = self.state.write();
        if let Some(existing) = st.idempotency.get(idempotency_key) {
            return match existing {
                IdemEntry::Credit {
                    account,
                    amount: a,
                    currency: c,
                } if *account == account_id && *a == amount && *c == currency => Ok(false),
                _ => Err(PaySwitchError::IdempotencyKeyReuse(
                    idempotency_key.to_string(),
                )),
            };
        }
        st.do_credit(
            JournalSink {
                wal: wal.as_deref(),
                feed: feed.as_deref(),
            },
            account_id,
            amount,
            currency,
            Some(idempotency_key),
        )?;
        Ok(true)
    }

    /// Executes an atomic double-entry transfer maintaining strict mathematical balance.
    pub fn execute_transfer(
        &self,
        debit_account_id: Uuid,
        credit_account_id: Uuid,
        amount: Amount,
        currency: Currency,
    ) -> Result<Transfer, PaySwitchError> {
        let (wal, feed) = self.current_wal_and_feed();
        self.state.write().do_transfer(
            JournalSink {
                wal: wal.as_deref(),
                feed: feed.as_deref(),
            },
            debit_account_id,
            credit_account_id,
            amount,
            currency,
            None,
        )
    }

    /// Transfer that is safe to retry: the check-and-execute is atomic, a key can only ever
    /// produce one transfer, and reusing a key with different parameters is rejected.
    pub fn execute_transfer_idempotent(
        &self,
        idempotency_key: &str,
        debit_account_id: Uuid,
        credit_account_id: Uuid,
        amount: Amount,
        currency: Currency,
    ) -> Result<Transfer, PaySwitchError> {
        check_key(idempotency_key)?;
        let (wal, feed) = self.current_wal_and_feed();
        let mut st = self.state.write();
        if let Some(existing) = st.idempotency.get(idempotency_key) {
            return match existing {
                IdemEntry::Transfer {
                    transfer_id,
                    debit,
                    credit,
                    amount: a,
                    currency: c,
                } if *debit == debit_account_id
                    && *credit == credit_account_id
                    && *a == amount
                    && *c == currency =>
                {
                    st.transfers.get(transfer_id).cloned().ok_or_else(|| {
                        PaySwitchError::Internal("idempotent transfer record missing".into())
                    })
                }
                _ => Err(PaySwitchError::IdempotencyKeyReuse(
                    idempotency_key.to_string(),
                )),
            };
        }
        st.do_transfer(
            JournalSink {
                wal: wal.as_deref(),
                feed: feed.as_deref(),
            },
            debit_account_id,
            credit_account_id,
            amount,
            currency,
            Some(idempotency_key),
        )
    }

    /// Atomically moves value from one debit account to several credit accounts
    /// (e.g. platform fee + merchant payout). Either every leg applies or none does.
    pub fn execute_batch(
        &self,
        debit_account_id: Uuid,
        legs: &[(Uuid, Amount)],
        currency: Currency,
    ) -> Result<Vec<Transfer>, PaySwitchError> {
        let (wal, feed) = self.current_wal_and_feed();
        self.state.write().do_batch(
            JournalSink {
                wal: wal.as_deref(),
                feed: feed.as_deref(),
            },
            debit_account_id,
            legs,
            currency,
        )
    }

    pub fn reserve_hold(
        &self,
        debit_account_id: Uuid,
        credit_account_id: Uuid,
        amount: Amount,
        currency: Currency,
    ) -> Result<Transfer, PaySwitchError> {
        let (wal, feed) = self.current_wal_and_feed();
        self.state.write().do_hold(
            JournalSink {
                wal: wal.as_deref(),
                feed: feed.as_deref(),
            },
            debit_account_id,
            credit_account_id,
            amount,
            currency,
            None,
        )
    }

    /// Reserves a two-phase hold that expires at `expires_at`.
    pub fn reserve_hold_with_ttl(
        &self,
        debit_account_id: Uuid,
        credit_account_id: Uuid,
        amount: Amount,
        currency: Currency,
        expires_at: DateTime<Utc>,
    ) -> Result<Transfer, PaySwitchError> {
        if expires_at <= Utc::now() {
            return Err(PaySwitchError::InvalidRailRequest(
                "hold expires_at must be in the future".into(),
            ));
        }
        let (wal, feed) = self.current_wal_and_feed();
        self.state.write().do_hold(
            JournalSink {
                wal: wal.as_deref(),
                feed: feed.as_deref(),
            },
            debit_account_id,
            credit_account_id,
            amount,
            currency,
            Some(expires_at),
        )
    }

    /// Voids up to `max_batch` pending holds with `expires_at <= now` in one WAL record.
    pub fn sweep_expired_holds(
        &self,
        now: DateTime<Utc>,
        max_batch: usize,
    ) -> Result<Vec<Uuid>, PaySwitchError> {
        if max_batch == 0 {
            return Ok(Vec::new());
        }
        let (wal, feed) = self.current_wal_and_feed();
        let mut st = self.state.write();
        let mut expired: Vec<(DateTime<Utc>, Uuid)> = st
            .transfers
            .values()
            .filter_map(|tr| {
                if tr.status == TransferStatus::Pending {
                    if let Some(exp) = tr.expires_at {
                        if exp <= now {
                            return Some((exp, tr.id));
                        }
                    }
                }
                None
            })
            .collect();
        if expired.is_empty() {
            return Ok(Vec::new());
        }
        expired.sort_unstable();
        expired.truncate(max_batch);
        let transfer_ids: Vec<Uuid> = expired.into_iter().map(|(_, id)| id).collect();

        let sink = JournalSink {
            wal: wal.as_deref(),
            feed: feed.as_deref(),
        };
        journal(
            sink,
            &WalRecord::SweepExpiredHolds {
                transfer_ids: transfer_ids.clone(),
            },
        )?;
        for &tid in &transfer_ids {
            st.do_void(JournalSink::default(), tid)?;
        }
        Ok(transfer_ids)
    }

    /// Records an outbound rail dispatch by idempotency key before/during external submission.
    pub fn register_outbound_dispatch(
        &self,
        key: &str,
        transfer_id: Uuid,
        rail: &str,
        external_ref: &str,
    ) -> Result<OutboundDispatch, PaySwitchError> {
        check_key(key)?;
        let (wal, feed) = self.current_wal_and_feed();
        let mut st = self.state.write();
        if let Some(existing) = st.outbound_dispatches.get(key) {
            if existing.transfer_id != transfer_id || existing.rail != rail {
                return Err(PaySwitchError::IdempotencyKeyReuse(key.to_string()));
            }
            return Ok(existing.clone());
        }
        let entry = OutboundDispatch {
            key: key.to_string(),
            transfer_id,
            rail: rail.to_string(),
            external_ref: external_ref.to_string(),
            confirmed: false,
            recorded_at: Utc::now(),
        };
        let sink = JournalSink {
            wal: wal.as_deref(),
            feed: feed.as_deref(),
        };
        journal(
            sink,
            &WalRecord::RecordOutboundDispatch {
                key: entry.key.clone(),
                transfer_id,
                rail: entry.rail.clone(),
                external_ref: entry.external_ref.clone(),
                confirmed: false,
            },
        )?;
        st.outbound_dispatches.insert(key.to_string(), entry.clone());
        Ok(entry)
    }

    /// Marks an outbound rail dispatch as confirmed with the counterpart's external reference.
    pub fn confirm_outbound_dispatch(
        &self,
        key: &str,
        external_ref: &str,
    ) -> Result<OutboundDispatch, PaySwitchError> {
        check_key(key)?;
        let (wal, feed) = self.current_wal_and_feed();
        let mut st = self.state.write();
        let current = st
            .outbound_dispatches
            .get(key)
            .cloned()
            .ok_or_else(|| PaySwitchError::InvalidRailRequest(format!("unknown outbound key {key}")))?;
        let mut updated = current;
        if !external_ref.is_empty() {
            updated.external_ref = external_ref.to_string();
        }
        updated.confirmed = true;
        updated.recorded_at = Utc::now();
        let sink = JournalSink {
            wal: wal.as_deref(),
            feed: feed.as_deref(),
        };
        journal(
            sink,
            &WalRecord::RecordOutboundDispatch {
                key: updated.key.clone(),
                transfer_id: updated.transfer_id,
                rail: updated.rail.clone(),
                external_ref: updated.external_ref.clone(),
                confirmed: true,
            },
        )?;
        st.outbound_dispatches
            .insert(key.to_string(), updated.clone());
        Ok(updated)
    }

    pub fn get_outbound_dispatch(&self, key: &str) -> Option<OutboundDispatch> {
        self.state.read().outbound_dispatches.get(key).cloned()
    }

    pub fn list_outbound_dispatches(&self) -> Vec<OutboundDispatch> {
        self.state
            .read()
            .outbound_dispatches
            .values()
            .cloned()
            .collect()
    }

    pub fn commit_hold(&self, transfer_id: Uuid) -> Result<Transfer, PaySwitchError> {
        let (wal, feed) = self.current_wal_and_feed();
        self.state.write().do_commit(
            JournalSink {
                wal: wal.as_deref(),
                feed: feed.as_deref(),
            },
            transfer_id,
            true,
        )
    }

    pub fn void_hold(&self, transfer_id: Uuid) -> Result<Transfer, PaySwitchError> {
        let (wal, feed) = self.current_wal_and_feed();
        self.state.write().do_void(
            JournalSink {
                wal: wal.as_deref(),
                feed: feed.as_deref(),
            },
            transfer_id,
        )
    }

    /// Verifies the conservation invariant: the sum of all settled balances equals the total
    /// value ever credited from outside, and no account holds more than it owns.
    pub fn verify_ledger_invariants(&self) -> bool {
        let st = self.state.read();
        let mut sum: u128 = 0;
        for account in st.accounts.values() {
            if account.pending_hold.0 > account.settled_balance.0 {
                return false;
            }
            match sum.checked_add(account.settled_balance.0) {
                Some(s) => sum = s,
                None => return false,
            }
        }
        sum == st.total_inbound
    }

    /// Returns the latest cryptographic hash-chain tip.
    pub fn audit_chain_tip(&self) -> [u8; 32] {
        self.state.read().latest_hash
    }

    pub fn account_count(&self) -> usize {
        self.state.read().accounts.len()
    }

    pub fn transfer_count(&self) -> usize {
        self.state.read().transfers.len()
    }

    pub fn committed_transfer_count(&self) -> usize {
        self.state
            .read()
            .transfers
            .values()
            .filter(|t| t.status == TransferStatus::Committed)
            .count()
    }

    pub fn get_transfer(&self, transfer_id: Uuid) -> Option<Transfer> {
        self.state.read().transfers.get(&transfer_id).cloned()
    }

    pub fn list_transfers(&self) -> Vec<Transfer> {
        self.state.read().transfers.values().cloned().collect()
    }

    pub fn export_accounts(&self) -> Vec<Account> {
        self.state.read().accounts.values().cloned().collect()
    }

    pub fn export_snapshot(&self) -> LedgerSnapshot {
        let st = self.state.read();
        LedgerSnapshot {
            accounts: st.accounts.values().cloned().collect(),
            transfers: st.transfers.values().cloned().collect(),
            idempotency: st.idempotency.clone(),
            merkle_tip: st.latest_hash,
            total_inbound: st.total_inbound,
            checkpoint_id: None,
            previous_checkpoint_id: None,
            outbound_dispatches: st.outbound_dispatches.clone(),
        }
    }

    /// Takes a signed full snapshot and compacts the WAL behind it as one checkpoint.
    ///
    /// The ledger's state lock is held for the whole operation, so no mutation can slip between
    /// the snapshot and the WAL compaction. Requires an attached WAL.
    pub fn checkpoint(&self, signing_key: &[u8]) -> Result<std::path::PathBuf, PaySwitchError> {
        let wal = self.wal.read().clone().ok_or_else(|| {
            PaySwitchError::Internal("checkpoint requires an attached WAL".into())
        })?;
        let st = self.state.write();
        let snapshot = LedgerSnapshot {
            accounts: st.accounts.values().cloned().collect(),
            transfers: st.transfers.values().cloned().collect(),
            idempotency: st.idempotency.clone(),
            merkle_tip: st.latest_hash,
            total_inbound: st.total_inbound,
            checkpoint_id: None,
            previous_checkpoint_id: None,
            outbound_dispatches: st.outbound_dispatches.clone(),
        };
        let result = wal.checkpoint(snapshot, signing_key);
        drop(st);
        result
    }

    pub fn restore_snapshot(&self, accounts: Vec<Account>, merkle_tip: [u8; 32]) {
        let mut state = self.state.write();
        state.accounts.clear();
        let mut total_inbound: u128 = 0;
        for acc in accounts {
            total_inbound = total_inbound.saturating_add(acc.settled_balance.0);
            state.accounts.insert(acc.id, acc);
        }
        state.total_inbound = total_inbound;
        state.latest_hash = merkle_tip;
    }

    pub fn restore_full_snapshot(&self, snap: LedgerSnapshot) {
        let mut state = self.state.write();
        state.accounts.clear();
        for acc in snap.accounts {
            state.accounts.insert(acc.id, acc);
        }
        state.transfers.clear();
        for tr in snap.transfers {
            state.transfers.insert(tr.id, tr);
        }
        state.idempotency = snap.idempotency;
        state.outbound_dispatches = snap.outbound_dispatches;
        state.total_inbound = snap.total_inbound;
        state.latest_hash = snap.merkle_tip;
    }

    /// Replays a committed replicated transfer with full validation, hash-chain verification,
    /// and WAL journaling before state mutation.
    pub fn apply_replicated_transfer(&self, tr: Transfer) -> Result<(), PaySwitchError> {
        let (wal, feed) = self.current_wal_and_feed();
        let mut state = self.state.write();
        if state.transfers.contains_key(&tr.id) {
            return Ok(());
        }
        if tr.status != TransferStatus::Committed {
            return Err(PaySwitchError::InvalidTransferState(tr.id));
        }
        if tr.previous_entry_hash != state.latest_hash {
            return Err(PaySwitchError::Internal(format!(
                "Replication: audit hash chain discontinuity at transfer {}",
                tr.id
            )));
        }
        let expected = compute_entry_hash(
            &tr.previous_entry_hash,
            tr.id,
            tr.debit_account_id,
            tr.credit_account_id,
            tr.amount,
            tr.currency,
        );
        if expected != tr.entry_hash {
            return Err(PaySwitchError::Internal(format!(
                "Replication: entry hash mismatch at transfer {}",
                tr.id
            )));
        }
        state.validate_transfer(
            tr.debit_account_id,
            tr.credit_account_id,
            tr.amount,
            tr.currency,
        )?;
        journal(
            JournalSink {
                wal: wal.as_deref(),
                feed: feed.as_deref(),
            },
            &WalRecord::Transfer(tr.clone()),
        )?;
        state.apply_committed(&tr);
        Ok(())
    }
}
