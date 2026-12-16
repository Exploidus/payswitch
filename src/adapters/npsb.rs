// Copyright (C) 2026 Rahad Bhuiya (Exploidus Labs) <rahadbhuiya2021@gmail.com>
// Licensed under the GNU AGPL-3.0-or-later with Dual Commercial Licensing terms.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::PaySwitchError;
use crate::ledger::Amount;

/// Clearing rails supported within the Bangladesh national clearing jurisdiction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BangladeshClearingRail {
    /// National Payment Switch Bangladesh (ATM, POS, IBFT).
    Npsb,
    /// Bangladesh Electronic Funds Transfer Network (Direct Credit / Debit).
    Beftn,
    /// Real Time Gross Settlement (High-value instant interbank transfer).
    Rtgs,
    /// Mobile Financial Services Interoperability Rail (bKash, Nagad, Rocket).
    MfsBinimoy,
}

/// Routing channel for domestic payout destination.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PayoutDestination {
    /// Bank account routing with 9-digit routing number and account number.
    BankAccount {
        bank_name: String,
        routing_number: String,
        account_number: String,
        account_title: String,
    },
    /// Mobile wallet routing via national MFS gateway.
    MobileWallet {
        wallet_provider: String, // e.g. "bKash", "Nagad", "Rocket"
        wallet_number: String,
        account_title: String,
    },
}

/// Outbound domestic settlement instruction generated from an inbound cross-border transfer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DomesticSettlementInstruction {
    pub settlement_id: Uuid,
    pub rail: BangladeshClearingRail,
    pub source_transfer_id: Uuid,
    pub destination: PayoutDestination,
    pub settled_bdt_amount: Amount,
    pub narration: String,
    pub dispatch_time: DateTime<Utc>,
}

impl DomesticSettlementInstruction {
    pub fn new(
        rail: BangladeshClearingRail,
        source_transfer_id: Uuid,
        destination: PayoutDestination,
        settled_bdt_amount: Amount,
        narration: impl Into<String>,
    ) -> Result<Self, PaySwitchError> {
        if settled_bdt_amount.0 == 0 {
            return Err(PaySwitchError::InvalidAmount);
        }

        // Validate destination identifiers
        match &destination {
            PayoutDestination::BankAccount {
                routing_number,
                account_number,
                ..
            } => {
                let routing = routing_number.trim();
                if routing.len() != 9 || !routing.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(PaySwitchError::InvalidRailRequest(
                        "Bangladesh Bank routing number must be exactly 9 digits".into(),
                    ));
                }
                if account_number.trim().is_empty() {
                    return Err(PaySwitchError::InvalidRailRequest(
                        "Bank account number cannot be empty".into(),
                    ));
                }
            }
            PayoutDestination::MobileWallet { wallet_number, .. } => {
                let trimmed = wallet_number.trim();
                let local = trimmed
                    .strip_prefix("+88")
                    .or_else(|| trimmed.strip_prefix("88"))
                    .unwrap_or(trimmed);
                if local.len() != 11
                    || !local.starts_with("01")
                    || !local.bytes().all(|b| b.is_ascii_digit())
                {
                    return Err(PaySwitchError::InvalidRailRequest(
                        "Invalid Bangladesh MSISDN wallet number format".into(),
                    ));
                }
            }
        }

        Ok(Self {
            settlement_id: Uuid::new_v4(),
            rail,
            source_transfer_id,
            destination,
            settled_bdt_amount,
            narration: narration.into(),
            dispatch_time: Utc::now(),
        })
    }
}

/// Largest number of entries accepted in one BEFTN batch.
const BEFTN_MAX_ENTRIES: usize = 100_000;

fn beftn_token_ok(value: &str, max_len: usize, allow_space: bool) -> bool {
    !value.is_empty()
        && value.len() <= max_len
        && value.bytes().all(|b| {
            b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || (allow_space && b == b' ')
        })
}

/// BEFTN (Bangladesh Electronic Funds Transfer Network) batch clearing entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BeftnEntry {
    pub trace_number: String,
    pub receiving_routing: String,
    pub receiving_account: String,
    pub receiver_name: String,
    pub amount_paisa: u128,
}

impl BeftnEntry {
    /// Validates every field. The payload is pipe-delimited and line-oriented, so a `|` or a
    /// control character in any field would let a caller forge extra entries or change totals.
    pub fn validate(&self) -> Result<(), PaySwitchError> {
        let bad = |msg: &str| Err(PaySwitchError::InvalidRailRequest(msg.into()));
        if !beftn_token_ok(&self.trace_number, 35, false) {
            return bad("BEFTN trace_number must be 1..=35 chars of [A-Za-z0-9-_]");
        }
        if self.receiving_routing.len() != 9
            || !self.receiving_routing.bytes().all(|b| b.is_ascii_digit())
        {
            return bad("BEFTN receiving routing number must be 9 digits");
        }
        if !beftn_token_ok(&self.receiving_account, 34, false) {
            return bad("BEFTN receiving_account must be 1..=34 chars of [A-Za-z0-9-_]");
        }
        let name = self.receiver_name.as_str();
        if name.trim().is_empty()
            || name.trim() != name
            || name.chars().count() > 35
            || name.chars().any(|c| c.is_control() || c == '|')
        {
            return bad("BEFTN receiver_name must be 1..=35 printable chars without '|'");
        }
        if self.amount_paisa == 0 {
            return bad("BEFTN entry requires a positive amount");
        }
        Ok(())
    }
}

/// BEFTN clearing batch builder for Bangladesh Bank bulk EFT settlement.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BeftnBatch {
    pub batch_id: String,
    pub originating_routing: String,
    pub entries: Vec<BeftnEntry>,
}

impl BeftnBatch {
    pub fn new(
        batch_id: impl Into<String>,
        originating_routing: impl Into<String>,
    ) -> Result<Self, PaySwitchError> {
        let orig = originating_routing.into();
        let batch_id = batch_id.into();
        if orig.len() != 9 || !orig.bytes().all(|b| b.is_ascii_digit()) {
            return Err(PaySwitchError::InvalidRailRequest(
                "BEFTN originating routing number must be 9 digits".into(),
            ));
        }
        if !beftn_token_ok(&batch_id, 35, false) {
            return Err(PaySwitchError::InvalidRailRequest(
                "BEFTN batch_id must be 1..=35 chars of [A-Za-z0-9-_]".into(),
            ));
        }
        Ok(Self {
            batch_id,
            originating_routing: orig,
            entries: Vec::new(),
        })
    }

    pub fn add_entry(&mut self, entry: BeftnEntry) -> Result<(), PaySwitchError> {
        entry.validate()?;
        if self.entries.len() >= BEFTN_MAX_ENTRIES {
            return Err(PaySwitchError::InvalidRailRequest(
                "BEFTN batch is full".into(),
            ));
        }
        if self
            .entries
            .iter()
            .any(|e| e.trace_number == entry.trace_number)
        {
            return Err(PaySwitchError::InvalidRailRequest(
                "duplicate BEFTN trace_number in batch".into(),
            ));
        }
        self.entries.push(entry);
        Ok(())
    }

    /// Re-validates the whole batch. Needed because the fields are public and the type is
    /// `Deserialize`, so a batch can be built without going through `new`/`add_entry`.
    pub fn validate(&self) -> Result<(), PaySwitchError> {
        if self.originating_routing.len() != 9
            || !self.originating_routing.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(PaySwitchError::InvalidRailRequest(
                "BEFTN originating routing number must be 9 digits".into(),
            ));
        }
        if !beftn_token_ok(&self.batch_id, 35, false) {
            return Err(PaySwitchError::InvalidRailRequest(
                "BEFTN batch_id must be 1..=35 chars of [A-Za-z0-9-_]".into(),
            ));
        }
        if self.entries.is_empty() || self.entries.len() > BEFTN_MAX_ENTRIES {
            return Err(PaySwitchError::InvalidRailRequest(
                "BEFTN batch must contain between 1 and 100000 entries".into(),
            ));
        }
        let mut seen = std::collections::HashSet::new();
        for e in &self.entries {
            e.validate()?;
            if !seen.insert(e.trace_number.as_str()) {
                return Err(PaySwitchError::InvalidRailRequest(
                    "duplicate BEFTN trace_number in batch".into(),
                ));
            }
        }
        Ok(())
    }

    pub fn total_amount_paisa(&self) -> Result<u128, PaySwitchError> {
        self.entries
            .iter()
            .try_fold(0u128, |acc, e| acc.checked_add(e.amount_paisa))
            .ok_or(PaySwitchError::Overflow)
    }

    /// Formats a deterministic pipe-delimited BEFTN clearing batch payload with header and trailer.
    pub fn to_clearing_payload(&self) -> Result<String, PaySwitchError> {
        self.validate()?;
        let total = self.total_amount_paisa()?;
        let mut lines = Vec::with_capacity(self.entries.len() + 2);
        lines.push(format!(
            "HDR|BEFTN|{}|{}",
            self.batch_id, self.originating_routing
        ));
        for e in &self.entries {
            lines.push(format!(
                "ENT|{}|{}|{}|{}|{}",
                e.trace_number,
                e.receiving_routing,
                e.receiving_account,
                e.receiver_name,
                crate::currency::Currency::BDT.format_atomic(e.amount_paisa),
            ));
        }
        lines.push(format!(
            "TRL|{}|{}",
            self.entries.len(),
            crate::currency::Currency::BDT.format_atomic(total),
        ));
        Ok(lines.join("\n"))
    }
}
