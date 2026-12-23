use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use uuid::Uuid;

use crate::currency::Currency;
use crate::ledger::{Amount, Ledger, TransferStatus};

#[derive(Default)]
pub struct MetricsRegistry {
    pub transfers_total: AtomicU64,
    pub fx_settlements_total: AtomicU64,
    pub btc_payouts_total: AtomicU64,
    pub stablecoin_payouts_total: AtomicU64,
    pub auth_failures_total: AtomicU64,
    pub reconciliation_runs_total: AtomicU64,
}

impl MetricsRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn render_prometheus(&self) -> String {
        format!(
            "# HELP payswitch_transfers_total Total committed ledger transfers\n\
             # TYPE payswitch_transfers_total counter\n\
             payswitch_transfers_total {}\n\
             # HELP payswitch_fx_settlements_total Total cross-border FX settlements\n\
             # TYPE payswitch_fx_settlements_total counter\n\
             payswitch_fx_settlements_total {}\n\
             # HELP payswitch_btc_payouts_total Total Bitcoin on-chain/Lightning payouts\n\
             # TYPE payswitch_btc_payouts_total counter\n\
             payswitch_btc_payouts_total {}\n\
             # HELP payswitch_stablecoin_payouts_total Total stablecoin payouts\n\
             # TYPE payswitch_stablecoin_payouts_total counter\n\
             payswitch_stablecoin_payouts_total {}\n\
             # HELP payswitch_auth_failures_total Total failed HMAC/RBAC auth attempts\n\
             # TYPE payswitch_auth_failures_total counter\n\
             payswitch_auth_failures_total {}\n\
             # HELP payswitch_reconciliation_runs_total Total Merkle reconciliation checks\n\
             # TYPE payswitch_reconciliation_runs_total counter\n\
             payswitch_reconciliation_runs_total {}\n",
            self.transfers_total.load(Ordering::Relaxed),
            self.fx_settlements_total.load(Ordering::Relaxed),
            self.btc_payouts_total.load(Ordering::Relaxed),
            self.stablecoin_payouts_total.load(Ordering::Relaxed),
            self.auth_failures_total.load(Ordering::Relaxed),
            self.reconciliation_runs_total.load(Ordering::Relaxed),
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReconciliationReport {
    pub generated_at: DateTime<Utc>,
    pub invariants_valid: bool,
    pub merkle_tip_hex: String,
    pub account_count: usize,
    pub transfer_count: usize,
}

pub fn generate_reconciliation_report(ledger: &Ledger) -> ReconciliationReport {
    let tip = ledger.audit_chain_tip();
    let tip_hex: String = tip.iter().map(|b| format!("{:02x}", b)).collect();
    ReconciliationReport {
        generated_at: Utc::now(),
        invariants_valid: ledger.verify_ledger_invariants(),
        merkle_tip_hex: tip_hex,
        account_count: ledger.account_count(),
        transfer_count: ledger.transfer_count(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatementEntry {
    pub external_ref: String,
    pub amount: Amount,
    pub currency: Currency,
    pub settled_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AmountMismatch {
    pub external_ref: String,
    pub transfer_id: Uuid,
    pub ledger_amount: Amount,
    pub statement_amount: Amount,
    pub ledger_currency: Currency,
    pub statement_currency: Currency,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReconciliationDiff {
    pub generated_at: DateTime<Utc>,
    pub matched: Vec<String>,
    pub missing_in_ledger: Vec<StatementEntry>,
    pub missing_in_statement: Vec<Uuid>,
    pub amount_mismatches: Vec<AmountMismatch>,
}

/// Reconciles an external statement against committed transfers and outbound dispatches.
pub fn reconcile_statement(ledger: &Ledger, statement: &[StatementEntry]) -> ReconciliationDiff {
    let transfers = ledger.list_transfers();
    let by_id: HashMap<Uuid, _> = transfers.into_iter().map(|t| (t.id, t)).collect();
    let dispatches = ledger.list_outbound_dispatches();

    let mut ref_to_tid: HashMap<String, Uuid> = HashMap::new();
    for d in &dispatches {
        if !d.external_ref.is_empty() {
            ref_to_tid.insert(d.external_ref.clone(), d.transfer_id);
        }
        ref_to_tid.insert(d.key.clone(), d.transfer_id);
    }

    let mut matched = Vec::new();
    let mut missing_in_ledger = Vec::new();
    let mut amount_mismatches = Vec::new();
    let mut seen_tids: HashSet<Uuid> = HashSet::new();

    for entry in statement {
        let tid = ref_to_tid
            .get(&entry.external_ref)
            .copied()
            .or_else(|| Uuid::parse_str(&entry.external_ref).ok());
        match tid.and_then(|id| by_id.get(&id)) {
            Some(tr) if tr.status == TransferStatus::Committed => {
                seen_tids.insert(tr.id);
                if tr.amount == entry.amount && tr.currency == entry.currency {
                    matched.push(entry.external_ref.clone());
                } else {
                    amount_mismatches.push(AmountMismatch {
                        external_ref: entry.external_ref.clone(),
                        transfer_id: tr.id,
                        ledger_amount: tr.amount,
                        statement_amount: entry.amount,
                        ledger_currency: tr.currency,
                        statement_currency: entry.currency,
                    });
                }
            }
            _ => missing_in_ledger.push(entry.clone()),
        }
    }

    let mut missing_in_statement = Vec::new();
    for d in dispatches {
        if !seen_tids.contains(&d.transfer_id) {
            if let Some(tr) = by_id.get(&d.transfer_id) {
                if tr.status == TransferStatus::Committed {
                    missing_in_statement.push(d.transfer_id);
                }
            }
        }
    }

    ReconciliationDiff {
        generated_at: Utc::now(),
        matched,
        missing_in_ledger,
        missing_in_statement,
        amount_mismatches,
    }
}

impl ReconciliationDiff {
    pub fn has_mismatches(&self) -> bool {
        !self.missing_in_ledger.is_empty()
            || !self.missing_in_statement.is_empty()
            || !self.amount_mismatches.is_empty()
    }

    pub fn to_json_pretty(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_else(|_| "{}".to_string())
    }

    /// Renders unmatched rows (missing in ledger, missing in statement, amount mismatches) as CSV.
    pub fn to_csv(&self) -> String {
        let mut out = String::from(
            "kind,external_ref,transfer_id,ledger_amount,statement_amount,ledger_currency,statement_currency,settled_at\n",
        );
        for e in &self.missing_in_ledger {
            out.push_str(&format!(
                "missing_in_ledger,{},,,{},{},{},{}\n",
                csv_escape(&e.external_ref),
                e.amount.0,
                e.currency,
                e.currency,
                e.settled_at.to_rfc3339()
            ));
        }
        for tid in &self.missing_in_statement {
            out.push_str(&format!("missing_in_statement,,{},,,,,\n", tid));
        }
        for m in &self.amount_mismatches {
            out.push_str(&format!(
                "amount_mismatch,{},{},{},{},{},{},\n",
                csv_escape(&m.external_ref),
                m.transfer_id,
                m.ledger_amount.0,
                m.statement_amount.0,
                m.ledger_currency,
                m.statement_currency
            ));
        }
        out
    }
}

fn csv_escape(s: &str) -> String {
    if s.contains(',') || s.contains('"') || s.contains('\n') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}
