use std::sync::atomic::{AtomicU64, Ordering};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::ledger::Ledger;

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
