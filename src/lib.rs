// Copyright (C) 2026 Rahad Bhuiya (Exploidus Labs) <rahadbhuiya2021@gmail.com>
// Licensed under the GNU AGPL-3.0-or-later with Dual Commercial Licensing terms.

pub mod adapters;
pub mod auth;
pub mod compliance;
pub mod currency;
pub mod error;
pub mod ha;
pub mod ledger;
pub mod metrics;
pub mod router;
pub mod server;
pub mod wal;
pub mod worker;

pub use adapters::iso20022::{Pacs002StatusReport, Pacs008CreditTransfer, TransactionStatus};
pub use adapters::npsb::{
    BangladeshClearingRail, DomesticSettlementInstruction, PayoutDestination,
};
pub use compliance::{ComplianceEngine, CompliancePolicy, ScreeningDecision};
pub use currency::Currency;
pub use error::PaySwitchError;
pub use ledger::{
    Account, AccountType, Amount, Ledger, OutboundDispatch, Transfer, TransferStatus,
};
pub use metrics::{
    reconcile_statement, AmountMismatch, ReconciliationDiff, ReconciliationReport, StatementEntry,
};
pub use router::{
    CrossBorderRoute, FxCaptureResult, PartialFxRefundResult, PaymentRouter, PendingFxSettlement,
};
pub use server::{create_router, AppState};
pub use wal::{WalRecord, WriteAheadLog};
