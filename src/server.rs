// Copyright (C) 2026 Rahad Bhuiya (Exploidus Labs) <rahadbhuiya2021@gmail.com>
// Licensed under the GNU AGPL-3.0-or-later with Dual Commercial Licensing terms.

use axum::{
    body::to_bytes,
    extract::{Path, Query, Request, State},
    http::{header, HeaderMap, Method, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use uuid::Uuid;

use crate::adapters::bitcoin::{
    BitcoinOnChainAdapter, BtcNetwork, BtcUtxo, LightningAdapter, RailAdapter, SelectedBtcPlan,
};
use crate::adapters::instant_mfs::{InstantMfsAdapter, InstantRail, InstantWebhookEvent};
use crate::adapters::iso20022::{
    Camt053BankStatement, Pacs008CreditTransfer, Pacs009InstitutionTransfer,
};
use crate::adapters::iso8583::Iso8583Message;
use crate::adapters::mpesa_momo::{MpesaDarajaAdapter, MtnMomoCallback};
use crate::adapters::stablecoin::{
    validate_evm_address, validate_solana_address, StablecoinAdapter, StablecoinChain,
};
use crate::auth::{ApiRole, AuthFailureKind, AuthRegistry, RateLimiter};
use crate::compliance::{ComplianceEngine, ScreeningDecision};
use crate::currency::Currency;
use crate::error::PaySwitchError;
use crate::ha::{ReplicatedEntry, ReplicationFeed};
use crate::ledger::{AccountType, Amount, Ledger, Transfer};
use crate::metrics::{
    generate_reconciliation_report, reconcile_statement, MetricsRegistry, ReconciliationReport,
    StatementEntry,
};
use crate::router::{CrossBorderRoute, PaymentRouter, PendingFxSettlement};
use crate::worker::{SettlementJob, SettlementQueue};
use parking_lot::Mutex;
use std::time::{Duration, Instant};

/// Confirmations required before an on-chain BTC UTXO may be spent by a payout.
const BTC_REQUIRED_CONFIRMATIONS: u32 = 3;
/// Confirmations required for stablecoin deposits.
const STABLECOIN_MIN_CONFIRMATIONS: u32 = 12;
/// Upper bound for server-side pending FX / BTC payout records, so they cannot grow unbounded.
const MAX_PENDING_RECORDS: usize = 100_000;
/// Worker polls every 10s, so this is roughly one hour of confirmation attempts.
const BTC_CONFIRM_MAX_ATTEMPTS: u32 = 360;
/// Default (and maximum) page size of the replication feed endpoint.
const REPLICATION_DEFAULT_LIMIT: usize = 1_000;
const REPLICATION_MAX_LIMIT: usize = 10_000;
/// Cache TTL for `/api/v1/reconciliation/report` to prevent full-ledger scan DoS.
const RECONCILIATION_CACHE_TTL: Duration = Duration::from_secs(5);

/// Shared state container for all API routes.
///
/// Durability is owned by the [`Ledger`]: attach a write-ahead log to it with
/// `Ledger::attach_wal` and every mutation is journaled before it is applied.
pub struct AppState {
    pub ledger: Arc<Ledger>,
    pub compliance: Arc<ComplianceEngine>,
    /// When set, every `/api/v1/*` request must carry this key as `Authorization: Bearer <key>`
    /// or `X-API-Key: <key>`. `/health` stays open.
    pub api_key: Option<String>,
    /// Bitcoin network the on-chain and Lightning payout endpoints accept addresses/invoices for.
    pub btc_network: BtcNetwork,
    /// Server-side webhook signing secrets per instant rail. A rail without a secret cannot be verified.
    pub webhook_secrets: HashMap<InstantRail, Vec<u8>>,
    /// Shared Prometheus metrics registry.
    pub metrics: Arc<MetricsRegistry>,
    /// Live primary-to-replica WAL replication stream.
    pub replication_feed: Arc<ReplicationFeed>,
    /// Server-authoritative pending cross-border FX holds keyed by `hold_transfer_id`.
    pub pending_fx: Mutex<HashMap<Uuid, PendingFxSettlement>>,
    /// Short-lived cache for reconciliation reports.
    reconciliation_cache: Mutex<Option<(Instant, ReconciliationReport)>>,
    /// Durable queue the settlement worker drains. `None` disables on-chain confirmation intake.
    pub settlement_queue: Option<Arc<SettlementQueue>>,
    /// What each pending BTC payout hold must pay, recorded server-side at payout time so a
    /// confirmation can never choose its own destination or amount.
    pub btc_payout_expectations: Mutex<HashMap<Uuid, BtcPayoutExpectation>>,
    /// When set, FX capture always collects the platform fee into this account.
    pub platform_fee_account: Option<Uuid>,
}

/// Destination and minimum amount a BTC payout transaction must satisfy.
#[derive(Debug, Clone)]
pub struct BtcPayoutExpectation {
    pub address: String,
    pub amount_sats: u64,
    pub required_confirmations: u32,
}

impl AppState {
    pub fn new(ledger: Arc<Ledger>, compliance: Arc<ComplianceEngine>) -> Self {
        let replication_feed = Arc::new(ReplicationFeed::new());
        ledger.attach_replication_feed(replication_feed.clone());
        Self {
            ledger,
            compliance,
            api_key: None,
            btc_network: BtcNetwork::Mainnet,
            webhook_secrets: HashMap::new(),
            metrics: Arc::new(MetricsRegistry::new()),
            replication_feed,
            pending_fx: Mutex::new(HashMap::new()),
            reconciliation_cache: Mutex::new(None),
            settlement_queue: None,
            btc_payout_expectations: Mutex::new(HashMap::new()),
            platform_fee_account: None,
        }
    }

    pub fn with_settlement_queue(mut self, queue: Arc<SettlementQueue>) -> Self {
        self.settlement_queue = Some(queue);
        self
    }

    pub fn with_platform_fee_account(mut self, account: Uuid) -> Self {
        self.platform_fee_account = Some(account);
        self
    }

    pub fn with_api_key(mut self, key: impl Into<String>) -> Self {
        self.api_key = Some(key.into());
        self
    }

    pub fn with_btc_network(mut self, network: BtcNetwork) -> Self {
        self.btc_network = network;
        self
    }

    pub fn with_webhook_secret(mut self, rail: InstantRail, secret: impl Into<Vec<u8>>) -> Self {
        self.webhook_secrets.insert(rail, secret.into());
        self
    }
}

#[derive(Serialize)]
pub struct ApiResponse<T> {
    pub success: bool,
    pub data: Option<T>,
    pub error: Option<String>,
}

impl<T> ApiResponse<T> {
    pub fn ok(data: T) -> Self {
        Self {
            success: true,
            data: Some(data),
            error: None,
        }
    }

    pub fn err(message: impl Into<String>) -> Self {
        Self {
            success: false,
            data: None,
            error: Some(message.into()),
        }
    }
}

type ApiResult<T> = (StatusCode, Json<ApiResponse<T>>);

fn ok<T>(status: StatusCode, data: T) -> ApiResult<T> {
    (status, Json(ApiResponse::ok(data)))
}

fn failure<T>(status: StatusCode, message: impl Into<String>) -> ApiResult<T> {
    (status, Json(ApiResponse::err(message)))
}

/// Maps an engine error to an HTTP status. Internal errors are logged and never leaked to clients.
fn fail<T>(e: PaySwitchError) -> ApiResult<T> {
    let status = match &e {
        PaySwitchError::AccountNotFound(_) => StatusCode::NOT_FOUND,
        PaySwitchError::InsufficientFunds(..) => StatusCode::UNPROCESSABLE_ENTITY,
        PaySwitchError::AccountSuspended(_)
        | PaySwitchError::DuplicateTransfer(_)
        | PaySwitchError::DuplicateAccount(_)
        | PaySwitchError::InvalidTransferState(_)
        | PaySwitchError::HoldExpired(_)
        | PaySwitchError::QuoteExpired(_)
        | PaySwitchError::QuoteSlippageExceeded { .. }
        | PaySwitchError::IdempotencyKeyReuse(_) => StatusCode::CONFLICT,
        PaySwitchError::Compliance(_) => StatusCode::FORBIDDEN,
        PaySwitchError::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        _ => StatusCode::BAD_REQUEST,
    };
    if let PaySwitchError::Internal(detail) = &e {
        tracing::error!("internal engine error: {}", detail);
        return failure(status, "internal error");
    }
    failure(status, e.to_string())
}

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

/// Strict hex decoder: no panics on odd length or non-ASCII input.
fn decode_hex(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    if !b.len().is_multiple_of(2) {
        return None;
    }
    b.chunks(2)
        .map(|pair| {
            let hi = (pair[0] as char).to_digit(16)?;
            let lo = (pair[1] as char).to_digit(16)?;
            Some((hi * 16 + lo) as u8)
        })
        .collect()
}

/// Constant-time string comparison (both sides hashed first so length does not leak).
fn secure_eq(a: &[u8], b: &[u8]) -> bool {
    let ha = Sha256::digest(a);
    let hb = Sha256::digest(b);
    ha.iter()
        .zip(hb.iter())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}

async fn require_api_key(State(state): State<Arc<AppState>>, req: Request, next: Next) -> Response {
    if let Some(expected) = &state.api_key {
        let headers = req.headers();
        let provided = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .or_else(|| headers.get("x-api-key").and_then(|v| v.to_str().ok()));
        let authorized = provided.is_some_and(|p| secure_eq(p.as_bytes(), expected.as_bytes()));
        if !authorized {
            return failure::<()>(StatusCode::UNAUTHORIZED, "missing or invalid API key")
                .into_response();
        }
    }
    next.run(req).await
}

/// Converts an amount to the units the compliance policy limits are expressed in (fiat cents).
/// Fiat currencies are already in cents and USDC is pegged 1:1 to USD. BTC has no FX rate here,
/// so it can only be name-screened.
fn policy_amount(currency: Currency, amount: Amount) -> Option<Amount> {
    match currency {
        Currency::USD
        | Currency::EUR
        | Currency::GBP
        | Currency::BDT
        | Currency::SGD
        | Currency::KES
        | Currency::TZS
        | Currency::GHS => Some(amount),
        Currency::UGX => Some(Amount(amount.0.saturating_mul(100))),
        Currency::USDC => Some(Amount(amount.0 / 10_000)),
        Currency::BTC => None,
    }
}

/// Runs sanctions + AML screening. Returns `Err(response)` unless the transaction is `Approved`;
/// a transaction flagged for manual review is NOT executed (there is no review queue yet).
fn screen<T>(
    state: &AppState,
    velocity_account: Uuid,
    currency: Currency,
    amount: Amount,
    counterparty_name: Option<&str>,
) -> Result<(), ApiResult<T>> {
    let name = counterparty_name.unwrap_or("Unspecified Counterparty");
    let decision = match policy_amount(currency, amount) {
        Some(a) => state
            .compliance
            .screen_transaction(velocity_account, a, name),
        None => Ok(state.compliance.screen_entity_name(name)),
    };
    match decision {
        Ok(ScreeningDecision::Approved) => Ok(()),
        Ok(ScreeningDecision::FlaggedForManualReview) => Err(failure(
            StatusCode::FORBIDDEN,
            "Transaction flagged for manual review and was not executed",
        )),
        Ok(ScreeningDecision::Blocked) => Err(failure(
            StatusCode::FORBIDDEN,
            "Transaction blocked: counterparty matched international sanctions watchlist",
        )),
        Err(e) => Err(fail(e)),
    }
}

// Request & Response DTOs
#[derive(Deserialize)]
pub struct CreateAccountRequest {
    pub account_type: AccountType,
    pub currency: Currency,
}

#[derive(Deserialize)]
pub struct InboundCreditRequest {
    pub amount: Amount,
    pub currency: Currency,
    /// Makes the deposit safe to retry.
    pub idempotency_key: Option<String>,
}

#[derive(Deserialize)]
pub struct TransferRequest {
    pub debit_account_id: Uuid,
    pub credit_account_id: Uuid,
    pub amount: Amount,
    pub currency: Currency,
    pub counterparty_name: Option<String>,
    pub idempotency_key: Option<String>,
}

#[derive(Deserialize)]
pub struct CrossBorderSettlementRequest {
    pub inbound_nostro_id: Uuid,
    pub platform_fee_id: Uuid,
    pub merchant_account_id: Uuid,
    pub inbound_amount: Amount,
    pub source_currency: Currency,
    pub target_currency: Currency,
    pub rate_numerator: u128,
    pub rate_denominator: u128,
    /// Platform fee in basis points, 0..=10000.
    pub fee_bps: u128,
    pub counterparty_name: Option<String>,
}

#[derive(Serialize)]
pub struct CrossBorderSettlementResponse {
    pub transfer: Transfer,
    pub target_currency_amount: Amount,
}

#[derive(Deserialize)]
pub struct BtcPayoutRequest {
    pub debit_account_id: Uuid,
    pub settlement_escrow_id: Uuid,
    pub destination_address: String,
    pub amount_sats: u64,
    pub fee_rate_sat_vb: u64,
    /// Caller-supplied UTXO set. It is NOT verified against a node, so treat it as untrusted.
    pub utxos: Vec<BtcUtxo>,
    pub counterparty_name: Option<String>,
}

#[derive(Serialize)]
pub struct BtcPayoutResponse {
    /// A *pending hold*. Finalise it with `POST /api/v1/holds/:id/commit` or release it with
    /// `POST /api/v1/holds/:id/void`.
    pub transfer: Transfer,
    pub plan: SelectedBtcPlan,
    pub rail: &'static str,
}

#[derive(Deserialize)]
pub struct LightningPayRequest {
    pub debit_account_id: Uuid,
    pub settlement_escrow_id: Uuid,
    pub invoice: String,
    pub idempotency_key: Option<String>,
    pub counterparty_name: Option<String>,
}

#[derive(Serialize)]
pub struct LightningPayResponse {
    pub transfer: Transfer,
    pub amount_sats: u64,
    pub rail: &'static str,
}

#[derive(Serialize)]
pub struct HealthStatus {
    pub status: &'static str,
    pub version: &'static str,
    pub timestamp: chrono::DateTime<chrono::Utc>,
}

/// Builds the Axum router for the PaySwitch node.
pub fn create_router(state: Arc<AppState>) -> Router {
    let api = Router::new()
        .route("/api/v1/accounts", post(create_account_handler))
        .route("/api/v1/accounts/:id", get(get_account_handler))
        .route("/api/v1/accounts/:id/credit", post(credit_inbound_handler))
        .route("/api/v1/transfers", post(execute_transfer_handler))
        .route("/api/v1/holds/:id/commit", post(commit_hold_handler))
        .route("/api/v1/holds/:id/void", post(void_hold_handler))
        .route(
            "/api/v1/settlements/cross-border",
            post(cross_border_handler),
        )
        .route("/api/v1/btc/payout", post(btc_payout_handler))
        .route("/api/v1/lightning/pay", post(lightning_pay_handler))
        .route("/api/v1/iso8583/pack", post(iso8583_pack_handler))
        .route("/api/v1/iso8583/unpack", post(iso8583_unpack_handler))
        .route("/api/v1/iso20022/pacs008", post(iso20022_pacs008_handler))
        .route("/api/v1/iso20022/pacs009", post(iso20022_pacs009_handler))
        .route("/api/v1/iso20022/camt053", post(iso20022_camt053_handler))
        .route(
            "/api/v1/settlements/cross-border/reserve",
            post(fx_reserve_handler),
        )
        .route(
            "/api/v1/settlements/cross-border/capture",
            post(fx_capture_handler),
        )
        .route(
            "/api/v1/settlements/cross-border/reverse",
            post(fx_reverse_handler),
        )
        .route(
            "/api/v1/mfs/webhook/verify",
            post(mfs_webhook_verify_handler),
        )
        .route("/api/v1/stablecoin/payout", post(stablecoin_payout_handler))
        .route("/api/v1/audit/tip", get(get_audit_tip_handler))
        .route(
            "/api/v1/reconciliation/report",
            get(reconciliation_report_handler),
        )
        .route(
            "/api/v1/reconciliation/statement",
            post(reconcile_statement_handler),
        )
        .route("/api/v1/holds/sweep", post(sweep_expired_holds_handler))
        .route("/api/v1/webhooks/mpesa", post(mpesa_webhook_handler))
        .route("/api/v1/webhooks/momo", post(momo_webhook_handler))
        .route("/api/v1/replication/feed", get(replication_feed_handler))
        .route("/api/v1/settlements/btc/confirm", post(btc_confirm_handler))
        .route("/metrics", get(prometheus_metrics_handler))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_api_key,
        ));

    Router::new()
        .route("/health", get(health_handler))
        .merge(api)
        .with_state(state)
}

async fn health_handler() -> impl IntoResponse {
    Json(ApiResponse::ok(HealthStatus {
        status: "OPERATIONAL",
        version: env!("CARGO_PKG_VERSION"),
        timestamp: chrono::Utc::now(),
    }))
}

async fn create_account_handler(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreateAccountRequest>,
) -> ApiResult<Uuid> {
    match state
        .ledger
        .try_create_account(req.account_type, req.currency)
    {
        Ok(id) => ok(StatusCode::CREATED, id),
        Err(e) => fail(e),
    }
}

async fn get_account_handler(
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> ApiResult<crate::ledger::Account> {
    match state.ledger.get_account(id) {
        Ok(account) => ok(StatusCode::OK, account),
        Err(e) => fail(e),
    }
}

async fn credit_inbound_handler(
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
    Json(req): Json<InboundCreditRequest>,
) -> ApiResult<&'static str> {
    let result = match req.idempotency_key.as_deref() {
        Some(key) => {
            state
                .ledger
                .credit_inbound_settlement_idempotent(key, id, req.amount, req.currency)
        }
        None => state
            .ledger
            .credit_inbound_settlement(id, req.amount, req.currency)
            .map(|_| true),
    };
    match result {
        Ok(true) => ok(StatusCode::OK, "Funds credited to Nostro reserve"),
        Ok(false) => ok(
            StatusCode::OK,
            "Duplicate request: funds were already credited",
        ),
        Err(e) => fail(e),
    }
}

async fn execute_transfer_handler(
    State(state): State<Arc<AppState>>,
    Json(req): Json<TransferRequest>,
) -> ApiResult<Transfer> {
    if let Err(resp) = screen(
        &state,
        req.debit_account_id,
        req.currency,
        req.amount,
        req.counterparty_name.as_deref(),
    ) {
        return resp;
    }

    let result = match req.idempotency_key.as_deref() {
        Some(key) => state.ledger.execute_transfer_idempotent(
            key,
            req.debit_account_id,
            req.credit_account_id,
            req.amount,
            req.currency,
        ),
        None => state.ledger.execute_transfer(
            req.debit_account_id,
            req.credit_account_id,
            req.amount,
            req.currency,
        ),
    };
    match result {
        Ok(transfer) => ok(StatusCode::OK, transfer),
        Err(e) => fail(e),
    }
}

async fn commit_hold_handler(
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> ApiResult<Transfer> {
    match state.ledger.commit_hold(id) {
        Ok(t) => {
            // A resolved hold no longer awaits on-chain confirmation.
            state.btc_payout_expectations.lock().remove(&id);
            ok(StatusCode::OK, t)
        }
        Err(e) => fail(e),
    }
}

async fn void_hold_handler(
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> ApiResult<Transfer> {
    match state.ledger.void_hold(id) {
        Ok(t) => {
            // A resolved hold no longer awaits on-chain confirmation.
            state.btc_payout_expectations.lock().remove(&id);
            ok(StatusCode::OK, t)
        }
        Err(e) => fail(e),
    }
}

async fn cross_border_handler(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CrossBorderSettlementRequest>,
) -> ApiResult<CrossBorderSettlementResponse> {
    let route = CrossBorderRoute::new(
        req.source_currency,
        req.target_currency,
        req.rate_numerator,
        req.rate_denominator,
        req.fee_bps,
    );
    // Reject nonsense routes before they consume velocity budget.
    if let Err(e) = route.validate() {
        return fail(e);
    }

    // Velocity is tracked per beneficiary: the shared nostro account is platform-wide and must not
    // turn the per-account limits into one global limit.
    if let Err(resp) = screen(
        &state,
        req.merchant_account_id,
        req.source_currency,
        req.inbound_amount,
        req.counterparty_name.as_deref(),
    ) {
        return resp;
    }

    let router = PaymentRouter::new(&state.ledger);
    match router.route_cross_border_settlement(
        req.inbound_nostro_id,
        req.platform_fee_id,
        req.merchant_account_id,
        req.inbound_amount,
        &route,
    ) {
        Ok((transfer, target_amount)) => {
            state
                .metrics
                .fx_settlements_total
                .fetch_add(1, Ordering::Relaxed);
            state
                .metrics
                .transfers_total
                .fetch_add(1, Ordering::Relaxed);
            ok(
                StatusCode::OK,
                CrossBorderSettlementResponse {
                    transfer,
                    target_currency_amount: target_amount,
                },
            )
        }
        Err(e) => fail(e),
    }
}

async fn get_audit_tip_handler(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    Json(ApiResponse::ok(to_hex(&state.ledger.audit_chain_tip())))
}

async fn btc_payout_handler(
    State(state): State<Arc<AppState>>,
    Json(req): Json<BtcPayoutRequest>,
) -> ApiResult<BtcPayoutResponse> {
    if state.btc_payout_expectations.lock().len() >= MAX_PENDING_RECORDS {
        return failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "too many unconfirmed BTC payouts; confirm or void some first",
        );
    }
    let adapter = BitcoinOnChainAdapter::new(state.btc_network, BTC_REQUIRED_CONFIRMATIONS);
    let plan = match adapter.prepare_payout(
        &req.destination_address,
        &req.utxos,
        req.amount_sats,
        req.fee_rate_sat_vb,
    ) {
        Ok(p) => p,
        Err(e) => return fail(e),
    };

    let total_hold = match plan.target_sats.checked_add(plan.fee_sats) {
        Some(t) => Amount(t as u128),
        None => return fail(PaySwitchError::Overflow),
    };

    if let Err(resp) = screen(
        &state,
        req.debit_account_id,
        Currency::BTC,
        total_hold,
        req.counterparty_name.as_deref(),
    ) {
        return resp;
    }

    match state.ledger.reserve_hold(
        req.debit_account_id,
        req.settlement_escrow_id,
        total_hold,
        Currency::BTC,
    ) {
        Ok(transfer) => {
            state
                .metrics
                .btc_payouts_total
                .fetch_add(1, Ordering::Relaxed);
            {
                state.btc_payout_expectations.lock().insert(
                    transfer.id,
                    BtcPayoutExpectation {
                        address: req.destination_address.clone(),
                        amount_sats: plan.target_sats,
                        required_confirmations: BTC_REQUIRED_CONFIRMATIONS,
                    },
                );
            }
            ok(
                StatusCode::CREATED,
                BtcPayoutResponse {
                    transfer,
                    plan,
                    rail: adapter.rail_name(),
                },
            )
        }
        Err(e) => fail(e),
    }
}

async fn lightning_pay_handler(
    State(state): State<Arc<AppState>>,
    Json(req): Json<LightningPayRequest>,
) -> ApiResult<LightningPayResponse> {
    let adapter = LightningAdapter::new(state.btc_network);
    let amount_sats = match adapter.parse_and_validate_invoice(&req.invoice) {
        Ok(s) => s,
        Err(e) => return fail(e),
    };
    let amount = Amount(amount_sats as u128);

    if let Err(resp) = screen(
        &state,
        req.debit_account_id,
        Currency::BTC,
        amount,
        req.counterparty_name.as_deref(),
    ) {
        return resp;
    }

    let res = match req.idempotency_key.as_deref() {
        Some(key) => state.ledger.execute_transfer_idempotent(
            key,
            req.debit_account_id,
            req.settlement_escrow_id,
            amount,
            Currency::BTC,
        ),
        None => state.ledger.execute_transfer(
            req.debit_account_id,
            req.settlement_escrow_id,
            amount,
            Currency::BTC,
        ),
    };

    match res {
        Ok(transfer) => ok(
            StatusCode::CREATED,
            LightningPayResponse {
                transfer,
                amount_sats,
                rail: adapter.rail_name(),
            },
        ),
        Err(e) => fail(e),
    }
}

#[derive(Deserialize)]
pub struct Iso8583PackRequest {
    pub mti: String,
    pub fields: BTreeMap<u8, String>,
}

#[derive(Serialize)]
pub struct Iso8583PackResponse {
    pub bitmap_hex: String,
    pub frame_hex: String,
}

#[derive(Deserialize)]
pub struct Iso8583UnpackRequest {
    pub frame_hex: String,
}

#[derive(Serialize)]
pub struct Iso20022XmlResponse {
    pub xml: String,
}

/// The signing secret is never taken from the request: it is looked up server-side per rail
/// (`AppState::webhook_secrets`). Clients that still send a `secret` field have it ignored.
#[derive(Deserialize)]
pub struct MfsWebhookVerifyRequest {
    pub rail: InstantRail,
    pub signature_hex: String,
    pub raw_payload: String,
}

#[derive(Deserialize)]
pub struct StablecoinPayoutRequest {
    pub debit_account_id: Uuid,
    pub settlement_escrow_id: Uuid,
    pub chain: StablecoinChain,
    pub to_address: String,
    pub amount_micros: u128,
    pub idempotency_key: Option<String>,
    pub counterparty_name: Option<String>,
}

#[derive(Serialize)]
pub struct StablecoinPayoutResponse {
    pub transfer: Transfer,
    pub rail: &'static str,
    pub to_address: String,
}

async fn iso8583_pack_handler(
    Json(req): Json<Iso8583PackRequest>,
) -> ApiResult<Iso8583PackResponse> {
    let mut msg = match Iso8583Message::new(req.mti) {
        Ok(m) => m,
        Err(e) => return fail(e),
    };
    for (bit, val) in req.fields {
        if let Err(e) = msg.set_field(bit, val) {
            return fail(e);
        }
    }
    let bitmap_hex = format!("{:016X}", msg.primary_bitmap());
    let frame_hex = to_hex(&msg.pack());
    ok(
        StatusCode::OK,
        Iso8583PackResponse {
            bitmap_hex,
            frame_hex,
        },
    )
}

async fn iso8583_unpack_handler(
    Json(req): Json<Iso8583UnpackRequest>,
) -> ApiResult<Iso8583Message> {
    let bytes = match decode_hex(req.frame_hex.trim()) {
        Some(b) => b,
        None => {
            return failure(
                StatusCode::BAD_REQUEST,
                "frame_hex must be an even-length hex string",
            )
        }
    };
    match Iso8583Message::unpack(&bytes) {
        Ok(msg) => ok(StatusCode::OK, msg),
        Err(e) => fail(e),
    }
}

async fn iso20022_pacs008_handler(
    Json(msg): Json<Pacs008CreditTransfer>,
) -> ApiResult<Iso20022XmlResponse> {
    if let Err(e) = msg.validate() {
        return fail(e);
    }
    ok(StatusCode::OK, Iso20022XmlResponse { xml: msg.to_xml() })
}

async fn iso20022_camt053_handler(
    Json(stmt): Json<Camt053BankStatement>,
) -> ApiResult<Iso20022XmlResponse> {
    ok(StatusCode::OK, Iso20022XmlResponse { xml: stmt.to_xml() })
}

async fn mfs_webhook_verify_handler(
    State(state): State<Arc<AppState>>,
    Json(req): Json<MfsWebhookVerifyRequest>,
) -> ApiResult<InstantWebhookEvent> {
    let secret = match state.webhook_secrets.get(&req.rail) {
        Some(s) => s.clone(),
        None => {
            return failure(
                StatusCode::SERVICE_UNAVAILABLE,
                "no webhook secret is configured for this rail",
            )
        }
    };
    let adapter = InstantMfsAdapter::new(req.rail, secret);
    match adapter.verify_and_parse_webhook(req.raw_payload.as_bytes(), &req.signature_hex) {
        Ok(ev) => ok(StatusCode::OK, ev),
        Err(e) => failure(StatusCode::UNAUTHORIZED, e.to_string()),
    }
}

async fn stablecoin_payout_handler(
    State(state): State<Arc<AppState>>,
    Json(req): Json<StablecoinPayoutRequest>,
) -> ApiResult<StablecoinPayoutResponse> {
    let addr_ok = match req.chain {
        StablecoinChain::Solana => validate_solana_address(&req.to_address),
        _ => validate_evm_address(&req.to_address),
    };
    if let Err(e) = addr_ok {
        return fail(e);
    }
    let adapter = StablecoinAdapter::new(req.chain, STABLECOIN_MIN_CONFIRMATIONS);
    let amount = Amount(req.amount_micros);

    if let Err(resp) = screen(
        &state,
        req.debit_account_id,
        Currency::USDC,
        amount,
        req.counterparty_name.as_deref(),
    ) {
        return resp;
    }

    let res = match req.idempotency_key.as_deref() {
        Some(key) => state.ledger.execute_transfer_idempotent(
            key,
            req.debit_account_id,
            req.settlement_escrow_id,
            amount,
            Currency::USDC,
        ),
        None => state.ledger.execute_transfer(
            req.debit_account_id,
            req.settlement_escrow_id,
            amount,
            Currency::USDC,
        ),
    };
    match res {
        Ok(transfer) => {
            state
                .metrics
                .stablecoin_payouts_total
                .fetch_add(1, Ordering::Relaxed);
            state
                .metrics
                .transfers_total
                .fetch_add(1, Ordering::Relaxed);
            ok(
                StatusCode::CREATED,
                StablecoinPayoutResponse {
                    transfer,
                    rail: adapter.rail_name(),
                    to_address: req.to_address,
                },
            )
        }
        Err(e) => fail(e),
    }
}

#[derive(Deserialize)]
pub struct FxReserveRequest {
    pub inbound_nostro_id: Uuid,
    pub merchant_account_id: Uuid,
    pub inbound_amount: u128,
    pub source_currency: Currency,
    pub target_currency: Currency,
    pub rate_numerator: u128,
    pub rate_denominator: u128,
    pub fee_bps: u128,
    pub counterparty_name: Option<String>,
}

#[derive(Deserialize)]
pub struct FxCaptureRequest {
    pub hold_transfer_id: Option<Uuid>,
    pub pending: Option<PendingFxSettlement>,
    pub platform_fee_id: Option<Uuid>,
}

#[derive(Deserialize)]
pub struct FxReverseRequest {
    pub hold_transfer_id: Uuid,
}

async fn iso20022_pacs009_handler(
    State(state): State<Arc<AppState>>,
    Json(msg): Json<Pacs009InstitutionTransfer>,
) -> ApiResult<Iso20022XmlResponse> {
    if let Err(e) = msg.validate() {
        return fail(e);
    }
    let combined_party = format!("{} {}", msg.instructing_bic, msg.instructed_bic);
    if let Err(resp) = screen(
        &state,
        Uuid::nil(),
        msg.currency,
        msg.settlement_amount,
        Some(combined_party.as_str()),
    ) {
        return resp;
    }
    ok(StatusCode::OK, Iso20022XmlResponse { xml: msg.to_xml() })
}

async fn fx_reserve_handler(
    State(state): State<Arc<AppState>>,
    Json(req): Json<FxReserveRequest>,
) -> ApiResult<PendingFxSettlement> {
    let route = CrossBorderRoute::new(
        req.source_currency,
        req.target_currency,
        req.rate_numerator,
        req.rate_denominator,
        req.fee_bps,
    );
    if let Err(e) = route.validate() {
        return fail(e);
    }
    if state.pending_fx.lock().len() >= MAX_PENDING_RECORDS {
        return failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "too many pending FX settlements; capture or reverse some first",
        );
    }
    if let Err(resp) = screen(
        &state,
        req.merchant_account_id,
        req.source_currency,
        Amount(req.inbound_amount),
        req.counterparty_name.as_deref(),
    ) {
        return resp;
    }
    let router = PaymentRouter::new(&state.ledger);
    match router.reserve_cross_border_settlement(
        req.inbound_nostro_id,
        req.merchant_account_id,
        Amount(req.inbound_amount),
        &route,
    ) {
        Ok(pending) => {
            state
                .pending_fx
                .lock()
                .insert(pending.hold_transfer_id, pending.clone());
            ok(StatusCode::CREATED, pending)
        }
        Err(e) => fail(e),
    }
}

async fn fx_capture_handler(
    State(state): State<Arc<AppState>>,
    Json(req): Json<FxCaptureRequest>,
) -> ApiResult<Transfer> {
    let hold_id = match req
        .hold_transfer_id
        .or_else(|| req.pending.as_ref().map(|p| p.hold_transfer_id))
    {
        Some(id) => id,
        None => {
            return failure(
                StatusCode::BAD_REQUEST,
                "hold_transfer_id is required to capture an FX settlement",
            )
        }
    };
    let pending = match state.pending_fx.lock().get(&hold_id).cloned() {
        Some(p) => p,
        None => {
            return failure(
                StatusCode::NOT_FOUND,
                "pending FX settlement not found on server",
            )
        }
    };
    // The fee destination is server policy: a caller may not redirect the platform fee.
    let fee_account = match (state.platform_fee_account, req.platform_fee_id) {
        (Some(configured), Some(requested)) if configured != requested => {
            return failure(
                StatusCode::BAD_REQUEST,
                "platform_fee_id does not match the configured platform fee account",
            )
        }
        (Some(configured), _) => Some(configured),
        (None, requested) => requested,
    };
    let router = PaymentRouter::new(&state.ledger);
    match router.capture_cross_border_settlement(&pending, fee_account) {
        Ok(transfer) => {
            state.pending_fx.lock().remove(&hold_id);
            state
                .metrics
                .fx_settlements_total
                .fetch_add(1, Ordering::Relaxed);
            state
                .metrics
                .transfers_total
                .fetch_add(1, Ordering::Relaxed);
            ok(StatusCode::OK, transfer)
        }
        Err(e) => fail(e),
    }
}

async fn fx_reverse_handler(
    State(state): State<Arc<AppState>>,
    Json(req): Json<FxReverseRequest>,
) -> ApiResult<Transfer> {
    let router = PaymentRouter::new(&state.ledger);
    match router.reverse_cross_border_settlement(req.hold_transfer_id) {
        Ok(transfer) => {
            state.pending_fx.lock().remove(&req.hold_transfer_id);
            ok(StatusCode::OK, transfer)
        }
        Err(e) => fail(e),
    }
}

#[derive(Deserialize)]
pub struct ReplicationFeedQuery {
    #[serde(default)]
    pub after_seq: u64,
    pub limit: Option<usize>,
}

/// Streams WAL records to a standby replica. The records contain every account id, amount and
/// idempotency key, so the protected router restricts this route to the Admin role, and each
/// response is paged (`limit`, default 1000, max 10000).
async fn replication_feed_handler(
    State(state): State<Arc<AppState>>,
    Query(q): Query<ReplicationFeedQuery>,
) -> ApiResult<Vec<ReplicatedEntry>> {
    let limit = q
        .limit
        .unwrap_or(REPLICATION_DEFAULT_LIMIT)
        .clamp(1, REPLICATION_MAX_LIMIT);
    match state
        .replication_feed
        .fetch_since_checked(q.after_seq, limit)
    {
        Ok(entries) => ok(StatusCode::OK, entries),
        // The replica fell behind the retained window and must re-bootstrap from a snapshot.
        Err(e) => failure(StatusCode::GONE, e.to_string()),
    }
}

#[derive(Deserialize)]
pub struct BtcConfirmRequest {
    pub hold_transfer_id: Uuid,
    pub txid: String,
}

#[derive(Serialize)]
pub struct BtcConfirmResponse {
    pub hold_transfer_id: Uuid,
    pub queued: bool,
}

/// Hands a broadcast BTC payout transaction to the settlement worker. The expected destination and
/// amount come from the server-side record made at payout time, never from this request.
async fn btc_confirm_handler(
    State(state): State<Arc<AppState>>,
    Json(req): Json<BtcConfirmRequest>,
) -> ApiResult<BtcConfirmResponse> {
    let Some(queue) = state.settlement_queue.clone() else {
        return failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "settlement queue is not configured on this node",
        );
    };
    if req.txid.len() != 64 || !req.txid.bytes().all(|b| b.is_ascii_hexdigit()) {
        return failure(StatusCode::BAD_REQUEST, "txid must be 64 hex characters");
    }
    let expectation = match state
        .btc_payout_expectations
        .lock()
        .get(&req.hold_transfer_id)
    {
        Some(e) => e.clone(),
        None => {
            return failure(
                StatusCode::NOT_FOUND,
                "no pending BTC payout recorded for this hold",
            )
        }
    };
    let job = SettlementJob::BtcHoldConfirmation {
        hold_transfer_id: req.hold_transfer_id,
        txid: req.txid.to_ascii_lowercase(),
        required_confirmations: expectation.required_confirmations,
        attempts: 0,
        max_attempts: BTC_CONFIRM_MAX_ATTEMPTS,
        expected_address: Some(expectation.address),
        expected_amount_sats: Some(expectation.amount_sats),
    };
    // Durable first: the job is on disk before the worker can see it.
    if let Err(e) = queue.try_enqueue(job) {
        return fail(e);
    }
    state
        .btc_payout_expectations
        .lock()
        .remove(&req.hold_transfer_id);
    ok(
        StatusCode::ACCEPTED,
        BtcConfirmResponse {
            hold_transfer_id: req.hold_transfer_id,
            queued: true,
        },
    )
}

async fn reconciliation_report_handler(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    {
        let cache = state.reconciliation_cache.lock();
        if let Some((at, ref report)) = *cache {
            if at.elapsed() < RECONCILIATION_CACHE_TTL {
                return (StatusCode::OK, Json(ApiResponse::ok(report.clone())));
            }
        }
    }
    let report = generate_reconciliation_report(&state.ledger);
    state
        .metrics
        .reconciliation_runs_total
        .fetch_add(1, Ordering::Relaxed);
    *state.reconciliation_cache.lock() = Some((Instant::now(), report.clone()));
    (StatusCode::OK, Json(ApiResponse::ok(report)))
}

#[derive(Deserialize)]
struct SweepHoldsRequest {
    #[serde(default = "default_sweep_batch")]
    max_batch: usize,
}

fn default_sweep_batch() -> usize {
    100
}

async fn sweep_expired_holds_handler(
    State(state): State<Arc<AppState>>,
    Json(req): Json<SweepHoldsRequest>,
) -> impl IntoResponse {
    match state
        .ledger
        .sweep_expired_holds(chrono::Utc::now(), req.max_batch.min(10_000))
    {
        Ok(voided_ids) => (StatusCode::OK, Json(ApiResponse::ok(voided_ids))),
        Err(e) => fail(e),
    }
}

#[derive(Deserialize)]
struct ReconcileStatementRequest {
    entries: Vec<StatementEntry>,
}

async fn reconcile_statement_handler(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ReconcileStatementRequest>,
) -> impl IntoResponse {
    let diff = reconcile_statement(&state.ledger, &req.entries);
    state
        .metrics
        .reconciliation_runs_total
        .fetch_add(1, Ordering::Relaxed);
    (StatusCode::OK, Json(ApiResponse::ok(diff)))
}

async fn prometheus_metrics_handler(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    state.metrics.transfers_total.store(
        state.ledger.committed_transfer_count() as u64,
        Ordering::Relaxed,
    );
    (
        StatusCode::OK,
        [("content-type", "text/plain; version=0.0.4")],
        state.metrics.render_prometheus(),
    )
}

/// Verifies HMAC-SHA256 + RBAC headers (`X-PaySwitch-Key-Id`, `X-PaySwitch-Timestamp`, `X-PaySwitch-Signature`).
pub fn authorize_headers(
    auth: &AuthRegistry,
    headers: &HeaderMap,
    method: &str,
    path: &str,
    body: &[u8],
    required_role: ApiRole,
) -> Result<ApiRole, StatusCode> {
    let key_id = headers
        .get("X-PaySwitch-Key-Id")
        .and_then(|v| v.to_str().ok())
        .ok_or(StatusCode::UNAUTHORIZED)?;
    let ts: i64 = headers
        .get("X-PaySwitch-Timestamp")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse().ok())
        .ok_or(StatusCode::UNAUTHORIZED)?;
    let sig = headers
        .get("X-PaySwitch-Signature")
        .and_then(|v| v.to_str().ok())
        .ok_or(StatusCode::UNAUTHORIZED)?;
    auth.verify_request_classified(key_id, ts, method, path, body, sig, required_role)
        .map_err(|(kind, _)| match kind {
            AuthFailureKind::Unauthorized => StatusCode::UNAUTHORIZED,
            AuthFailureKind::Forbidden => StatusCode::FORBIDDEN,
        })
}

#[derive(Clone)]
pub struct SecurityMiddlewareState {
    pub auth: Arc<AuthRegistry>,
    pub limiter: Option<Arc<RateLimiter>>,
    pub metrics: Arc<MetricsRegistry>,
}

async fn auth_rate_limit_middleware(
    State(sec): State<SecurityMiddlewareState>,
    req: Request,
    next: Next,
) -> Result<axum::response::Response, StatusCode> {
    let path = req.uri().path().to_string();
    if path == "/health" {
        return Ok(next.run(req).await);
    }

    let admin_only = path.starts_with("/api/v1/replication/")
        // Replication exposes the full WAL; it is not an ordinary read-only endpoint.
        || (path.starts_with("/api/v1/accounts/") && path.ends_with("/credit"))
        // Minting inbound funds and manually committing/voiding holds bypass the on-chain
        // verification path, so they are not day-to-day Operator actions.
        || (path.starts_with("/api/v1/holds/")
            && (path.ends_with("/commit") || path.ends_with("/void")));
    let required_role = if admin_only {
        ApiRole::Admin
    } else if req.method() == Method::GET {
        ApiRole::Auditor
    } else {
        ApiRole::Operator
    };
    let method = req.method().as_str().to_string();
    let (parts, body) = req.into_parts();
    let bytes = to_bytes(body, 1024 * 1024)
        .await
        .map_err(|_| StatusCode::PAYLOAD_TOO_LARGE)?;

    // Authenticate and verify signature BEFORE touching the rate-limiter bucket so an
    // unauthenticated attacker cannot exhaust a victim's quota or bloat the bucket map.
    if let Err(status) = authorize_headers(
        &sec.auth,
        &parts.headers,
        &method,
        &path,
        &bytes,
        required_role,
    ) {
        sec.metrics
            .auth_failures_total
            .fetch_add(1, Ordering::Relaxed);
        return Err(status);
    }

    if let Some(ref lim) = sec.limiter {
        if let Some(key_id) = parts
            .headers
            .get("X-PaySwitch-Key-Id")
            .and_then(|v| v.to_str().ok())
        {
            if !lim.check_and_increment(key_id) {
                return Err(StatusCode::TOO_MANY_REQUESTS);
            }
        }
    }

    let rebuilt = Request::from_parts(parts, axum::body::Body::from(bytes));
    Ok(next.run(rebuilt).await)
}

#[derive(Serialize)]
struct MobileMoneyWebhookResponse {
    accepted: bool,
    confirmed: bool,
    external_ref: String,
    result_code: i32,
}

async fn mpesa_webhook_handler(
    State(state): State<Arc<AppState>>,
    body: String,
) -> impl IntoResponse {
    let parsed = match MpesaDarajaAdapter::parse_stk_callback(&body) {
        Ok(p) => p,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(ApiResponse::<MobileMoneyWebhookResponse>::err(
                    e.to_string(),
                )),
            )
                .into_response();
        }
    };
    let mut confirmed = false;
    let ext_ref = parsed
        .mpesa_receipt_number
        .clone()
        .unwrap_or_else(|| parsed.checkout_request_id.clone());
    if parsed.result_code == 0
        && state
            .ledger
            .get_outbound_dispatch(&parsed.checkout_request_id)
            .is_some()
        && state
            .ledger
            .confirm_outbound_dispatch(&parsed.checkout_request_id, &ext_ref)
            .is_ok()
    {
        confirmed = true;
    }
    (
        StatusCode::OK,
        Json(ApiResponse::ok(MobileMoneyWebhookResponse {
            accepted: true,
            confirmed,
            external_ref: ext_ref,
            result_code: parsed.result_code,
        })),
    )
        .into_response()
}

async fn momo_webhook_handler(
    State(state): State<Arc<AppState>>,
    Json(cb): Json<MtnMomoCallback>,
) -> impl IntoResponse {
    let mut confirmed = false;
    let ext_ref = cb
        .financial_transaction_id
        .clone()
        .unwrap_or_else(|| cb.external_id.clone());
    let ok_status =
        cb.status.eq_ignore_ascii_case("SUCCESSFUL") || cb.status.eq_ignore_ascii_case("COMPLETED");
    if ok_status
        && state
            .ledger
            .get_outbound_dispatch(&cb.external_id)
            .is_some()
        && state
            .ledger
            .confirm_outbound_dispatch(&cb.external_id, &ext_ref)
            .is_ok()
    {
        confirmed = true;
    }
    (
        StatusCode::OK,
        Json(ApiResponse::ok(MobileMoneyWebhookResponse {
            accepted: true,
            confirmed,
            external_ref: ext_ref,
            result_code: if ok_status { 0 } else { -1 },
        })),
    )
        .into_response()
}

/// Builds an Axum router with enforced HMAC-SHA256 signing, RBAC, and optional rate limiting.
pub fn create_protected_router(
    state: Arc<AppState>,
    auth: Arc<AuthRegistry>,
    limiter: Option<Arc<RateLimiter>>,
) -> Router {
    let sec = SecurityMiddlewareState {
        auth,
        limiter,
        metrics: state.metrics.clone(),
    };
    create_router(state).layer(middleware::from_fn_with_state(
        sec,
        auth_rate_limit_middleware,
    ))
}
