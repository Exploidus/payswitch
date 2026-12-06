// Copyright (C) 2026 Rahad Bhuiya (Exploidus Labs) <rahadbhuiya2021@gmail.com>
// Licensed under the GNU AGPL-3.0-or-later with Dual Commercial Licensing terms.

use std::collections::BTreeMap;
use std::sync::Arc;
use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::adapters::bitcoin::{
    BitcoinOnChainAdapter, BtcNetwork, BtcUtxo, LightningAdapter, RailAdapter, SelectedBtcPlan,
};
use crate::adapters::instant_mfs::{InstantMfsAdapter, InstantRail, InstantWebhookEvent};
use crate::adapters::iso20022::{Camt053BankStatement, Pacs008CreditTransfer};
use crate::adapters::iso8583::Iso8583Message;
use crate::adapters::stablecoin::{
    validate_evm_address, validate_solana_address, StablecoinAdapter, StablecoinChain,
};
use crate::compliance::ComplianceEngine;
use crate::currency::Currency;
use crate::ledger::{AccountType, Amount, Ledger, Transfer};
use crate::router::{CrossBorderRoute, PaymentRouter};
use crate::wal::{WalRecord, WriteAheadLog};

/// Shared state container for all API routes.
pub struct AppState {
    pub ledger: Arc<Ledger>,
    pub wal: Option<Arc<WriteAheadLog>>,
    pub compliance: Arc<ComplianceEngine>,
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
}

#[derive(Deserialize)]
pub struct TransferRequest {
    pub debit_account_id: Uuid,
    pub credit_account_id: Uuid,
    pub amount: Amount,
    pub currency: Currency,
    pub counterparty_name: Option<String>,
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
    pub utxos: Vec<BtcUtxo>,
}

#[derive(Serialize)]
pub struct BtcPayoutResponse {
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
    Router::new()
        .route("/health", get(health_handler))
        .route("/api/v1/accounts", post(create_account_handler))
        .route("/api/v1/accounts/:id", get(get_account_handler))
        .route("/api/v1/accounts/:id/credit", post(credit_inbound_handler))
        .route("/api/v1/transfers", post(execute_transfer_handler))
        .route("/api/v1/settlements/cross-border", post(cross_border_handler))
        .route("/api/v1/btc/payout", post(btc_payout_handler))
        .route("/api/v1/lightning/pay", post(lightning_pay_handler))
        .route("/api/v1/iso8583/pack", post(iso8583_pack_handler))
        .route("/api/v1/iso8583/unpack", post(iso8583_unpack_handler))
        .route("/api/v1/iso20022/pacs008", post(iso20022_pacs008_handler))
        .route("/api/v1/iso20022/camt053", post(iso20022_camt053_handler))
        .route("/api/v1/mfs/webhook/verify", post(mfs_webhook_verify_handler))
        .route("/api/v1/stablecoin/payout", post(stablecoin_payout_handler))
        .route("/api/v1/audit/tip", get(get_audit_tip_handler))
        .with_state(state)
}

async fn health_handler() -> impl IntoResponse {
    Json(ApiResponse::ok(HealthStatus {
        status: "OPERATIONAL",
        version: "0.1.0",
        timestamp: chrono::Utc::now(),
    }))
}

async fn create_account_handler(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreateAccountRequest>,
) -> impl IntoResponse {
    let id = state.ledger.create_account(req.account_type, req.currency);

    if let Some(ref wal) = state.wal {
        let _ = wal.append(&WalRecord::CreateAccount {
            id,
            account_type: req.account_type,
            currency: req.currency,
        });
    }

    (StatusCode::CREATED, Json(ApiResponse::ok(id)))
}

async fn get_account_handler(
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> impl IntoResponse {
    match state.ledger.get_account(id) {
        Ok(account) => (StatusCode::OK, Json(ApiResponse::ok(account))),
        Err(e) => (StatusCode::NOT_FOUND, Json(ApiResponse::err(e.to_string()))),
    }
}

async fn credit_inbound_handler(
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
    Json(req): Json<InboundCreditRequest>,
) -> impl IntoResponse {
    match state.ledger.credit_inbound_settlement(id, req.amount, req.currency) {
        Ok(_) => {
            if let Some(ref wal) = state.wal {
                let _ = wal.append(&WalRecord::CreditInbound {
                    account_id: id,
                    amount: req.amount,
                    currency: req.currency,
                });
            }
            (StatusCode::OK, Json(ApiResponse::ok("Funds credited to Nostro reserve")))
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(ApiResponse::err(e.to_string()))),
    }
}

async fn execute_transfer_handler(
    State(state): State<Arc<AppState>>,
    Json(req): Json<TransferRequest>,
) -> impl IntoResponse {
    // Compliance screening check
    let counterparty = req.counterparty_name.as_deref().unwrap_or("Standard Counterparty");
    if let Err(e) = state.compliance.screen_transaction(req.debit_account_id, req.amount, counterparty) {
        return (StatusCode::FORBIDDEN, Json(ApiResponse::err(e.to_string())));
    }

    match state.ledger.execute_transfer(
        req.debit_account_id,
        req.credit_account_id,
        req.amount,
        req.currency,
    ) {
        Ok(transfer) => {
            if let Some(ref wal) = state.wal {
                let _ = wal.append(&WalRecord::Transfer(transfer.clone()));
            }
            (StatusCode::OK, Json(ApiResponse::ok(transfer)))
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(ApiResponse::err(e.to_string()))),
    }
}

async fn cross_border_handler(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CrossBorderSettlementRequest>,
) -> impl IntoResponse {
    // Compliance screening check
    let counterparty = req.counterparty_name.as_deref().unwrap_or("Cross Border Merchant");
    if let Err(e) = state.compliance.screen_transaction(req.inbound_nostro_id, req.inbound_amount, counterparty) {
        return (StatusCode::FORBIDDEN, Json(ApiResponse::err(e.to_string())));
    }

    let route = CrossBorderRoute::new(
        req.source_currency,
        req.target_currency,
        req.rate_numerator,
        req.rate_denominator,
        req.fee_bps,
    );

    let router = PaymentRouter::new(&state.ledger);
    match router.route_cross_border_settlement(
        req.inbound_nostro_id,
        req.platform_fee_id,
        req.merchant_account_id,
        req.inbound_amount,
        &route,
    ) {
        Ok((transfer, target_amount)) => {
            if let Some(ref wal) = state.wal {
                let _ = wal.append(&WalRecord::Transfer(transfer.clone()));
            }
            (
                StatusCode::OK,
                Json(ApiResponse::ok(CrossBorderSettlementResponse {
                    transfer,
                    target_currency_amount: target_amount,
                })),
            )
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(ApiResponse::err(e.to_string()))),
    }
}

async fn get_audit_tip_handler(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let tip = state.ledger.audit_chain_tip();
    Json(ApiResponse::ok(format!("{:x?}", tip)))
}

async fn btc_payout_handler(
    State(state): State<Arc<AppState>>,
    Json(req): Json<BtcPayoutRequest>,
) -> impl IntoResponse {
    let adapter = BitcoinOnChainAdapter::new(BtcNetwork::Mainnet, 3);
    let plan = match adapter.prepare_payout(
        &req.destination_address,
        &req.utxos,
        req.amount_sats,
        req.fee_rate_sat_vb,
    ) {
        Ok(p) => p,
        Err(e) => return (StatusCode::BAD_REQUEST, Json(ApiResponse::err(e.to_string()))),
    };

    let total_hold = Amount((plan.target_sats + plan.fee_sats) as u128);
    match state.ledger.reserve_hold(
        req.debit_account_id,
        req.settlement_escrow_id,
        total_hold,
        Currency::BTC,
    ) {
        Ok(transfer) => (
            StatusCode::CREATED,
            Json(ApiResponse::ok(BtcPayoutResponse {
                transfer,
                plan,
                rail: adapter.rail_name(),
            })),
        ),
        Err(e) => (StatusCode::BAD_REQUEST, Json(ApiResponse::err(e.to_string()))),
    }
}

async fn lightning_pay_handler(
    State(state): State<Arc<AppState>>,
    Json(req): Json<LightningPayRequest>,
) -> impl IntoResponse {
    let adapter = LightningAdapter::new(BtcNetwork::Mainnet);
    let amount_sats = match adapter.parse_and_validate_invoice(&req.invoice) {
        Ok(s) => s,
        Err(e) => return (StatusCode::BAD_REQUEST, Json(ApiResponse::err(e.to_string()))),
    };

    let res = if let Some(ref key) = req.idempotency_key {
        state.ledger.execute_transfer_idempotent(
            key,
            req.debit_account_id,
            req.settlement_escrow_id,
            Amount(amount_sats as u128),
            Currency::BTC,
        )
    } else {
        state.ledger.execute_transfer(
            req.debit_account_id,
            req.settlement_escrow_id,
            Amount(amount_sats as u128),
            Currency::BTC,
        )
    };

    match res {
        Ok(transfer) => {
            if let Some(ref wal) = state.wal {
                let _ = wal.append(&WalRecord::Transfer(transfer.clone()));
            }
            (
                StatusCode::CREATED,
                Json(ApiResponse::ok(LightningPayResponse {
                    transfer,
                    amount_sats,
                    rail: adapter.rail_name(),
                })),
            )
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(ApiResponse::err(e.to_string()))),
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

#[derive(Deserialize)]
pub struct MfsWebhookVerifyRequest {
    pub rail: InstantRail,
    pub secret: String,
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
}

#[derive(Serialize)]
pub struct StablecoinPayoutResponse {
    pub transfer: Transfer,
    pub rail: &'static str,
    pub to_address: String,
}

async fn iso8583_pack_handler(Json(req): Json<Iso8583PackRequest>) -> impl IntoResponse {
    let mut msg = match Iso8583Message::new(req.mti) {
        Ok(m) => m,
        Err(e) => return (StatusCode::BAD_REQUEST, Json(ApiResponse::err(e.to_string()))),
    };
    for (bit, val) in req.fields {
        if let Err(e) = msg.set_field(bit, val) {
            return (StatusCode::BAD_REQUEST, Json(ApiResponse::err(e.to_string())));
        }
    }
    let bitmap_hex = format!("{:016X}", msg.primary_bitmap());
    let frame_hex: String = msg.pack().iter().map(|b| format!("{:02x}", b)).collect();
    (
        StatusCode::OK,
        Json(ApiResponse::ok(Iso8583PackResponse {
            bitmap_hex,
            frame_hex,
        })),
    )
}

async fn iso8583_unpack_handler(Json(req): Json<Iso8583UnpackRequest>) -> impl IntoResponse {
    let hex_clean = req.frame_hex.trim();
    if hex_clean.len() % 2 != 0 {
        return (
            StatusCode::BAD_REQUEST,
            Json(ApiResponse::err("odd-length hex frame")),
        );
    }
    let mut bytes = Vec::with_capacity(hex_clean.len() / 2);
    for i in (0..hex_clean.len()).step_by(2) {
        match u8::from_str_radix(&hex_clean[i..i + 2], 16) {
            Ok(b) => bytes.push(b),
            Err(_) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(ApiResponse::err("invalid hex character in frame")),
                )
            }
        }
    }
    match Iso8583Message::unpack(&bytes) {
        Ok(msg) => (StatusCode::OK, Json(ApiResponse::ok(msg))),
        Err(e) => (StatusCode::BAD_REQUEST, Json(ApiResponse::err(e.to_string()))),
    }
}

async fn iso20022_pacs008_handler(Json(msg): Json<Pacs008CreditTransfer>) -> impl IntoResponse {
    if let Err(e) = msg.validate() {
        return (StatusCode::BAD_REQUEST, Json(ApiResponse::err(e.to_string())));
    }
    (
        StatusCode::OK,
        Json(ApiResponse::ok(Iso20022XmlResponse { xml: msg.to_xml() })),
    )
}

async fn iso20022_camt053_handler(Json(stmt): Json<Camt053BankStatement>) -> impl IntoResponse {
    (
        StatusCode::OK,
        Json(ApiResponse::ok(Iso20022XmlResponse {
            xml: stmt.to_xml(),
        })),
    )
}

async fn mfs_webhook_verify_handler(
    Json(req): Json<MfsWebhookVerifyRequest>,
) -> impl IntoResponse {
    let adapter = InstantMfsAdapter::new(req.rail, req.secret.into_bytes());
    match adapter.verify_and_parse_webhook(req.raw_payload.as_bytes(), &req.signature_hex) {
        Ok(ev) => (StatusCode::OK, Json(ApiResponse::<InstantWebhookEvent>::ok(ev))),
        Err(e) => (StatusCode::UNAUTHORIZED, Json(ApiResponse::err(e.to_string()))),
    }
}

async fn stablecoin_payout_handler(
    State(state): State<Arc<AppState>>,
    Json(req): Json<StablecoinPayoutRequest>,
) -> impl IntoResponse {
    let addr_ok = match req.chain {
        StablecoinChain::Solana => validate_solana_address(&req.to_address),
        _ => validate_evm_address(&req.to_address),
    };
    if let Err(e) = addr_ok {
        return (StatusCode::BAD_REQUEST, Json(ApiResponse::err(e.to_string())));
    }
    let adapter = StablecoinAdapter::new(req.chain, 12);
    let res = if let Some(ref key) = req.idempotency_key {
        state.ledger.execute_transfer_idempotent(
            key,
            req.debit_account_id,
            req.settlement_escrow_id,
            Amount(req.amount_micros),
            Currency::USDC,
        )
    } else {
        state.ledger.execute_transfer(
            req.debit_account_id,
            req.settlement_escrow_id,
            Amount(req.amount_micros),
            Currency::USDC,
        )
    };
    match res {
        Ok(transfer) => {
            if let Some(ref wal) = state.wal {
                let _ = wal.append(&WalRecord::Transfer(transfer.clone()));
            }
            (
                StatusCode::CREATED,
                Json(ApiResponse::ok(StablecoinPayoutResponse {
                    transfer,
                    rail: adapter.rail_name(),
                    to_address: req.to_address,
                })),
            )
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(ApiResponse::err(e.to_string()))),
    }
}
