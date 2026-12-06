// Copyright (C) 2026 Rahad Bhuiya (Exploidus Labs) <rahadbhuiya2021@gmail.com>
// Licensed under the GNU AGPL-3.0-or-later with Dual Commercial Licensing terms.

use std::sync::Arc;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use payswitch::{create_router, AppState, ComplianceEngine, CompliancePolicy, Ledger};
use tower::ServiceExt;

#[tokio::test]
async fn test_api_health_endpoint() {
    let ledger = Arc::new(Ledger::new());
    let compliance = Arc::new(ComplianceEngine::new(CompliancePolicy::default()));
    let state = Arc::new(AppState {
        ledger,
        wal: None,
        compliance,
    });

    let app = create_router(state);

    let response = app
        .oneshot(
            Request::builder()
                .uri("/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_api_account_provisioning_and_audit_tip() {
    let ledger = Arc::new(Ledger::new());
    let compliance = Arc::new(ComplianceEngine::new(CompliancePolicy::default()));
    let state = Arc::new(AppState {
        ledger,
        wal: None,
        compliance,
    });

    let app = create_router(state);

    // 1. Create account via POST /api/v1/accounts
    let create_payload = serde_json::json!({
        "account_type": "Asset",
        "currency": "USD"
    });

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/accounts")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&create_payload).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::CREATED);

    // 2. Query Merkle audit tip via GET /api/v1/audit/tip
    let tip_response = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/audit/tip")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(tip_response.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_api_btc_payout_and_lightning_pay() {
    use payswitch::{AccountType, Amount, Currency};

    let ledger = Arc::new(Ledger::new());
    let vault = ledger.create_account(AccountType::Asset, Currency::BTC);
    let sender = ledger.create_account(AccountType::Liability, Currency::BTC);
    let escrow = ledger.create_account(AccountType::Liability, Currency::BTC);
    ledger
        .credit_inbound_settlement(vault, Amount(1_000_000), Currency::BTC)
        .unwrap();
    ledger
        .credit_inbound_settlement(sender, Amount(1_000_000), Currency::BTC)
        .unwrap();

    let compliance = Arc::new(ComplianceEngine::new(CompliancePolicy::default()));
    let app = create_router(Arc::new(AppState {
        ledger: ledger.clone(),
        wal: None,
        compliance,
    }));

    // 1. On-chain BTC payout hold
    let btc_payload = serde_json::json!({
        "debit_account_id": sender,
        "settlement_escrow_id": escrow,
        "destination_address": "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
        "amount_sats": 100000,
        "fee_rate_sat_vb": 10,
        "utxos": [
            { "txid": "abc123", "vout": 0, "amount_sats": 500000, "confirmations": 3 }
        ]
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/btc/payout")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&btc_payload).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);

    // 2. Lightning BOLT-11 payment with idempotency key
    let ln_invoice = format!("lnbc2500u1{}", "p".repeat(104));
    let ln_payload = serde_json::json!({
        "debit_account_id": sender,
        "settlement_escrow_id": escrow,
        "invoice": ln_invoice,
        "idempotency_key": "ln-pay-42"
    });
    let ln_resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/lightning/pay")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&ln_payload).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ln_resp.status(), StatusCode::CREATED);
    assert!(ledger.verify_ledger_invariants());
}
