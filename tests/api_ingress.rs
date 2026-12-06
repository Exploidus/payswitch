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

#[tokio::test]
async fn test_api_universal_rail_endpoints() {
    use axum::body::to_bytes;
    use payswitch::adapters::instant_mfs::{hmac_sha256_hex, InstantRail, InstantWebhookEvent};
    use payswitch::{AccountType, Amount, Currency};

    let ledger = Arc::new(Ledger::new());
    let vault = ledger.create_account(AccountType::Asset, Currency::USDC);
    let sender = ledger.create_account(AccountType::Liability, Currency::USDC);
    let escrow = ledger.create_account(AccountType::Liability, Currency::USDC);
    ledger
        .credit_inbound_settlement(vault, Amount(50_000_000), Currency::USDC)
        .unwrap();
    ledger
        .credit_inbound_settlement(sender, Amount(50_000_000), Currency::USDC)
        .unwrap();

    let compliance = Arc::new(ComplianceEngine::new(CompliancePolicy::default()));
    let app = create_router(Arc::new(AppState {
        ledger: ledger.clone(),
        wal: None,
        compliance,
    }));

    // 1. ISO 8583 pack & unpack
    let pack_payload = serde_json::json!({
        "mti": "0200",
        "fields": { "2": "411111******1111", "4": "000000010000", "49": "840" }
    });
    let pack_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/iso8583/pack")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&pack_payload).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pack_resp.status(), StatusCode::OK);
    let pack_bytes = to_bytes(pack_resp.into_body(), usize::MAX).await.unwrap();
    let pack_json: serde_json::Value = serde_json::from_slice(&pack_bytes).unwrap();
    let frame_hex = pack_json["data"]["frame_hex"].as_str().unwrap();

    let unpack_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/iso8583/unpack")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&serde_json::json!({ "frame_hex": frame_hex })).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unpack_resp.status(), StatusCode::OK);

    // 2. ISO 20022 pacs.008 & camt.053 XML
    let pacs_payload = serde_json::json!({
        "message_id": "MSG-1",
        "creation_date_time": "2026-12-06T00:00:00Z",
        "end_to_end_id": "E2E-1",
        "instructing_bic": "DEUTDEFF",
        "debtor_name": "Alice",
        "debtor_account_iban": "DE89370400440532013000",
        "instructed_amount": 10000,
        "currency": "EUR",
        "creditor_bic": "CITIUS33",
        "creditor_name": "Bob",
        "creditor_account": "US001234",
        "remittance_information": null
    });
    let pacs_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/iso20022/pacs008")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&pacs_payload).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pacs_resp.status(), StatusCode::OK);

    let camt_payload = serde_json::json!({
        "statement_id": "STMT-1",
        "account_iban": "DE89370400440532013000",
        "currency": "EUR",
        "closing_balance": 10000,
        "entries": []
    });
    let camt_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/iso20022/camt053")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&camt_payload).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(camt_resp.status(), StatusCode::OK);

    // 3. MFS HMAC-SHA256 webhook verification
    let secret = "bkash-secret-key";
    let ev = InstantWebhookEvent {
        rail: InstantRail::Bkash,
        external_tx_id: "BK-API-1".into(),
        alias: "01711000000".into(),
        amount_atomic: 250_000,
        currency: Currency::BDT,
        status: "SETTLED".into(),
    };
    let raw_payload = serde_json::to_string(&ev).unwrap();
    let sig = hmac_sha256_hex(secret.as_bytes(), raw_payload.as_bytes());
    let mfs_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/mfs/webhook/verify")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&serde_json::json!({
                        "rail": "Bkash",
                        "secret": secret,
                        "signature_hex": sig,
                        "raw_payload": raw_payload
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(mfs_resp.status(), StatusCode::OK);

    // 4. Stablecoin USDC payout on Base
    let usdc_resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/stablecoin/payout")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&serde_json::json!({
                        "debit_account_id": sender,
                        "settlement_escrow_id": escrow,
                        "chain": "Base",
                        "to_address": "0x742d35Cc6634C0532925a3b844Bc454e4438f44e",
                        "amount_micros": 10_000_000,
                        "idempotency_key": "usdc-base-1"
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(usdc_resp.status(), StatusCode::CREATED);
    assert!(ledger.verify_ledger_invariants());
}
