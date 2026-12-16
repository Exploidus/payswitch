use axum::body::{to_bytes, Body};
use axum::http::{HeaderMap, HeaderValue, Request, StatusCode};
use chrono::Utc;
use payswitch::adapters::instant_mfs::{InstantMfsAdapter, InstantRail, MfsSandboxSimulator};
use payswitch::adapters::iso20022::Pacs009InstitutionTransfer;
use payswitch::auth::{ApiRole, AuthRegistry};
use payswitch::server::authorize_headers;
use payswitch::wal::WriteAheadLog;
use payswitch::{
    create_router, AccountType, Amount, AppState, ComplianceEngine, CompliancePolicy,
    CrossBorderRoute, Currency, Ledger, PaymentRouter,
};
use std::sync::Arc;
use tower::ServiceExt;

#[test]
fn test_hmac_request_signing_and_rbac() {
    let auth = AuthRegistry::new(300);
    auth.register_key("op-key-1", b"super-secret-op".as_slice(), ApiRole::Operator);
    auth.register_key(
        "aud-key-1",
        b"super-secret-aud".as_slice(),
        ApiRole::Auditor,
    );

    let ts = Utc::now().timestamp();
    let body = br#"{"amount":1000}"#;
    let sig = AuthRegistry::sign_payload(b"super-secret-op", ts, "POST", "/api/v1/transfers", body);

    let mut headers = HeaderMap::new();
    headers.insert("X-PaySwitch-Key-Id", HeaderValue::from_static("op-key-1"));
    headers.insert(
        "X-PaySwitch-Timestamp",
        HeaderValue::from_str(&ts.to_string()).unwrap(),
    );
    headers.insert(
        "X-PaySwitch-Signature",
        HeaderValue::from_str(&sig).unwrap(),
    );

    assert_eq!(
        authorize_headers(
            &auth,
            &headers,
            "POST",
            "/api/v1/transfers",
            body,
            ApiRole::Operator
        ),
        Ok(ApiRole::Operator)
    );
    // Operator cannot access Admin endpoints (fresh signature so RBAC, not replay, triggers 403)
    let ts2 = ts + 1;
    let sig2 =
        AuthRegistry::sign_payload(b"super-secret-op", ts2, "POST", "/api/v1/transfers", body);
    headers.insert(
        "X-PaySwitch-Timestamp",
        HeaderValue::from_str(&ts2.to_string()).unwrap(),
    );
    headers.insert(
        "X-PaySwitch-Signature",
        HeaderValue::from_str(&sig2).unwrap(),
    );
    assert_eq!(
        authorize_headers(
            &auth,
            &headers,
            "POST",
            "/api/v1/transfers",
            body,
            ApiRole::Admin
        ),
        Err(StatusCode::FORBIDDEN)
    );
}

#[test]
fn test_signed_wal_snapshot_and_compaction() {
    let tmp = std::env::temp_dir().join(format!("payswitch_snap_{}.wal", uuid::Uuid::new_v4()));
    let wal = WriteAheadLog::open(&tmp).unwrap();

    let ledger = Ledger::new();
    let vault = ledger.create_account(AccountType::Asset, Currency::USD);
    let a = ledger.create_account(AccountType::Liability, Currency::USD);
    let b = ledger.create_account(AccountType::Liability, Currency::USD);
    ledger
        .credit_inbound_settlement(vault, Amount(5000), Currency::USD)
        .unwrap();
    ledger
        .credit_inbound_settlement(a, Amount(5000), Currency::USD)
        .unwrap();
    let tr = ledger
        .execute_transfer(a, b, Amount(1200), Currency::USD)
        .unwrap();
    wal.append(&payswitch::WalRecord::Transfer(tr)).unwrap();

    let key = b"snapshot-hmac-key";
    let snap_path = wal
        .write_signed_snapshot(ledger.export_accounts(), ledger.audit_chain_tip(), key)
        .unwrap();
    wal.compact().unwrap();

    // Compacted WAL should have 0 records, while signed snapshot restores full state
    assert_eq!(wal.recover().unwrap().len(), 0);
    let loaded = wal.load_signed_snapshot(key).unwrap();
    let restored = Ledger::new();
    restored.restore_snapshot(loaded.accounts, loaded.merkle_tip);
    assert!(restored.verify_ledger_invariants());
    assert_eq!(restored.audit_chain_tip(), ledger.audit_chain_tip());

    let _ = std::fs::remove_file(&tmp);
    let _ = std::fs::remove_file(&snap_path);
}

#[test]
fn test_two_phase_fx_reserve_capture_and_reverse() {
    let ledger = Ledger::new();
    let vault = ledger.create_account(AccountType::Asset, Currency::USD);
    let nostro = ledger.create_account(AccountType::Liability, Currency::USD);
    let merchant = ledger.create_account(AccountType::Liability, Currency::USD);
    let fee_acc = ledger.create_account(AccountType::Equity, Currency::USD);

    ledger
        .credit_inbound_settlement(vault, Amount(100_000), Currency::USD)
        .unwrap();
    ledger
        .credit_inbound_settlement(nostro, Amount(100_000), Currency::USD)
        .unwrap();

    let router = PaymentRouter::new(&ledger);
    let route = CrossBorderRoute::new(Currency::USD, Currency::BDT, 12000, 100, 100); // 1% fee

    // 1. Reserve & Reverse
    let p1 = router
        .reserve_cross_border_settlement(nostro, merchant, Amount(10_000), &route)
        .unwrap();
    let rev = router
        .reverse_cross_border_settlement(p1.hold_transfer_id)
        .unwrap();
    assert_eq!(rev.status, payswitch::TransferStatus::Voided);

    // 2. Reserve & Capture
    let p2 = router
        .reserve_cross_border_settlement(nostro, merchant, Amount(10_000), &route)
        .unwrap();
    let cap = router
        .capture_cross_border_settlement(&p2, Some(fee_acc))
        .unwrap();
    assert_eq!(cap.status, payswitch::TransferStatus::Committed);
    assert!(ledger.verify_ledger_invariants());
}

#[test]
fn test_pacs009_and_mfs_sandbox_simulator() {
    let p9 = Pacs009InstitutionTransfer {
        message_id: "P9-001".into(),
        end_to_end_id: "E2E-P9-1".into(),
        instructing_bic: "SONABDDH".into(),
        instructed_bic: "DBBLBDDH".into(),
        settlement_amount: Amount(5_000_000),
        currency: Currency::BDT,
        settlement_method: "CLRG".into(),
    };
    p9.validate().unwrap();
    let xml = p9.to_xml();
    assert!(xml.contains("<FICdtTrf>"));
    assert!(xml.contains("<SttlmMtd>CLRG</SttlmMtd>"));

    let sim = MfsSandboxSimulator::new(InstantRail::Nagad, b"nagad-sandbox-secret".as_slice());
    let (raw, sig) = sim
        .simulate_payout_webhook("NGD-999", "01811000000", 50_000, Currency::BDT)
        .unwrap();
    let adapter = InstantMfsAdapter::new(InstantRail::Nagad, b"nagad-sandbox-secret".as_slice());
    let ev = adapter.verify_and_parse_webhook(&raw, &sig).unwrap();
    assert_eq!(ev.external_tx_id, "NGD-999");

    let mut batch = payswitch::adapters::npsb::BeftnBatch::new("BFT-001", "010260123").unwrap();
    batch
        .add_entry(payswitch::adapters::npsb::BeftnEntry {
            trace_number: "TRC-1".into(),
            receiving_routing: "090270456".into(),
            receiving_account: "1234567890".into(),
            receiver_name: "Exploidus Merchant".into(),
            amount_paisa: 125_000,
        })
        .unwrap();
    let payload = batch.to_clearing_payload().unwrap();
    assert!(payload.contains("HDR|BEFTN|BFT-001|010260123"));
    assert!(payload.contains("TRL|1|1250.00"));
}

#[tokio::test]
async fn test_prometheus_metrics_and_reconciliation_endpoints() {
    let ledger = Arc::new(Ledger::new());
    let vault = ledger.create_account(AccountType::Asset, Currency::USD);
    let a = ledger.create_account(AccountType::Liability, Currency::USD);
    let b = ledger.create_account(AccountType::Liability, Currency::USD);
    ledger
        .credit_inbound_settlement(vault, Amount(10_000), Currency::USD)
        .unwrap();
    ledger
        .credit_inbound_settlement(a, Amount(10_000), Currency::USD)
        .unwrap();
    ledger
        .execute_transfer(a, b, Amount(2500), Currency::USD)
        .unwrap();

    let app = create_router(Arc::new(AppState::new(
        ledger,
        Arc::new(ComplianceEngine::new(CompliancePolicy::default())),
    )));

    let m_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/metrics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(m_resp.status(), StatusCode::OK);
    let m_body = String::from_utf8(
        to_bytes(m_resp.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(m_body.contains("payswitch_transfers_total 1"));

    let r_resp = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/reconciliation/report")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_resp.status(), StatusCode::OK);
    let r_json: serde_json::Value =
        serde_json::from_slice(&to_bytes(r_resp.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(r_json["data"]["invariants_valid"], true);
    assert_eq!(r_json["data"]["transfer_count"], 1);
}
