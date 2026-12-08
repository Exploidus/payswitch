use std::sync::Arc;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use chrono::Utc;
use payswitch::adapters::transport::BitcoindRpcClient;
use payswitch::auth::{ApiRole, AuthRegistry, RateLimiter};
use payswitch::ha::{ReplicaLedger, ReplicationFeed};
use payswitch::server::create_protected_router;
use payswitch::wal::boot_ledger_from_wal;
use payswitch::worker::{SettlementJob, SettlementQueue};
use payswitch::{
    AccountType, Amount, AppState, ComplianceEngine, CompliancePolicy, Currency, Ledger,
    TransferStatus, WalRecord,
};
use serde_json::json;
use tower::ServiceExt;

#[tokio::test]
async fn test_protected_router_auth_rbac_and_rate_limit() {
    let ledger = Arc::new(Ledger::new());
    let state = Arc::new(AppState::new(
        ledger,
        Arc::new(ComplianceEngine::new(CompliancePolicy::default())),
    ));

    let auth = Arc::new(AuthRegistry::new(300));
    auth.register_key("aud-1", b"aud-secret".as_slice(), ApiRole::Auditor);
    auth.register_key("op-1", b"op-secret".as_slice(), ApiRole::Operator);
    let limiter = Arc::new(RateLimiter::new(2, 60));

    let app = create_protected_router(state, auth, Some(limiter));

    let payload = serde_json::to_vec(&json!({ "account_type": "Asset", "currency": "USD" })).unwrap();
    let ts = Utc::now().timestamp();

    // 1. Missing headers -> 401
    let r1 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/accounts")
                .header("content-type", "application/json")
                .body(Body::from(payload.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::UNAUTHORIZED);

    // 2. Auditor trying POST -> 403
    let aud_sig = AuthRegistry::sign_payload(b"aud-secret", ts, "POST", "/api/v1/accounts", &payload);
    let r2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/accounts")
                .header("content-type", "application/json")
                .header("X-PaySwitch-Key-Id", "aud-1")
                .header("X-PaySwitch-Timestamp", ts.to_string())
                .header("X-PaySwitch-Signature", aud_sig)
                .body(Body::from(payload.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::FORBIDDEN);

    // 3. Operator POST (within rate limit 2/min) -> 201, 201, then 429
    let op_sig = AuthRegistry::sign_payload(b"op-secret", ts, "POST", "/api/v1/accounts", &payload);
    for expected in [StatusCode::CREATED, StatusCode::CREATED, StatusCode::TOO_MANY_REQUESTS] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/accounts")
                    .header("content-type", "application/json")
                    .header("X-PaySwitch-Key-Id", "op-1")
                    .header("X-PaySwitch-Timestamp", ts.to_string())
                    .header("X-PaySwitch-Signature", op_sig.clone())
                    .body(Body::from(payload.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), expected);
    }
}

#[test]
fn test_boot_ledger_from_wal_with_snapshot_and_delta() {
    let wal_path = std::env::temp_dir().join(format!("payswitch_boot_{}.wal", uuid::Uuid::new_v4()));
    let key = b"boot-snap-secret";

    let (l1, w1) = boot_ledger_from_wal(&wal_path, key).unwrap();
    let vault = l1.create_account(AccountType::Asset, Currency::USD);
    let user = l1.create_account(AccountType::Liability, Currency::USD);
    l1.credit_inbound_settlement(vault, Amount(50_000), Currency::USD).unwrap();
    l1.credit_inbound_settlement(user, Amount(50_000), Currency::USD).unwrap();
    let snap_path = w1
        .write_signed_snapshot(l1.export_accounts(), l1.audit_chain_tip(), key)
        .unwrap();
    w1.compact().unwrap();

    // Append post-snapshot delta transfer to compacted WAL
    let merchant = l1.create_account(AccountType::Liability, Currency::USD);
    w1.append(&WalRecord::CreateAccount {
        id: merchant,
        account_type: AccountType::Liability,
        currency: Currency::USD,
    })
    .unwrap();
    let tr = l1.execute_transfer(user, merchant, Amount(15_000), Currency::USD).unwrap();
    w1.append(&WalRecord::Transfer(tr)).unwrap();
    drop(w1);

    let (l2, _w2) = boot_ledger_from_wal(&wal_path, key).unwrap();
    assert!(l2.verify_ledger_invariants());
    assert_eq!(l2.get_account(merchant).unwrap().settled_balance, Amount(15_000));
    assert_eq!(l2.audit_chain_tip(), l1.audit_chain_tip());

    let _ = std::fs::remove_file(&wal_path);
    let _ = std::fs::remove_file(&snap_path);
}

#[tokio::test]
async fn test_background_settlement_worker_commit_and_dead_letter() {
    use axum::{extract::Json as AxumJson, routing::post, Router};
    use tokio::net::TcpListener;

    let mock_router = Router::new().route(
        "/btc",
        post(|AxumJson(body): AxumJson<serde_json::Value>| async move {
            let txid = body["params"][0].as_str().unwrap_or("");
            let confs = if txid == "confirmed-tx" { 6 } else { 0 };
            AxumJson(json!({
                "jsonrpc": "2.0",
                "id": body["id"],
                "result": { "confirmations": confs },
                "error": null
            }))
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, mock_router).await.unwrap();
    });

    let ledger = Ledger::new();
    let vault = ledger.create_account(AccountType::Asset, Currency::BTC);
    let user = ledger.create_account(AccountType::Liability, Currency::BTC);
    let escrow = ledger.create_account(AccountType::Liability, Currency::BTC);
    ledger.credit_inbound_settlement(vault, Amount(100_000), Currency::BTC).unwrap();
    ledger.credit_inbound_settlement(user, Amount(100_000), Currency::BTC).unwrap();

    let h_ok = ledger.reserve_hold(user, escrow, Amount(20_000), Currency::BTC).unwrap();
    let h_fail = ledger.reserve_hold(user, escrow, Amount(10_000), Currency::BTC).unwrap();

    let queue = SettlementQueue::new();
    queue.enqueue(SettlementJob::BtcHoldConfirmation {
        hold_transfer_id: h_ok.id,
        txid: "confirmed-tx".into(),
        required_confirmations: 3,
        attempts: 0,
        max_attempts: 2,
    });
    queue.enqueue(SettlementJob::BtcHoldConfirmation {
        hold_transfer_id: h_fail.id,
        txid: "stuck-tx".into(),
        required_confirmations: 3,
        attempts: 0,
        max_attempts: 1,
    });

    let btc_client = BitcoindRpcClient::new(format!("http://{}/btc", addr), None, None);
    let committed = queue.process_tick(&ledger, Some(&btc_client), None).await.unwrap();
    assert_eq!(committed, 1);
    assert_eq!(queue.dead_letter_len(), 1);
    assert_eq!(ledger.get_transfer(h_ok.id).unwrap().status, TransferStatus::Committed);
    assert_eq!(ledger.get_transfer(h_fail.id).unwrap().status, TransferStatus::Voided);
    assert!(ledger.verify_ledger_invariants());
}

#[test]
fn test_primary_replica_ha_wal_sync() {
    let primary = Ledger::new();
    let feed = ReplicationFeed::new();
    let replica = ReplicaLedger::new();

    let v = primary.create_account(AccountType::Asset, Currency::USD);
    feed.publish(WalRecord::CreateAccount {
        id: v,
        account_type: AccountType::Asset,
        currency: Currency::USD,
    });
    let a = primary.create_account(AccountType::Liability, Currency::USD);
    feed.publish(WalRecord::CreateAccount {
        id: a,
        account_type: AccountType::Liability,
        currency: Currency::USD,
    });
    let b = primary.create_account(AccountType::Liability, Currency::USD);
    feed.publish(WalRecord::CreateAccount {
        id: b,
        account_type: AccountType::Liability,
        currency: Currency::USD,
    });

    primary.credit_inbound_settlement(v, Amount(10_000), Currency::USD).unwrap();
    feed.publish(WalRecord::CreditInbound {
        account_id: v,
        amount: Amount(10_000),
        currency: Currency::USD,
    });
    primary.credit_inbound_settlement(a, Amount(10_000), Currency::USD).unwrap();
    feed.publish(WalRecord::CreditInbound {
        account_id: a,
        amount: Amount(10_000),
        currency: Currency::USD,
    });
    let tr = primary.execute_transfer(a, b, Amount(3_000), Currency::USD).unwrap();
    feed.publish(WalRecord::Transfer(tr));

    let synced = replica.sync_from_feed(&feed);
    assert_eq!(synced, 6);
    assert_eq!(replica.last_seq(), 6);
    assert!(replica.ledger.verify_ledger_invariants());
    assert_eq!(replica.ledger.audit_chain_tip(), primary.audit_chain_tip());
}
