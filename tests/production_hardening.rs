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
use std::sync::Arc;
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

    let payload =
        serde_json::to_vec(&json!({ "account_type": "Asset", "currency": "USD" })).unwrap();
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
    let aud_sig =
        AuthRegistry::sign_payload(b"aud-secret", ts, "POST", "/api/v1/accounts", &payload);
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

    // 3. Operator POST (within rate limit 2/min) -> 201, 201, then 429 (each with distinct timestamp to satisfy replay guard)
    for (idx, expected) in [
        StatusCode::CREATED,
        StatusCode::CREATED,
        StatusCode::TOO_MANY_REQUESTS,
    ]
    .into_iter()
    .enumerate()
    {
        let req_ts = ts + idx as i64;
        let op_sig =
            AuthRegistry::sign_payload(b"op-secret", req_ts, "POST", "/api/v1/accounts", &payload);
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/accounts")
                    .header("content-type", "application/json")
                    .header("X-PaySwitch-Key-Id", "op-1")
                    .header("X-PaySwitch-Timestamp", req_ts.to_string())
                    .header("X-PaySwitch-Signature", op_sig)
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
    let wal_path =
        std::env::temp_dir().join(format!("payswitch_boot_{}.wal", uuid::Uuid::new_v4()));
    let key = b"boot-snap-secret";

    let (l1, w1) = boot_ledger_from_wal(&wal_path, key).unwrap();
    let vault = l1.create_account(AccountType::Asset, Currency::USD);
    let user = l1.create_account(AccountType::Liability, Currency::USD);
    l1.credit_inbound_settlement(vault, Amount(50_000), Currency::USD)
        .unwrap();
    l1.credit_inbound_settlement(user, Amount(50_000), Currency::USD)
        .unwrap();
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
    let tr = l1
        .execute_transfer(user, merchant, Amount(15_000), Currency::USD)
        .unwrap();
    w1.append(&WalRecord::Transfer(tr)).unwrap();
    drop(w1);

    let (l2, _w2) = boot_ledger_from_wal(&wal_path, key).unwrap();
    assert!(l2.verify_ledger_invariants());
    assert_eq!(
        l2.get_account(merchant).unwrap().settled_balance,
        Amount(15_000)
    );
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
            let confs = if txid == "stuck-tx" { 0 } else { 6 };
            let addr = if txid == "wrong-dest-tx" {
                "bc1qattacker"
            } else {
                "bc1qmerchant"
            };
            AxumJson(json!({
                "jsonrpc": "2.0",
                "id": body["id"],
                "result": {
                    "confirmations": confs,
                    "vout": [{ "value": 0.0002, "scriptPubKey": { "address": addr } }]
                },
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
    ledger
        .credit_inbound_settlement(vault, Amount(100_000), Currency::BTC)
        .unwrap();
    ledger
        .credit_inbound_settlement(user, Amount(100_000), Currency::BTC)
        .unwrap();

    let h_ok = ledger
        .reserve_hold(user, escrow, Amount(20_000), Currency::BTC)
        .unwrap();
    let h_fail = ledger
        .reserve_hold(user, escrow, Amount(10_000), Currency::BTC)
        .unwrap();
    let h_wrong = ledger
        .reserve_hold(user, escrow, Amount(5_000), Currency::BTC)
        .unwrap();
    let h_noexp = ledger
        .reserve_hold(user, escrow, Amount(1_000), Currency::BTC)
        .unwrap();

    let queue = SettlementQueue::new();
    queue.enqueue(SettlementJob::BtcHoldConfirmation {
        hold_transfer_id: h_ok.id,
        txid: "confirmed-tx".into(),
        required_confirmations: 3,
        attempts: 0,
        max_attempts: 2,
        expected_address: Some("bc1qmerchant".into()),
        expected_amount_sats: Some(20_000),
    });
    queue.enqueue(SettlementJob::BtcHoldConfirmation {
        hold_transfer_id: h_fail.id,
        txid: "stuck-tx".into(),
        required_confirmations: 3,
        attempts: 0,
        max_attempts: 1,
        expected_address: Some("bc1qmerchant".into()),
        expected_amount_sats: Some(20_000),
    });
    // Confirmed, but pays someone else: must never release the hold.
    queue.enqueue(SettlementJob::BtcHoldConfirmation {
        hold_transfer_id: h_wrong.id,
        txid: "wrong-dest-tx".into(),
        required_confirmations: 3,
        attempts: 0,
        max_attempts: 2,
        expected_address: Some("bc1qmerchant".into()),
        expected_amount_sats: Some(20_000),
    });
    // Confirmed, but the job carries no expectation: fails closed.
    queue.enqueue(SettlementJob::BtcHoldConfirmation {
        hold_transfer_id: h_noexp.id,
        txid: "confirmed-tx".into(),
        required_confirmations: 3,
        attempts: 0,
        max_attempts: 2,
        expected_address: None,
        expected_amount_sats: None,
    });

    let btc_client = BitcoindRpcClient::new(format!("http://{}/btc", addr), None, None);
    let committed = queue
        .process_tick(&ledger, Some(&btc_client), None)
        .await
        .unwrap();
    assert_eq!(committed, 1);
    assert_eq!(queue.dead_letter_len(), 3);
    assert_eq!(
        ledger.get_transfer(h_ok.id).unwrap().status,
        TransferStatus::Committed
    );
    // A mempool/shallow tx exhausting its attempts is dead-lettered, NEVER voided: it may still
    // confirm later, and voiding would hand the user the same coins twice.
    assert_eq!(
        ledger.get_transfer(h_fail.id).unwrap().status,
        TransferStatus::Pending
    );
    assert_eq!(
        ledger.get_transfer(h_wrong.id).unwrap().status,
        TransferStatus::Pending
    );
    assert_eq!(
        ledger.get_transfer(h_noexp.id).unwrap().status,
        TransferStatus::Pending
    );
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

    primary
        .credit_inbound_settlement(v, Amount(10_000), Currency::USD)
        .unwrap();
    feed.publish(WalRecord::CreditInbound {
        account_id: v,
        amount: Amount(10_000),
        currency: Currency::USD,
    });
    primary
        .credit_inbound_settlement(a, Amount(10_000), Currency::USD)
        .unwrap();
    feed.publish(WalRecord::CreditInbound {
        account_id: a,
        amount: Amount(10_000),
        currency: Currency::USD,
    });
    let tr = primary
        .execute_transfer(a, b, Amount(3_000), Currency::USD)
        .unwrap();
    feed.publish(WalRecord::Transfer(tr));

    let synced = replica.sync_from_feed(&feed).unwrap();
    assert_eq!(synced, 6);
    assert_eq!(replica.last_seq(), 6);
    assert!(replica.ledger.verify_ledger_invariants());
    assert_eq!(replica.ledger.audit_chain_tip(), primary.audit_chain_tip());
}

#[test]
fn test_auth_replay_protection_and_i64_min_timestamp() {
    let auth = AuthRegistry::new(300);
    auth.register_key("k1", b"secret-key-123456".as_slice(), ApiRole::Operator);
    let ts = Utc::now().timestamp();
    let body = b"{\"a\":1}";
    let sig =
        AuthRegistry::sign_payload(b"secret-key-123456", ts, "POST", "/api/v1/transfers", body);

    assert!(auth
        .verify_request(
            "k1",
            ts,
            "POST",
            "/api/v1/transfers",
            body,
            &sig,
            ApiRole::Operator
        )
        .is_ok());
    // Replaying the exact same signature inside the window must be rejected
    assert!(auth
        .verify_request(
            "k1",
            ts,
            "POST",
            "/api/v1/transfers",
            body,
            &sig,
            ApiRole::Operator
        )
        .is_err());
    // Extreme i64::MIN timestamp must never panic
    assert!(auth
        .verify_request(
            "k1",
            i64::MIN,
            "POST",
            "/api/v1/transfers",
            body,
            &sig,
            ApiRole::Operator
        )
        .is_err());
}

#[tokio::test]
async fn test_evm_block_depth_and_rpc_error_never_auto_voids() {
    use axum::{extract::Json as AxumJson, routing::post, Router};
    use tokio::net::TcpListener;

    let mock_router = Router::new().route(
        "/evm",
        post(|AxumJson(body): AxumJson<serde_json::Value>| async move {
            let method = body["method"].as_str().unwrap_or("");
            if method == "eth_blockNumber" {
                AxumJson(
                    json!({ "jsonrpc": "2.0", "id": body["id"], "result": "0x64", "error": null }),
                )
            } else {
                let hash = body["params"][0].as_str().unwrap_or("");
                let rcpt_topic = if hash == "0xwrongrcpt" {
                    format!("0x{}{}", "0".repeat(24), "33".repeat(20))
                } else {
                    format!("0x{}{}", "0".repeat(24), "22".repeat(20))
                };
                let logs = json!([{
                    "address": format!("0x{}", "11".repeat(20)),
                    "topics": [
                        "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
                        format!("0x{}", "0".repeat(64)),
                        rcpt_topic
                    ],
                    "data": format!("0x{:064x}", 5000u64)
                }]);
                // The receipt has NO `confirmations` field (as on a real node): depth must come
                // from eth_blockNumber - blockNumber + 1.
                let block = if hash == "0xshallow" { "0x64" } else { "0x60" };
                AxumJson(json!({
                    "jsonrpc": "2.0",
                    "id": body["id"],
                    "result": { "status": "0x1", "blockNumber": block, "logs": logs },
                    "error": null
                }))
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, mock_router).await.unwrap();
    });

    let ledger = Ledger::new();
    let vault = ledger.create_account(AccountType::Asset, Currency::USDC);
    let user = ledger.create_account(AccountType::Liability, Currency::USDC);
    let escrow = ledger.create_account(AccountType::Liability, Currency::USDC);
    ledger
        .credit_inbound_settlement(vault, Amount(10_000), Currency::USDC)
        .unwrap();
    ledger
        .credit_inbound_settlement(user, Amount(10_000), Currency::USDC)
        .unwrap();

    let h_shallow = ledger
        .reserve_hold(user, escrow, Amount(1000), Currency::USDC)
        .unwrap();
    let h_deep = ledger
        .reserve_hold(user, escrow, Amount(2000), Currency::USDC)
        .unwrap();
    let h_rpc_err = ledger
        .reserve_hold(user, escrow, Amount(3000), Currency::USDC)
        .unwrap();
    let h_wrong_rcpt = ledger
        .reserve_hold(user, escrow, Amount(500), Currency::USDC)
        .unwrap();
    let token = format!("0x{}", "11".repeat(20));
    let recipient = format!("0x{}", "22".repeat(20));

    let queue = SettlementQueue::new();
    queue.enqueue(SettlementJob::EvmHoldConfirmation {
        hold_transfer_id: h_shallow.id,
        tx_hash: "0xshallow".into(),
        required_confirmations: 3,
        attempts: 0,
        max_attempts: 1,
        expected_to: Some(token.clone()),
        expected_recipient: Some(recipient.clone()),
        expected_amount: Some(1000),
    });
    queue.enqueue(SettlementJob::EvmHoldConfirmation {
        hold_transfer_id: h_deep.id,
        tx_hash: "0xdeep".into(),
        required_confirmations: 3,
        attempts: 0,
        max_attempts: 1,
        expected_to: Some(token.clone()),
        expected_recipient: Some(recipient.clone()),
        expected_amount: Some(2000),
    });
    // Deep and successful, but the Transfer log pays a different recipient: never commits.
    queue.enqueue(SettlementJob::EvmHoldConfirmation {
        hold_transfer_id: h_wrong_rcpt.id,
        tx_hash: "0xwrongrcpt".into(),
        required_confirmations: 3,
        attempts: 0,
        max_attempts: 1,
        expected_to: Some(token.clone()),
        expected_recipient: Some(recipient.clone()),
        expected_amount: Some(500),
    });
    // RPC failure for BTC (no btc_client) must dead-letter WITHOUT voiding
    queue.enqueue(SettlementJob::BtcHoldConfirmation {
        hold_transfer_id: h_rpc_err.id,
        txid: "any".into(),
        required_confirmations: 3,
        attempts: 0,
        max_attempts: 1,
        expected_address: None,
        expected_amount_sats: None,
    });

    let evm_client =
        payswitch::adapters::transport::EvmJsonRpcClient::new(format!("http://{}/evm", addr));
    let committed = queue
        .process_tick(&ledger, None, Some(&evm_client))
        .await
        .unwrap();
    assert_eq!(committed, 1);
    assert_eq!(queue.dead_letter_len(), 3);
    assert_eq!(
        ledger.get_transfer(h_wrong_rcpt.id).unwrap().status,
        TransferStatus::Pending
    );
    assert_eq!(
        ledger.get_transfer(h_deep.id).unwrap().status,
        TransferStatus::Committed
    );
    assert_eq!(
        ledger.get_transfer(h_shallow.id).unwrap().status,
        TransferStatus::Pending
    );
    assert_eq!(
        ledger.get_transfer(h_rpc_err.id).unwrap().status,
        TransferStatus::Pending
    );
}

#[test]
fn test_full_snapshot_preserves_pending_holds_and_idempotency() {
    let wal_path =
        std::env::temp_dir().join(format!("payswitch_fullsnap_{}.wal", uuid::Uuid::new_v4()));
    let key = b"full-snap-secret-key";

    let (l1, w1) = boot_ledger_from_wal(&wal_path, key).unwrap();
    let vault = l1.create_account(AccountType::Asset, Currency::USD);
    let user = l1.create_account(AccountType::Liability, Currency::USD);
    let merchant = l1.create_account(AccountType::Liability, Currency::USD);
    l1.credit_inbound_settlement(vault, Amount(50_000), Currency::USD)
        .unwrap();
    l1.credit_inbound_settlement(user, Amount(50_000), Currency::USD)
        .unwrap();

    let hold = l1
        .reserve_hold(user, merchant, Amount(10_000), Currency::USD)
        .unwrap();
    l1.execute_transfer_idempotent("idem-1", user, merchant, Amount(5_000), Currency::USD)
        .unwrap();

    let snap_path = w1.write_full_snapshot(l1.export_snapshot(), key).unwrap();
    w1.compact().unwrap();
    drop(w1);

    let (l2, _w2) = boot_ledger_from_wal(&wal_path, key).unwrap();
    assert!(l2.verify_ledger_invariants());
    // Pending hold survived compaction and can be committed!
    let committed = l2.commit_hold(hold.id).unwrap();
    assert_eq!(committed.status, TransferStatus::Committed);
    // Idempotency key survived compaction and rejects different amount!
    assert!(l2
        .execute_transfer_idempotent("idem-1", user, merchant, Amount(9_999), Currency::USD)
        .is_err());

    let _ = std::fs::remove_file(&wal_path);
    let _ = std::fs::remove_file(&snap_path);
}

#[test]
fn test_replica_rejects_invalid_transfer_without_advancing_seq() {
    let feed = ReplicationFeed::new();
    let replica = ReplicaLedger::new();
    let a = uuid::Uuid::new_v4();
    let b = uuid::Uuid::new_v4();
    feed.publish(WalRecord::CreateAccount {
        id: a,
        account_type: AccountType::Liability,
        currency: Currency::USD,
    });
    assert_eq!(replica.sync_from_feed(&feed).unwrap(), 1);
    assert_eq!(replica.last_seq(), 1);

    // Publish an invalid transfer (non-existent credit account & bogus hash)
    feed.publish(WalRecord::Transfer(payswitch::Transfer {
        id: uuid::Uuid::new_v4(),
        debit_account_id: a,
        credit_account_id: b,
        amount: Amount(100),
        currency: Currency::USD,
        status: TransferStatus::Committed,
        timestamp: Utc::now(),
        expires_at: None,
        previous_entry_hash: [0u8; 32],
        entry_hash: [0xAB; 32],
    }));
    assert!(replica.sync_from_feed(&feed).is_err());
    assert_eq!(replica.last_seq(), 1);
}

#[test]
fn test_pacs009_validation_and_xml_escaping() {
    use payswitch::adapters::iso20022::Pacs009InstitutionTransfer;

    let bad = Pacs009InstitutionTransfer {
        message_id: "MSG<1>".into(),
        end_to_end_id: "E2E&1".into(),
        instructing_bic: "BAD".into(),
        instructed_bic: "DBBLBDDH".into(),
        settlement_amount: Amount(5_000_000),
        currency: Currency::BDT,
        settlement_method: "BADMTD".into(),
    };
    assert!(bad.validate().is_err());
    let xml = bad.to_xml();
    assert!(xml.contains("MSG&lt;1&gt;"));
    assert!(xml.contains("E2E&amp;1"));
    assert!(xml.contains(">50000.00<"));
}

#[tokio::test]
async fn test_durable_settlement_queue_survives_restart() {
    let q_path = std::env::temp_dir().join(format!("payswitch_q_{}.json", uuid::Uuid::new_v4()));
    let ledger = Ledger::new();
    let vault = ledger.create_account(AccountType::Asset, Currency::BTC);
    let user = ledger.create_account(AccountType::Liability, Currency::BTC);
    let escrow = ledger.create_account(AccountType::Liability, Currency::BTC);
    ledger
        .credit_inbound_settlement(vault, Amount(10_000), Currency::BTC)
        .unwrap();
    ledger
        .credit_inbound_settlement(user, Amount(10_000), Currency::BTC)
        .unwrap();
    let hold = ledger
        .reserve_hold(user, escrow, Amount(2_000), Currency::BTC)
        .unwrap();

    {
        let q = SettlementQueue::open(&q_path).unwrap();
        q.enqueue(SettlementJob::BtcHoldConfirmation {
            hold_transfer_id: hold.id,
            txid: "tx-restart-1".into(),
            required_confirmations: 3,
            attempts: 0,
            max_attempts: 1,
            expected_address: None,
            expected_amount_sats: None,
        });
        assert_eq!(q.pending_len(), 1);
    }

    // Re-open after simulated restart: pending job is still there; process_tick moves to dead_letters
    {
        let q = SettlementQueue::open(&q_path).unwrap();
        assert_eq!(q.pending_len(), 1);
        let committed = q.process_tick(&ledger, None, None).await.unwrap();
        assert_eq!(committed, 0);
        assert_eq!(q.pending_len(), 0);
        assert_eq!(q.dead_letter_len(), 1);
    }

    // Re-open again: dead_letter survived restart
    {
        let q = SettlementQueue::open(&q_path).unwrap();
        assert_eq!(q.dead_letter_len(), 1);
    }
    let _ = std::fs::remove_file(&q_path);
}

#[tokio::test]
async fn test_live_replication_feed_auto_publishes_and_serves_http() {
    let primary = Arc::new(Ledger::new());
    let state = Arc::new(AppState::new(
        primary.clone(),
        Arc::new(ComplianceEngine::new(CompliancePolicy::default())),
    ));
    let app = payswitch::create_router(state.clone());

    let vault = primary.create_account(AccountType::Asset, Currency::USD);
    let a = primary.create_account(AccountType::Liability, Currency::USD);
    let b = primary.create_account(AccountType::Liability, Currency::USD);
    primary
        .credit_inbound_settlement(vault, Amount(20_000), Currency::USD)
        .unwrap();
    primary
        .credit_inbound_settlement(a, Amount(20_000), Currency::USD)
        .unwrap();
    primary
        .execute_transfer(a, b, Amount(5_000), Currency::USD)
        .unwrap();
    let h = primary
        .reserve_hold(a, b, Amount(1_000), Currency::USD)
        .unwrap();
    primary.commit_hold(h.id).unwrap();

    let replica = ReplicaLedger::new();
    let synced = replica.sync_from_feed(&state.replication_feed).unwrap();
    assert_eq!(synced, 8);
    assert_eq!(replica.ledger.audit_chain_tip(), primary.audit_chain_tip());
    assert!(replica.ledger.verify_ledger_invariants());

    let resp = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/replication/feed?after_seq=5")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["data"].as_array().unwrap().len(), 3);
}
