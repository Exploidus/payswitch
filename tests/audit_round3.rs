//! Regression tests for the third audit round: WAL checkpoints, atomic fee commit,
//! replica gap detection, BEFTN injection, settlement confirmation intake and role-gated replication.

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use chrono::Utc;
use payswitch::adapters::npsb::{BeftnBatch, BeftnEntry};
use payswitch::auth::{ApiRole, AuthRegistry};
use payswitch::ha::{ReplicaLedger, ReplicationFeed};
use payswitch::server::{create_protected_router, BtcPayoutExpectation};
use payswitch::wal::boot_durable_ledger;
use payswitch::worker::SettlementQueue;
use payswitch::{
    create_router, AccountType, Amount, AppState, ComplianceEngine, CompliancePolicy, Currency,
    Ledger, TransferStatus, WalRecord,
};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::Arc;
use tower::ServiceExt;
use uuid::Uuid;

fn tmp_wal(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!("payswitch_r3_{}_{}.wal", tag, Uuid::new_v4()))
}

fn cleanup(wal: &PathBuf) {
    let _ = std::fs::remove_file(wal);
    let _ = std::fs::remove_file(wal.with_extension("snapshot.json"));
    let _ = std::fs::remove_file(wal.with_extension("snapshot.json.tmp"));
    let _ = std::fs::remove_file(wal.with_extension("wal.compact.tmp"));
}

fn new_state() -> AppState {
    AppState::new(
        Arc::new(Ledger::new()),
        Arc::new(ComplianceEngine::new(CompliancePolicy::default())),
    )
}

async fn send(
    app: &axum::Router,
    method: &str,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    let body = match body {
        Some(v) => {
            builder = builder.header("content-type", "application/json");
            Body::from(serde_json::to_vec(&v).unwrap())
        }
        None => Body::empty(),
    };
    let resp = app
        .clone()
        .oneshot(builder.body(body).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, json)
}

// ---------------------------------------------------------------- WAL checkpoint

#[test]
fn checkpoint_then_more_writes_survives_restart_including_pending_hold() {
    let path = tmp_wal("ckpt");
    let key = b"checkpoint-signing-key";

    let (l1, _w1) = boot_durable_ledger(&path, key).unwrap();
    let vault = l1.create_account(AccountType::Asset, Currency::USD);
    let user = l1.create_account(AccountType::Liability, Currency::USD);
    let merchant = l1.create_account(AccountType::Liability, Currency::USD);
    l1.credit_inbound_settlement(vault, Amount(50_000), Currency::USD)
        .unwrap();
    l1.credit_inbound_settlement(user, Amount(50_000), Currency::USD)
        .unwrap();
    let hold = l1
        .reserve_hold(user, merchant, Amount(7_000), Currency::USD)
        .unwrap();

    l1.checkpoint(key).unwrap();
    // Writes after the checkpoint land in the compacted WAL.
    l1.execute_transfer(user, merchant, Amount(1_000), Currency::USD)
        .unwrap();
    drop(l1);

    let (l2, _w2) = boot_durable_ledger(&path, key).unwrap();
    assert!(l2.verify_ledger_invariants());
    assert_eq!(
        l2.get_account(merchant).unwrap().settled_balance,
        Amount(1_000)
    );
    // The pending hold survived the snapshot and can still be settled after the restart.
    assert_eq!(
        l2.get_transfer(hold.id).unwrap().status,
        TransferStatus::Pending
    );
    l2.commit_hold(hold.id).unwrap();
    assert_eq!(
        l2.get_account(merchant).unwrap().settled_balance,
        Amount(8_000)
    );

    // A second checkpoint chains on the first one and still boots.
    l2.checkpoint(key).unwrap();
    let tip = l2.audit_chain_tip();
    drop(l2);
    let (l3, _w3) = boot_durable_ledger(&path, key).unwrap();
    assert_eq!(l3.audit_chain_tip(), tip);
    assert!(l3.verify_ledger_invariants());

    cleanup(&path);
}

#[test]
fn crash_between_snapshot_and_compaction_does_not_double_apply() {
    let path = tmp_wal("crash");
    let key = b"checkpoint-signing-key";

    let (l1, w1) = boot_durable_ledger(&path, key).unwrap();
    let vault = l1.create_account(AccountType::Asset, Currency::USD);
    let user = l1.create_account(AccountType::Liability, Currency::USD);
    l1.credit_inbound_settlement(vault, Amount(10_000), Currency::USD)
        .unwrap();
    l1.credit_inbound_settlement(user, Amount(10_000), Currency::USD)
        .unwrap();

    // Simulate the crash window: the signed snapshot is durable but the WAL was NOT compacted.
    let mut snap = l1.export_snapshot();
    snap.checkpoint_id = Some(Uuid::new_v4());
    snap.previous_checkpoint_id = w1.checkpoint_id();
    w1.write_full_snapshot(snap, key).unwrap();
    let tip = l1.audit_chain_tip();
    drop(l1);
    drop(w1);

    // Replaying the full WAL on top of the snapshot would hit DuplicateAccount / double credits.
    let (l2, _w2) = boot_durable_ledger(&path, key).unwrap();
    assert!(l2.verify_ledger_invariants());
    assert_eq!(
        l2.get_account(user).unwrap().settled_balance,
        Amount(10_000)
    );
    assert_eq!(l2.audit_chain_tip(), tip);
    drop(l2);

    // Boot finished the interrupted compaction, so a further restart is clean too.
    let (l3, _w3) = boot_durable_ledger(&path, key).unwrap();
    assert_eq!(
        l3.get_account(user).unwrap().settled_balance,
        Amount(10_000)
    );

    cleanup(&path);
}

#[test]
fn stale_snapshot_is_refused() {
    let path = tmp_wal("stale");
    let key = b"checkpoint-signing-key";

    let (l1, _w1) = boot_durable_ledger(&path, key).unwrap();
    let vault = l1.create_account(AccountType::Asset, Currency::USD);
    l1.credit_inbound_settlement(vault, Amount(1_000), Currency::USD)
        .unwrap();
    let snap_path = l1.checkpoint(key).unwrap();
    let old_snapshot = std::fs::read(&snap_path).unwrap();

    l1.credit_inbound_settlement(vault, Amount(500), Currency::USD)
        .unwrap();
    l1.checkpoint(key).unwrap();
    drop(l1);

    // Rolling the snapshot back to the first checkpoint must not silently lose the later state.
    std::fs::write(&snap_path, old_snapshot).unwrap();
    assert!(boot_durable_ledger(&path, key).is_err());

    cleanup(&path);
}

#[test]
fn compacted_wal_without_snapshot_is_refused() {
    let path = tmp_wal("nosnap");
    let key = b"checkpoint-signing-key";

    let (l1, _w1) = boot_durable_ledger(&path, key).unwrap();
    let vault = l1.create_account(AccountType::Asset, Currency::USD);
    l1.credit_inbound_settlement(vault, Amount(1_000), Currency::USD)
        .unwrap();
    let snap_path = l1.checkpoint(key).unwrap();
    drop(l1);

    std::fs::remove_file(&snap_path).unwrap();
    assert!(boot_durable_ledger(&path, key).is_err());

    cleanup(&path);
}

// ---------------------------------------------------------------- atomic fee commit

#[test]
fn commit_hold_with_fee_is_one_journal_record_and_replays_exactly() {
    let path = tmp_wal("fee");
    let key = b"checkpoint-signing-key";

    let (l1, w1) = boot_durable_ledger(&path, key).unwrap();
    let nostro = l1.create_account(AccountType::Liability, Currency::USD);
    let merchant = l1.create_account(AccountType::Liability, Currency::USD);
    let fee = l1.create_account(AccountType::Equity, Currency::USD);
    let vault = l1.create_account(AccountType::Asset, Currency::USD);
    l1.credit_inbound_settlement(vault, Amount(10_000), Currency::USD)
        .unwrap();
    l1.credit_inbound_settlement(nostro, Amount(10_000), Currency::USD)
        .unwrap();

    let hold = l1
        .reserve_hold(nostro, merchant, Amount(9_900), Currency::USD)
        .unwrap();
    let before = w1.recover().unwrap().len();
    l1.commit_hold_with_fee(hold.id, nostro, fee, Amount(100), Currency::USD)
        .unwrap();
    // Exactly one new WAL record covers both the commit and the fee leg.
    let records = w1.recover().unwrap();
    assert_eq!(records.len(), before + 1);
    assert!(matches!(
        records.last(),
        Some(WalRecord::CommitHoldWithFee { .. })
    ));

    assert_eq!(
        l1.get_account(merchant).unwrap().settled_balance,
        Amount(9_900)
    );
    assert_eq!(l1.get_account(fee).unwrap().settled_balance, Amount(100));
    assert_eq!(l1.get_account(nostro).unwrap().settled_balance, Amount(0));
    assert!(l1.verify_ledger_invariants());
    let tip = l1.audit_chain_tip();
    drop(l1);
    drop(w1);

    let (l2, _w2) = boot_durable_ledger(&path, key).unwrap();
    assert_eq!(
        l2.get_account(merchant).unwrap().settled_balance,
        Amount(9_900)
    );
    assert_eq!(l2.get_account(fee).unwrap().settled_balance, Amount(100));
    assert_eq!(l2.audit_chain_tip(), tip);
    assert!(l2.verify_ledger_invariants());

    cleanup(&path);
}

#[test]
fn commit_hold_with_fee_fails_cleanly_when_fee_cannot_be_paid() {
    let l = Ledger::new();
    let vault = l.create_account(AccountType::Asset, Currency::USD);
    let nostro = l.create_account(AccountType::Liability, Currency::USD);
    let merchant = l.create_account(AccountType::Liability, Currency::USD);
    let fee = l.create_account(AccountType::Equity, Currency::USD);
    l.credit_inbound_settlement(vault, Amount(1_000), Currency::USD)
        .unwrap();
    l.credit_inbound_settlement(nostro, Amount(1_000), Currency::USD)
        .unwrap();
    let hold = l
        .reserve_hold(nostro, merchant, Amount(1_000), Currency::USD)
        .unwrap();

    // No funds left for the fee: nothing may change, the hold stays pending.
    assert!(l
        .commit_hold_with_fee(hold.id, nostro, fee, Amount(1), Currency::USD)
        .is_err());
    assert_eq!(
        l.get_transfer(hold.id).unwrap().status,
        TransferStatus::Pending
    );
    assert_eq!(l.get_account(merchant).unwrap().settled_balance, Amount(0));
    assert!(l.verify_ledger_invariants());
}

// ---------------------------------------------------------------- replication

#[test]
fn replica_detects_gap_when_feed_evicted_unseen_entries() {
    let feed = ReplicationFeed::new();
    for _ in 0..100_005u32 {
        feed.publish(WalRecord::SetAccountActive {
            id: Uuid::nil(),
            active: true,
        });
    }
    let replica = ReplicaLedger::new();
    // The replica is at seq 0 but the feed already dropped seq 1..=5: it must not skip them.
    assert!(replica.sync_from_feed(&feed).is_err());
    assert_eq!(replica.last_seq(), 0);
    assert!(feed.fetch_since_checked(0, 10).is_err());
    assert_eq!(feed.fetch_since_checked(100_004, 10).unwrap().len(), 1);
}

#[test]
fn replica_progress_is_per_record_so_applied_records_are_never_replayed() {
    let feed = ReplicationFeed::new();
    let replica = ReplicaLedger::new();
    let a = Uuid::new_v4();
    let create = || WalRecord::CreateAccount {
        id: a,
        account_type: AccountType::Asset,
        currency: Currency::USD,
    };
    feed.publish(create());
    feed.publish(create()); // duplicate account: invalid
    assert!(replica.sync_from_feed(&feed).is_err());
    assert_eq!(replica.last_seq(), 1);
    assert!(replica.sync_from_feed(&feed).is_err());
    assert_eq!(replica.last_seq(), 1);
    assert_eq!(replica.ledger.account_count(), 1);
}

#[test]
fn feed_pages_are_limited() {
    let feed = ReplicationFeed::new();
    for _ in 0..10 {
        feed.publish(WalRecord::SetAccountActive {
            id: Uuid::nil(),
            active: true,
        });
    }
    assert_eq!(feed.fetch_since_checked(0, 3).unwrap().len(), 3);
    assert_eq!(feed.fetch_since_checked(8, 3).unwrap().len(), 2);
}

// ---------------------------------------------------------------- BEFTN

fn entry(trace: &str, name: &str) -> BeftnEntry {
    BeftnEntry {
        trace_number: trace.into(),
        receiving_routing: "090270456".into(),
        receiving_account: "1234567890".into(),
        receiver_name: name.into(),
        amount_paisa: 125_000,
    }
}

#[test]
fn beftn_rejects_delimiter_and_control_character_injection() {
    let mut batch = BeftnBatch::new("BFT-001", "010260123").unwrap();
    assert!(batch.add_entry(entry("T1", "Mallory|99999999")).is_err());
    assert!(batch
        .add_entry(entry("T1", "Mallory\nENT|x|y|z|w|1.00"))
        .is_err());
    assert!(batch.add_entry(entry("T|1", "Alice")).is_err());
    assert!(batch.add_entry(entry("T1", "")).is_err());
    assert!(BeftnBatch::new("BAD|ID", "010260123").is_err());
    batch.add_entry(entry("T1", "Alice Rahman")).unwrap();
    // Duplicate trace numbers are rejected.
    assert!(batch.add_entry(entry("T1", "Bob")).is_err());
    assert!(batch.to_clearing_payload().is_ok());
}

#[test]
fn beftn_payload_revalidates_a_batch_built_around_the_constructor() {
    // Fields are public and the type is Deserialize, so validation must also run at render time.
    let forged: BeftnBatch = serde_json::from_value(json!({
        "batch_id": "BFT-002",
        "originating_routing": "010260123",
        "entries": [{
            "trace_number": "T1",
            "receiving_routing": "090270456",
            "receiving_account": "1234567890",
            "receiver_name": "Eve|ENT|T2|090270456|999|Eve|1.00",
            "amount_paisa": 100
        }]
    }))
    .unwrap();
    assert!(forged.to_clearing_payload().is_err());
}

// ---------------------------------------------------------------- server wiring

#[tokio::test]
async fn btc_confirmation_intake_uses_server_side_expectations_and_is_durable() {
    let queue_path = std::env::temp_dir().join(format!("payswitch_r3_q_{}.json", Uuid::new_v4()));
    let queue = Arc::new(SettlementQueue::open(&queue_path).unwrap());
    let state = Arc::new(new_state().with_settlement_queue(queue.clone()));
    let hold = Uuid::new_v4();
    state.btc_payout_expectations.lock().insert(
        hold,
        BtcPayoutExpectation {
            address: "bc1qmerchant".into(),
            amount_sats: 20_000,
            required_confirmations: 3,
        },
    );
    let app = create_router(state.clone());
    let txid = "ab".repeat(32);

    // Bad txid and unknown hold are rejected.
    let (st, _) = send(
        &app,
        "POST",
        "/api/v1/settlements/btc/confirm",
        Some(json!({
            "hold_transfer_id": hold, "txid": "not-a-txid"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, _) = send(
        &app,
        "POST",
        "/api/v1/settlements/btc/confirm",
        Some(json!({
            "hold_transfer_id": Uuid::new_v4(), "txid": txid
        })),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    let (st, _) = send(
        &app,
        "POST",
        "/api/v1/settlements/btc/confirm",
        Some(json!({
            "hold_transfer_id": hold, "txid": txid
        })),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED);
    assert_eq!(queue.pending_len(), 1);
    assert!(state.btc_payout_expectations.lock().is_empty());
    // The job is on disk: a restarted node recovers it.
    drop(queue);
    let recovered = SettlementQueue::open(&queue_path).unwrap();
    assert_eq!(recovered.pending_len(), 1);

    // The same hold cannot be confirmed twice.
    let (st, _) = send(
        &app,
        "POST",
        "/api/v1/settlements/btc/confirm",
        Some(json!({
            "hold_transfer_id": hold, "txid": txid
        })),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    let _ = std::fs::remove_file(&queue_path);
}

#[tokio::test]
async fn btc_confirmation_without_a_queue_is_unavailable() {
    let app = create_router(Arc::new(new_state()));
    let (st, _) = send(
        &app,
        "POST",
        "/api/v1/settlements/btc/confirm",
        Some(json!({
            "hold_transfer_id": Uuid::new_v4(), "txid": "ab".repeat(32)
        })),
    )
    .await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn fx_capture_cannot_redirect_the_platform_fee() {
    let ledger = Arc::new(Ledger::new());
    let vault = ledger.create_account(AccountType::Asset, Currency::USD);
    let nostro = ledger.create_account(AccountType::Liability, Currency::USD);
    let merchant = ledger.create_account(AccountType::Liability, Currency::USD);
    let fee_acc = ledger.create_account(AccountType::Equity, Currency::USD);
    let attacker = ledger.create_account(AccountType::Equity, Currency::USD);
    ledger
        .credit_inbound_settlement(vault, Amount(100_000), Currency::USD)
        .unwrap();
    ledger
        .credit_inbound_settlement(nostro, Amount(100_000), Currency::USD)
        .unwrap();

    let state = Arc::new(
        AppState::new(
            ledger.clone(),
            Arc::new(ComplianceEngine::new(CompliancePolicy::default())),
        )
        .with_platform_fee_account(fee_acc),
    );
    let app = create_router(state);

    let (st, body) = send(
        &app,
        "POST",
        "/api/v1/settlements/cross-border/reserve",
        Some(json!({
            "inbound_nostro_id": nostro,
            "merchant_account_id": merchant,
            "inbound_amount": 10_000,
            "source_currency": "USD",
            "target_currency": "BDT",
            "rate_numerator": 12000,
            "rate_denominator": 100,
            "fee_bps": 100
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{body}");
    let hold = body["data"]["hold_transfer_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Asking for another fee destination is refused and nothing moves.
    let (st, _) = send(
        &app,
        "POST",
        "/api/v1/settlements/cross-border/capture",
        Some(json!({
            "hold_transfer_id": hold, "platform_fee_id": attacker
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(
        ledger.get_account(attacker).unwrap().settled_balance,
        Amount(0)
    );

    // Omitting it uses the configured account.
    let (st, body) = send(
        &app,
        "POST",
        "/api/v1/settlements/cross-border/capture",
        Some(json!({
            "hold_transfer_id": hold
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert!(ledger.get_account(fee_acc).unwrap().settled_balance.0 > 0);
    assert_eq!(
        ledger.get_account(attacker).unwrap().settled_balance,
        Amount(0)
    );
    assert!(ledger.verify_ledger_invariants());
}

#[tokio::test]
async fn replication_feed_requires_admin_role_and_is_paged() {
    let state = Arc::new(new_state());
    for _ in 0..5 {
        state
            .ledger
            .create_account(AccountType::Asset, Currency::USD);
    }
    let auth = Arc::new(AuthRegistry::new(300));
    auth.register_key("aud", b"auditor-secret-key".as_slice(), ApiRole::Auditor);
    auth.register_key("adm", b"admin-secret-key-1".as_slice(), ApiRole::Admin);
    let app = create_protected_router(state, auth, None);

    let ts = Utc::now().timestamp();
    let path = "/api/v1/replication/feed";
    let get = |key: &str, secret: &[u8], uri: &str| {
        let sig = AuthRegistry::sign_payload(secret, ts, "GET", path, b"");
        Request::builder()
            .method("GET")
            .uri(uri)
            .header("X-PaySwitch-Key-Id", key)
            .header("X-PaySwitch-Timestamp", ts.to_string())
            .header("X-PaySwitch-Signature", sig)
            .body(Body::empty())
            .unwrap()
    };

    // An Auditor can read the reconciliation report, but not the raw WAL stream.
    let resp = app
        .clone()
        .oneshot(get(
            "aud",
            b"auditor-secret-key",
            "/api/v1/replication/feed",
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    let resp = app
        .clone()
        .oneshot(get(
            "adm",
            b"admin-secret-key-1",
            "/api/v1/replication/feed?limit=2",
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let json: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(json["data"].as_array().unwrap().len(), 2);
}

// ---------------------------------------------------------------- round 4

#[tokio::test]
async fn one_transaction_can_only_settle_one_hold() {
    let queue_path = std::env::temp_dir().join(format!("payswitch_r4_q_{}.json", Uuid::new_v4()));
    let queue = Arc::new(SettlementQueue::open(&queue_path).unwrap());
    let state = Arc::new(new_state().with_settlement_queue(queue.clone()));
    let (hold_a, hold_b) = (Uuid::new_v4(), Uuid::new_v4());
    for hold in [hold_a, hold_b] {
        state.btc_payout_expectations.lock().insert(
            hold,
            BtcPayoutExpectation {
                address: "bc1qmerchant".into(),
                amount_sats: 20_000,
                required_confirmations: 3,
            },
        );
    }
    let app = create_router(state);
    let txid = "cd".repeat(32);

    let (st, _) = send(
        &app,
        "POST",
        "/api/v1/settlements/btc/confirm",
        Some(json!({
            "hold_transfer_id": hold_a, "txid": txid
        })),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED);
    // The very same payment (any letter case) cannot be presented as proof for a second hold.
    let (st, _) = send(
        &app,
        "POST",
        "/api/v1/settlements/btc/confirm",
        Some(json!({
            "hold_transfer_id": hold_b, "txid": txid.to_ascii_uppercase()
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(queue.pending_len(), 1);

    let _ = std::fs::remove_file(&queue_path);
}

#[test]
fn replay_cache_covers_the_whole_acceptance_window_of_a_future_dated_request() {
    // A request dated `now + skew` stays acceptable until `now + 2 * skew`; its signature must
    // be remembered for that long, not only for `skew` seconds after arrival.
    let auth = AuthRegistry::new(2);
    auth.register_key("op", b"operator-secret-key".as_slice(), ApiRole::Operator);
    let ts = Utc::now().timestamp() + 2;
    let sig = AuthRegistry::sign_payload(
        b"operator-secret-key",
        ts,
        "POST",
        "/api/v1/accounts",
        b"{}",
    );
    let call = || {
        auth.verify_request(
            "op",
            ts,
            "POST",
            "/api/v1/accounts",
            b"{}",
            &sig,
            ApiRole::Operator,
        )
    };
    assert!(call().is_ok());
    assert!(call().is_err());
    std::thread::sleep(std::time::Duration::from_millis(3100));
    // Timestamp is still inside the window (now - ts <= skew) but the signature was already used.
    assert!(call().is_err());
}

#[tokio::test]
async fn operator_cannot_mint_funds_or_manually_settle_holds() {
    let state = Arc::new(new_state());
    let auth = Arc::new(AuthRegistry::new(300));
    auth.register_key("op", b"operator-secret-key".as_slice(), ApiRole::Operator);
    auth.register_key("adm", b"admin-secret-key-1".as_slice(), ApiRole::Admin);
    let app = create_protected_router(state, auth, None);

    let ts = Utc::now().timestamp();
    let id = Uuid::new_v4();
    let post = |key: &str, secret: &[u8], path: &str| {
        let body = b"{}".to_vec();
        let sig = AuthRegistry::sign_payload(secret, ts, "POST", path, &body);
        Request::builder()
            .method("POST")
            .uri(path)
            .header("content-type", "application/json")
            .header("X-PaySwitch-Key-Id", key)
            .header("X-PaySwitch-Timestamp", ts.to_string())
            .header("X-PaySwitch-Signature", sig)
            .body(Body::from(body))
            .unwrap()
    };
    for path in [
        format!("/api/v1/accounts/{id}/credit"),
        format!("/api/v1/holds/{id}/commit"),
        format!("/api/v1/holds/{id}/void"),
    ] {
        let resp = app
            .clone()
            .oneshot(post("op", b"operator-secret-key", &path))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{path}");
        // Admin passes authorization (the request then fails on its own merits, not with 401/403).
        let resp = app
            .clone()
            .oneshot(post("adm", b"admin-secret-key-1", &path))
            .await
            .unwrap();
        assert_ne!(resp.status(), StatusCode::FORBIDDEN, "{path}");
        assert_ne!(resp.status(), StatusCode::UNAUTHORIZED, "{path}");
    }
}
