// Regression tests for the issues found in the code audit. Each test is named after the failure it
// pins down, so a future regression points straight at the bug.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use payswitch::adapters::bitcoin::{
    parse_bolt11_invoice, select_utxos, validate_btc_address, BtcNetwork, BtcUtxo,
};
use payswitch::adapters::instant_mfs::{
    hmac_sha256_hex, validate_instant_alias, InstantMfsAdapter, InstantRail, InstantWebhookEvent,
};
use payswitch::adapters::iso8583::Iso8583Message;
use payswitch::adapters::stablecoin::{validate_evm_address, validate_solana_address};
use payswitch::{
    create_router, AccountType, Amount, AppState, ComplianceEngine, CompliancePolicy,
    CrossBorderRoute, Currency, Ledger, Pacs008CreditTransfer, PaySwitchError, PaymentRouter,
    ScreeningDecision, WalRecord, WriteAheadLog,
};
use std::io::Write;
use std::sync::Arc;
use std::time::Duration;
use tower::ServiceExt;
use uuid::Uuid;

const USD: Currency = Currency::USD;

fn tmp_wal() -> std::path::PathBuf {
    std::env::temp_dir().join(format!("payswitch_audit_{}.wal", Uuid::new_v4()))
}

fn settled(ledger: &Ledger, id: Uuid) -> u128 {
    ledger.get_account(id).unwrap().settled_balance.0
}

// ---------------------------------------------------------------- WAL

#[test]
fn wal_keeps_appending_after_restart_instead_of_overwriting_the_header() {
    let path = tmp_wal();
    let id = Uuid::new_v4();
    {
        let wal = WriteAheadLog::open(&path).unwrap();
        wal.append(&WalRecord::CreateAccount {
            id,
            account_type: AccountType::Asset,
            currency: USD,
        })
        .unwrap();
    }
    {
        let wal = WriteAheadLog::open(&path).unwrap();
        wal.append(&WalRecord::CreditInbound {
            account_id: id,
            amount: Amount(5),
            currency: USD,
        })
        .unwrap();
    }
    let wal = WriteAheadLog::open(&path).unwrap();
    assert_eq!(wal.recover().unwrap().len(), 2);
    let _ = std::fs::remove_file(path);
}

#[test]
fn wal_discards_torn_tail_and_stays_appendable() {
    let path = tmp_wal();
    let id = Uuid::new_v4();
    let credit = WalRecord::CreditInbound {
        account_id: id,
        amount: Amount(1),
        currency: USD,
    };
    {
        let wal = WriteAheadLog::open(&path).unwrap();
        wal.append(&credit).unwrap();
    }
    // Crash in the middle of an append: a frame header promising 50 bytes, with only 2 present.
    {
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap();
        f.write_all(&[0, 0, 0, 50, 1, 2, 3, 4, b'{', b'"']).unwrap();
    }
    let wal = WriteAheadLog::open(&path).unwrap();
    assert_eq!(wal.recover().unwrap().len(), 1);
    wal.append(&credit).unwrap();
    drop(wal);

    let wal = WriteAheadLog::open(&path).unwrap();
    assert_eq!(wal.recover().unwrap().len(), 2);
    let _ = std::fs::remove_file(path);
}

#[test]
fn wal_rejects_corruption_in_the_middle_of_the_log() {
    let path = tmp_wal();
    let id = Uuid::new_v4();
    {
        let wal = WriteAheadLog::open(&path).unwrap();
        for _ in 0..2 {
            wal.append(&WalRecord::CreditInbound {
                account_id: id,
                amount: Amount(1),
                currency: USD,
            })
            .unwrap();
        }
    }
    let mut bytes = std::fs::read(&path).unwrap();
    bytes[6 + 8] ^= 0xFF; // first payload byte of the first record
    std::fs::write(&path, &bytes).unwrap();

    let wal = WriteAheadLog::open(&path).unwrap();
    assert!(wal.recover().is_err());
    let _ = std::fs::remove_file(path);
}

#[test]
fn replayed_ledger_has_identical_state_and_audit_tip() {
    let path = tmp_wal();
    let ledger = Ledger::new();
    ledger.attach_wal(Arc::new(WriteAheadLog::open(&path).unwrap()));

    let a = ledger.create_account(AccountType::Asset, USD);
    let b = ledger.create_account(AccountType::Liability, USD);
    let c = ledger.create_account(AccountType::Equity, USD);
    ledger
        .credit_inbound_settlement(a, Amount(10_000), USD)
        .unwrap();
    ledger.execute_transfer(a, b, Amount(1_000), USD).unwrap();
    let hold = ledger.reserve_hold(a, b, Amount(500), USD).unwrap();
    ledger.commit_hold(hold.id).unwrap();
    let hold2 = ledger.reserve_hold(a, c, Amount(200), USD).unwrap();
    ledger.void_hold(hold2.id).unwrap();
    ledger
        .execute_batch(a, &[(b, Amount(100)), (c, Amount(50))], USD)
        .unwrap();
    ledger
        .execute_transfer_idempotent("k1", a, c, Amount(10), USD)
        .unwrap();
    let tip = ledger.audit_chain_tip();
    drop(ledger);

    let restored = Ledger::new();
    let wal = WriteAheadLog::open(&path).unwrap();
    for record in wal.recover().unwrap() {
        restored.apply_wal_record(record).unwrap();
    }

    assert_eq!(restored.audit_chain_tip(), tip);
    assert_eq!(settled(&restored, a), 8_340);
    assert_eq!(settled(&restored, b), 1_600);
    assert_eq!(settled(&restored, c), 60);
    assert!(restored.verify_ledger_invariants());

    // The idempotency key survived the restart: a retry must not move money again.
    restored
        .execute_transfer_idempotent("k1", a, c, Amount(10), USD)
        .unwrap();
    assert_eq!(settled(&restored, a), 8_340);
    let _ = std::fs::remove_file(path);
}

// ---------------------------------------------------------------- ledger

#[test]
fn invariants_hold_for_transfers_between_any_account_types() {
    let ledger = Ledger::new();
    let asset = ledger.create_account(AccountType::Asset, USD);
    let liability = ledger.create_account(AccountType::Liability, USD);
    let equity = ledger.create_account(AccountType::Equity, USD);
    ledger
        .credit_inbound_settlement(asset, Amount(1_000), USD)
        .unwrap();
    ledger
        .execute_transfer(asset, liability, Amount(400), USD)
        .unwrap();
    ledger
        .execute_transfer(liability, equity, Amount(100), USD)
        .unwrap();
    assert!(ledger.verify_ledger_invariants());
}

#[test]
fn zero_identical_suspended_and_overflowing_transfers_are_rejected() {
    let ledger = Ledger::new();
    let a = ledger.create_account(AccountType::Asset, USD);
    let b = ledger.create_account(AccountType::Liability, USD);

    assert!(matches!(
        ledger.execute_transfer(a, b, Amount(0), USD),
        Err(PaySwitchError::InvalidAmount)
    ));
    assert!(matches!(
        ledger.execute_transfer(a, a, Amount(1), USD),
        Err(PaySwitchError::IdenticalAccounts(_))
    ));

    ledger
        .credit_inbound_settlement(a, Amount(u128::MAX), USD)
        .unwrap();
    assert!(matches!(
        ledger.credit_inbound_settlement(a, Amount(1), USD),
        Err(PaySwitchError::Overflow)
    ));
    assert!(matches!(
        ledger.credit_inbound_settlement(b, Amount(1), USD),
        Err(PaySwitchError::Overflow)
    ));

    ledger.set_account_active(b, false).unwrap();
    assert!(matches!(
        ledger.execute_transfer(a, b, Amount(1), USD),
        Err(PaySwitchError::AccountSuspended(_))
    ));
}

#[test]
fn creating_an_existing_account_id_never_resets_its_balance() {
    let ledger = Ledger::new();
    let id = Uuid::new_v4();
    ledger
        .create_account_with_id(id, AccountType::Asset, USD)
        .unwrap();
    ledger
        .credit_inbound_settlement(id, Amount(5), USD)
        .unwrap();
    assert!(matches!(
        ledger.create_account_with_id(id, AccountType::Asset, USD),
        Err(PaySwitchError::DuplicateAccount(_))
    ));
    assert_eq!(settled(&ledger, id), 5);
}

#[test]
fn idempotency_key_reused_with_different_parameters_is_rejected() {
    let ledger = Ledger::new();
    let a = ledger.create_account(AccountType::Asset, USD);
    let b = ledger.create_account(AccountType::Liability, USD);
    ledger
        .credit_inbound_settlement(a, Amount(1_000), USD)
        .unwrap();

    let first = ledger
        .execute_transfer_idempotent("k", a, b, Amount(100), USD)
        .unwrap();
    let retry = ledger
        .execute_transfer_idempotent("k", a, b, Amount(100), USD)
        .unwrap();
    assert_eq!(first.id, retry.id);

    assert!(matches!(
        ledger.execute_transfer_idempotent("k", a, b, Amount(200), USD),
        Err(PaySwitchError::IdempotencyKeyReuse(_))
    ));
    assert_eq!(settled(&ledger, b), 100);
}

#[test]
fn concurrent_idempotent_requests_execute_exactly_once() {
    let ledger = Arc::new(Ledger::new());
    let a = ledger.create_account(AccountType::Asset, USD);
    let b = ledger.create_account(AccountType::Liability, USD);
    ledger
        .credit_inbound_settlement(a, Amount(1_000_000), USD)
        .unwrap();

    let handles: Vec<_> = (0..16)
        .map(|_| {
            let l = ledger.clone();
            std::thread::spawn(move || {
                l.execute_transfer_idempotent("same-key", a, b, Amount(1_000), USD)
                    .unwrap()
                    .id
            })
        })
        .collect();
    let ids: Vec<Uuid> = handles.into_iter().map(|h| h.join().unwrap()).collect();

    assert!(ids.iter().all(|id| *id == ids[0]));
    assert_eq!(settled(&ledger, a), 999_000);
    assert_eq!(settled(&ledger, b), 1_000);
}

#[test]
fn failed_hold_commit_does_not_destroy_funds() {
    let ledger = Ledger::new();
    let sender = ledger.create_account(AccountType::Liability, USD);
    let user = ledger.create_account(AccountType::Liability, USD);
    ledger
        .credit_inbound_settlement(sender, Amount(1_000), USD)
        .unwrap();

    let hold = ledger.reserve_hold(sender, user, Amount(500), USD).unwrap();
    ledger.set_account_active(user, false).unwrap();
    assert!(ledger.commit_hold(hold.id).is_err());

    // Nothing moved and the hold is still pending.
    let acct = ledger.get_account(sender).unwrap();
    assert_eq!(acct.settled_balance.0, 1_000);
    assert_eq!(acct.pending_hold.0, 500);
    assert!(ledger.verify_ledger_invariants());

    ledger.set_account_active(user, true).unwrap();
    ledger.commit_hold(hold.id).unwrap();
    assert_eq!(settled(&ledger, user), 500);
    assert!(ledger.verify_ledger_invariants());
}

#[test]
fn concurrent_holds_and_transfers_do_not_deadlock() {
    let ledger = Arc::new(Ledger::new());
    let a = ledger.create_account(AccountType::Asset, USD);
    let b = ledger.create_account(AccountType::Liability, USD);
    ledger
        .credit_inbound_settlement(a, Amount(10_000_000), USD)
        .unwrap();

    let (tx, rx) = std::sync::mpsc::channel();
    for worker in 0..4 {
        let l = ledger.clone();
        let tx = tx.clone();
        std::thread::spawn(move || {
            for _ in 0..200 {
                if worker % 2 == 0 {
                    l.execute_transfer(a, b, Amount(1), USD).unwrap();
                } else {
                    let h = l.reserve_hold(a, b, Amount(1), USD).unwrap();
                    l.commit_hold(h.id).unwrap();
                }
            }
            tx.send(()).unwrap();
        });
    }
    for _ in 0..4 {
        rx.recv_timeout(Duration::from_secs(30))
            .expect("ledger deadlocked");
    }
    assert_eq!(settled(&ledger, b), 800);
    assert!(ledger.verify_ledger_invariants());
}

// ---------------------------------------------------------------- router

#[test]
fn cross_border_rejects_nonsense_routes_and_changes_nothing() {
    let ledger = Ledger::new();
    let nostro = ledger.create_account(AccountType::Asset, USD);
    let fee = ledger.create_account(AccountType::Equity, USD);
    let merchant = ledger.create_account(AccountType::Liability, USD);
    ledger
        .credit_inbound_settlement(nostro, Amount(100_000), USD)
        .unwrap();
    let router = PaymentRouter::new(&ledger);

    let fee_over_100_percent = CrossBorderRoute::new(USD, Currency::BDT, 12150, 100, 1_000_000);
    assert!(router
        .route_cross_border_settlement(
            nostro,
            fee,
            merchant,
            Amount(100_000),
            &fee_over_100_percent
        )
        .is_err());

    let zero_denominator = CrossBorderRoute::new(USD, Currency::BDT, 12150, 0, 75);
    assert!(router
        .route_cross_border_settlement(nostro, fee, merchant, Amount(100_000), &zero_denominator)
        .is_err());

    assert_eq!(settled(&ledger, nostro), 100_000);
    assert_eq!(settled(&ledger, fee), 0);
    assert_eq!(settled(&ledger, merchant), 0);
}

#[test]
fn cross_border_does_not_take_the_fee_when_the_merchant_leg_fails() {
    let ledger = Ledger::new();
    let nostro = ledger.create_account(AccountType::Asset, USD);
    let fee = ledger.create_account(AccountType::Equity, USD);
    let wrong_currency_merchant = ledger.create_account(AccountType::Liability, Currency::BDT);
    ledger
        .credit_inbound_settlement(nostro, Amount(100_000), USD)
        .unwrap();

    let route = CrossBorderRoute::new(USD, Currency::BDT, 12150, 100, 75);
    let result = PaymentRouter::new(&ledger).route_cross_border_settlement(
        nostro,
        fee,
        wrong_currency_merchant,
        Amount(100_000),
        &route,
    );

    assert!(result.is_err());
    assert_eq!(settled(&ledger, nostro), 100_000);
    assert_eq!(settled(&ledger, fee), 0);
}

// ---------------------------------------------------------------- compliance

#[test]
fn sanctions_match_whole_words_only_and_unreadable_names_are_flagged() {
    let engine = ComplianceEngine::new(CompliancePolicy::default());
    assert_eq!(
        engine.screen_entity_name("Dae Hyun Trading"),
        ScreeningDecision::Approved
    );
    assert_eq!(engine.screen_entity_name("Al"), ScreeningDecision::Approved);
    assert_eq!(
        engine.screen_entity_name("AL-QAEDA Charity"),
        ScreeningDecision::Blocked
    );
    assert_eq!(
        engine.screen_entity_name("  !!  "),
        ScreeningDecision::FlaggedForManualReview
    );
}

// ---------------------------------------------------------------- codecs

#[test]
fn bitcoin_addresses_are_checksummed_and_witness_programs_checked() {
    assert_eq!(
        validate_btc_address("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa").unwrap(),
        BtcNetwork::Mainnet
    );
    assert!(validate_btc_address("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb").is_err());
    assert_eq!(
        validate_btc_address("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy").unwrap(),
        BtcNetwork::Mainnet
    );
    assert_eq!(
        validate_btc_address("tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7")
            .unwrap(),
        BtcNetwork::Testnet
    );
    // Bech32m taproot vector (BIP-350).
    assert_eq!(
        validate_btc_address("bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0")
            .unwrap(),
        BtcNetwork::Mainnet
    );
    // Upper case is allowed, mixed case is not.
    assert!(validate_btc_address("BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4").is_ok());
    assert!(validate_btc_address("bc1Qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4").is_err());
}

#[test]
fn utxo_selection_ignores_duplicates_and_rejects_dust_and_absurd_fee_rates() {
    let utxo = |txid: &str, sats: u64| BtcUtxo {
        txid: txid.into(),
        vout: 0,
        amount_sats: sats,
        confirmations: 6,
    };
    // The same outpoint listed twice must only be spendable once.
    let duplicated = vec![utxo("dup", 60_000), utxo("dup", 60_000)];
    assert!(select_utxos(&duplicated, 100_000, 1, 1).is_err());

    let funded = vec![utxo("a", 500_000)];
    assert!(select_utxos(&funded, 100, 1, 1).is_err()); // dust
    assert!(select_utxos(&funded, 100_000, 0, 1).is_err()); // zero fee rate
    assert!(select_utxos(&funded, 100_000, u64::MAX, 1).is_err()); // absurd fee rate
    assert!(select_utxos(&funded, 100_000, 10, 1).is_ok());
}

#[test]
fn bolt11_amounts_are_exact_and_never_truncate() {
    let pad = "p".repeat(104);
    // 10 nano-BTC = exactly 1 sat.
    let (_, amount) = parse_bolt11_invoice(&format!("lnbc10n1{}", pad)).unwrap();
    assert_eq!(amount, Some(1));
    // 1 nano-BTC = 0.1 sat: must be rejected, not rounded down to a zero-value invoice.
    assert!(parse_bolt11_invoice(&format!("lnbc1n1{}", pad)).is_err());
    // Larger than u64 sats.
    assert!(parse_bolt11_invoice(&format!("lnbc99999999999999999999999999u1{}", pad)).is_err());
}

#[test]
fn stablecoin_addresses_are_validated_properly() {
    assert!(validate_evm_address("0x742d35Cc6634C0532925a3b844Bc454e4438f44e").is_ok());
    assert!(validate_evm_address("0x0000000000000000000000000000000000000000").is_err());
    assert!(validate_solana_address("EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v").is_ok());
    // 32 characters, none of them in the Base58 alphabet.
    assert!(validate_solana_address(&"0OIl".repeat(8)).is_err());
}

#[test]
fn iso8583_never_panics_on_hostile_frames_and_rejects_ambiguous_ones() {
    // Multi-byte characters used to be sliced at byte offsets and panic.
    let hostile = format!("0200{}", "\u{e9}".repeat(20));
    assert!(Iso8583Message::unpack(hostile.as_bytes()).is_err());

    let mut msg = Iso8583Message::new("0200").unwrap();
    assert!(msg.set_field(2, "a".repeat(10_000)).is_err());
    assert!(msg.set_field(2, "caf\u{e9}").is_err());

    msg.set_field(11, "123456").unwrap();
    let mut frame = msg.pack();
    assert!(Iso8583Message::unpack(&frame).is_ok());
    frame.extend_from_slice(b"junk");
    assert!(Iso8583Message::unpack(&frame).is_err());
}

#[test]
fn iso20022_amounts_are_decimal_and_values_are_xml_escaped() {
    assert_eq!(USD.format_atomic(25_000), "250.00");
    assert_eq!(Currency::BTC.format_atomic(1), "0.00000001");
    assert_eq!(Currency::USDC.format_atomic(1_500_000), "1.500000");

    let pacs = Pacs008CreditTransfer::new(
        "DEUTDEFF",
        "Alice",
        "DE89370400440532013000",
        Amount(25_000),
        USD,
        "CITIUS33",
        "Bob & <Co>",
        "US001234",
        Some("<script>".into()),
    );
    assert!(pacs.validate().is_ok());
    let xml = pacs.to_xml();
    assert!(xml.contains("Bob &amp; &lt;Co&gt;"));
    assert!(!xml.contains("<Co>"));
    assert!(!xml.contains("<script>"));
    assert!(xml.contains("<Nm>Alice</Nm>")); // debtor is no longer dropped
}

#[test]
fn webhook_events_cannot_claim_a_different_rail_and_aliases_are_strict() {
    let secret = b"shared-secret";
    let adapter = InstantMfsAdapter::new(InstantRail::Bkash, secret.as_slice());
    let forged = InstantWebhookEvent {
        rail: InstantRail::Nagad,
        external_tx_id: "X".into(),
        alias: "01711000000".into(),
        amount_atomic: 1,
        currency: Currency::BDT,
        status: "SETTLED".into(),
    };
    let raw = serde_json::to_vec(&forged).unwrap();
    let sig = hmac_sha256_hex(secret, &raw);
    assert!(adapter.verify_and_parse_webhook(&raw, &sig).is_err());

    assert!(validate_instant_alias(InstantRail::Bkash, "01711000000").is_ok());
    assert!(validate_instant_alias(InstantRail::Bkash, "01a7b1c1d0e").is_err());
}

// ---------------------------------------------------------------- HTTP API

const API_KEY: &str = "test-api-key-0123456789";

fn app_for(ledger: Arc<Ledger>) -> axum::Router {
    let compliance = Arc::new(ComplianceEngine::new(CompliancePolicy::default()));
    create_router(Arc::new(
        AppState::new(ledger, compliance).with_api_key(API_KEY),
    ))
}

async fn call(
    app: &axum::Router,
    method: &str,
    uri: &str,
    key: Option<&str>,
    body: Option<serde_json::Value>,
) -> (StatusCode, serde_json::Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(k) = key {
        builder = builder.header("authorization", format!("Bearer {}", k));
    }
    let request = match body {
        Some(v) => builder
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&v).unwrap()))
            .unwrap(),
        None => builder.body(Body::empty()).unwrap(),
    };
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, json)
}

#[tokio::test]
async fn api_requires_the_key_except_for_health() {
    let app = app_for(Arc::new(Ledger::new()));

    let (status, _) = call(&app, "GET", "/health", None, None).await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = call(&app, "GET", "/api/v1/audit/tip", None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = call(&app, "GET", "/api/v1/audit/tip", Some("wrong-key"), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, body) = call(&app, "GET", "/api/v1/audit/tip", Some(API_KEY), None).await;
    assert_eq!(status, StatusCode::OK);
    let tip = body["data"].as_str().unwrap();
    assert_eq!(tip.len(), 64);
    assert!(tip.bytes().all(|b| b.is_ascii_hexdigit()));
}

#[tokio::test]
async fn api_transfers_are_screened_and_errors_map_to_proper_statuses() {
    let ledger = Arc::new(Ledger::new());
    let a = ledger.create_account(AccountType::Asset, USD);
    let b = ledger.create_account(AccountType::Liability, USD);
    ledger
        .credit_inbound_settlement(a, Amount(5_000_000), USD)
        .unwrap();
    let app = app_for(ledger.clone());

    let transfer = |amount: u64, name: &str| {
        serde_json::json!({
            "debit_account_id": a, "credit_account_id": b,
            "amount": amount, "currency": "USD", "counterparty_name": name
        })
    };

    // Above the single-transaction limit: flagged and NOT executed.
    let (status, _) = call(
        &app,
        "POST",
        "/api/v1/transfers",
        Some(API_KEY),
        Some(transfer(2_000_000, "Acme")),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Sanctioned counterparty.
    let (status, _) = call(
        &app,
        "POST",
        "/api/v1/transfers",
        Some(API_KEY),
        Some(transfer(100, "Daesh Global Operations")),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(settled(&ledger, a), 5_000_000);

    // Normal transfer works; with an idempotency key a retry returns the same transfer.
    let with_key = serde_json::json!({
        "debit_account_id": a, "credit_account_id": b, "amount": 100,
        "currency": "USD", "idempotency_key": "api-key-1"
    });
    let (s1, first) = call(
        &app,
        "POST",
        "/api/v1/transfers",
        Some(API_KEY),
        Some(with_key.clone()),
    )
    .await;
    let (s2, retry) = call(
        &app,
        "POST",
        "/api/v1/transfers",
        Some(API_KEY),
        Some(with_key),
    )
    .await;
    assert_eq!((s1, s2), (StatusCode::OK, StatusCode::OK));
    assert_eq!(first["data"]["id"], retry["data"]["id"]);
    assert_eq!(settled(&ledger, b), 100);

    // Not enough funds -> 422 (fresh account, so earlier requests do not count toward its velocity).
    let poor = ledger.create_account(AccountType::Asset, USD);
    ledger
        .credit_inbound_settlement(poor, Amount(10), USD)
        .unwrap();
    let (status, _) = call(
        &app,
        "POST",
        "/api/v1/transfers",
        Some(API_KEY),
        Some(serde_json::json!({
            "debit_account_id": poor, "credit_account_id": b,
            "amount": 20, "currency": "USD"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    // Unknown account -> 404.
    let (status, _) = call(
        &app,
        "GET",
        &format!("/api/v1/accounts/{}", Uuid::new_v4()),
        Some(API_KEY),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn api_cross_border_rejects_fee_over_100_percent_without_moving_money() {
    let ledger = Arc::new(Ledger::new());
    let nostro = ledger.create_account(AccountType::Asset, USD);
    let fee = ledger.create_account(AccountType::Equity, USD);
    let merchant = ledger.create_account(AccountType::Liability, USD);
    ledger
        .credit_inbound_settlement(nostro, Amount(100_000), USD)
        .unwrap();
    let app = app_for(ledger.clone());

    let request = |fee_bps: u64| {
        serde_json::json!({
            "inbound_nostro_id": nostro, "platform_fee_id": fee, "merchant_account_id": merchant,
            "inbound_amount": 100_000, "source_currency": "USD", "target_currency": "BDT",
            "rate_numerator": 12150, "rate_denominator": 100, "fee_bps": fee_bps
        })
    };

    let (status, _) = call(
        &app,
        "POST",
        "/api/v1/settlements/cross-border",
        Some(API_KEY),
        Some(request(1_000_000)),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(settled(&ledger, nostro), 100_000);
    assert_eq!(settled(&ledger, fee), 0);

    let (status, _) = call(
        &app,
        "POST",
        "/api/v1/settlements/cross-border",
        Some(API_KEY),
        Some(request(75)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(settled(&ledger, fee), 750);
    assert_eq!(settled(&ledger, merchant), 99_250);
    assert!(ledger.verify_ledger_invariants());
}

#[tokio::test]
async fn api_btc_payout_hold_can_be_committed_or_voided() {
    let ledger = Arc::new(Ledger::new());
    let sender = ledger.create_account(AccountType::Liability, Currency::BTC);
    let escrow = ledger.create_account(AccountType::Liability, Currency::BTC);
    ledger
        .credit_inbound_settlement(sender, Amount(1_000_000), Currency::BTC)
        .unwrap();
    let app = app_for(ledger.clone());

    let payout = |sats: u64| {
        serde_json::json!({
            "debit_account_id": sender, "settlement_escrow_id": escrow,
            "destination_address": "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
            "amount_sats": sats, "fee_rate_sat_vb": 10,
            "utxos": [{ "txid": "abc123", "vout": 0, "amount_sats": 500_000, "confirmations": 3 }]
        })
    };

    // Commit path.
    let (status, body) = call(
        &app,
        "POST",
        "/api/v1/btc/payout",
        Some(API_KEY),
        Some(payout(100_000)),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let hold_id = body["data"]["transfer"]["id"].as_str().unwrap().to_string();
    let held = body["data"]["transfer"]["amount"].as_u64().unwrap() as u128;

    let (status, _) = call(
        &app,
        "POST",
        &format!("/api/v1/holds/{}/commit", hold_id),
        Some(API_KEY),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(settled(&ledger, escrow), held);
    let (status, _) = call(
        &app,
        "POST",
        &format!("/api/v1/holds/{}/commit", hold_id),
        Some(API_KEY),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // Void path releases the reservation.
    let before = ledger.get_account(sender).unwrap().available_balance().0;
    let (status, body) = call(
        &app,
        "POST",
        "/api/v1/btc/payout",
        Some(API_KEY),
        Some(payout(50_000)),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let hold2 = body["data"]["transfer"]["id"].as_str().unwrap().to_string();
    assert!(ledger.get_account(sender).unwrap().available_balance().0 < before);
    let (status, _) = call(
        &app,
        "POST",
        &format!("/api/v1/holds/{}/void", hold2),
        Some(API_KEY),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        ledger.get_account(sender).unwrap().available_balance().0,
        before
    );
    assert!(ledger.verify_ledger_invariants());
}

#[tokio::test]
async fn api_webhook_secret_comes_from_the_server_not_the_request() {
    // No secret configured for the rail: refuse rather than "verify" with a caller-chosen key.
    let app = app_for(Arc::new(Ledger::new()));
    let ev = InstantWebhookEvent {
        rail: InstantRail::Bkash,
        external_tx_id: "BK1".into(),
        alias: "01711000000".into(),
        amount_atomic: 1,
        currency: Currency::BDT,
        status: "SETTLED".into(),
    };
    let raw = serde_json::to_string(&ev).unwrap();
    let attacker_sig = hmac_sha256_hex(b"attacker-chosen", raw.as_bytes());
    let (status, _) = call(
        &app,
        "POST",
        "/api/v1/mfs/webhook/verify",
        Some(API_KEY),
        Some(serde_json::json!({
            "rail": "Bkash", "secret": "attacker-chosen",
            "signature_hex": attacker_sig, "raw_payload": raw
        })),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);

    // Secret configured server-side: a signature made with any other key is rejected.
    let compliance = Arc::new(ComplianceEngine::new(CompliancePolicy::default()));
    let app = create_router(Arc::new(
        AppState::new(Arc::new(Ledger::new()), compliance)
            .with_api_key(API_KEY)
            .with_webhook_secret(InstantRail::Bkash, "real-server-secret"),
    ));
    let (status, _) = call(
        &app,
        "POST",
        "/api/v1/mfs/webhook/verify",
        Some(API_KEY),
        Some(serde_json::json!({
            "rail": "Bkash", "signature_hex": attacker_sig, "raw_payload": raw
        })),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let good_sig = hmac_sha256_hex(b"real-server-secret", raw.as_bytes());
    let (status, _) = call(
        &app,
        "POST",
        "/api/v1/mfs/webhook/verify",
        Some(API_KEY),
        Some(serde_json::json!({
            "rail": "Bkash", "signature_hex": good_sig, "raw_payload": raw
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn api_iso8583_unpack_returns_400_instead_of_panicking_on_bad_hex() {
    let app = app_for(Arc::new(Ledger::new()));
    for frame_hex in [
        "zz",
        "abc",
        "c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9",
        "\u{e9}1",
    ] {
        let (status, _) = call(
            &app,
            "POST",
            "/api/v1/iso8583/unpack",
            Some(API_KEY),
            Some(serde_json::json!({ "frame_hex": frame_hex })),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "frame_hex={:?}", frame_hex);
    }
}
