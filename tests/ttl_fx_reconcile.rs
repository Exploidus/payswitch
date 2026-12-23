use chrono::{Duration, Utc};
use payswitch::wal::boot_ledger_from_wal;
use payswitch::{
    reconcile_statement, AccountType, Amount, CrossBorderRoute, Currency, Ledger, PaySwitchError,
    PaymentRouter, StatementEntry, TransferStatus, WriteAheadLog,
};
use std::sync::Arc;
use uuid::Uuid;

#[test]
fn hold_ttl_expiry_and_batch_sweeper_release_phantom_balance() {
    let dir = std::env::temp_dir().join(format!("payswitch_sweep_{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let wal_path = dir.join("ledger.wal");
    let wal = Arc::new(WriteAheadLog::open(&wal_path).unwrap());
    let ledger = Ledger::new();
    ledger.attach_wal(wal);

    let src = ledger.create_account(AccountType::Liability, Currency::USD);
    let dst = ledger.create_account(AccountType::Liability, Currency::USD);
    ledger
        .credit_inbound_settlement(src, Amount(10_000), Currency::USD)
        .unwrap();

    let soon = Utc::now() + Duration::milliseconds(50);
    let far = Utc::now() + Duration::seconds(300);
    let h_exp = ledger
        .reserve_hold_with_ttl(src, dst, Amount(4_000), Currency::USD, soon)
        .unwrap();
    let h_live = ledger
        .reserve_hold_with_ttl(src, dst, Amount(1_000), Currency::USD, far)
        .unwrap();
    assert_eq!(
        ledger.get_account(src).unwrap().available_balance(),
        Amount(5_000)
    );

    let after = soon + Duration::seconds(1);
    std::thread::sleep(std::time::Duration::from_millis(80));
    assert!(matches!(
        ledger.commit_hold(h_exp.id),
        Err(PaySwitchError::HoldExpired(_))
    ));

    let swept = ledger.sweep_expired_holds(after, 100).unwrap();
    assert_eq!(swept, vec![h_exp.id]);
    assert_eq!(
        ledger.get_transfer(h_exp.id).unwrap().status,
        TransferStatus::Voided
    );
    assert_eq!(
        ledger.get_transfer(h_live.id).unwrap().status,
        TransferStatus::Pending
    );
    assert_eq!(
        ledger.get_account(src).unwrap().available_balance(),
        Amount(9_000)
    );
    assert!(ledger.verify_ledger_invariants());

    // WAL replay must preserve the swept state and available balance.
    let (replayed, _) = boot_ledger_from_wal(&wal_path, b"test-signing-key").unwrap();
    assert_eq!(
        replayed.get_transfer(h_exp.id).unwrap().status,
        TransferStatus::Voided
    );
    assert_eq!(
        replayed.get_account(src).unwrap().available_balance(),
        Amount(9_000)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn outbound_dispatch_idempotency_and_statement_reconciliation_diff() {
    let dir = std::env::temp_dir().join(format!("payswitch_recon_{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let wal_path = dir.join("ledger.wal");
    let wal = Arc::new(WriteAheadLog::open(&wal_path).unwrap());
    let ledger = Ledger::new();
    ledger.attach_wal(wal);

    let a = ledger.create_account(AccountType::Asset, Currency::BDT);
    let b = ledger.create_account(AccountType::Liability, Currency::BDT);
    ledger
        .credit_inbound_settlement(a, Amount(50_000), Currency::BDT)
        .unwrap();

    let tr1 = ledger
        .execute_transfer(a, b, Amount(10_000), Currency::BDT)
        .unwrap();
    let tr2 = ledger
        .execute_transfer(a, b, Amount(20_000), Currency::BDT)
        .unwrap();

    let d1 = ledger
        .register_outbound_dispatch("bkash-001", tr1.id, "MFS", "BK-REF-1")
        .unwrap();
    assert!(!d1.confirmed);
    // Re-calling with the same key returns the existing dispatch (no double-send).
    let d1_again = ledger
        .register_outbound_dispatch("bkash-001", tr1.id, "MFS", "BK-REF-1")
        .unwrap();
    assert_eq!(d1_again.transfer_id, tr1.id);
    // Reusing key for a different transfer is rejected.
    assert!(matches!(
        ledger.register_outbound_dispatch("bkash-001", tr2.id, "MFS", "BK-REF-2"),
        Err(PaySwitchError::IdempotencyKeyReuse(_))
    ));
    let d1_conf = ledger
        .confirm_outbound_dispatch("bkash-001", "BK-CONF-1")
        .unwrap();
    assert!(d1_conf.confirmed);
    assert_eq!(d1_conf.external_ref, "BK-CONF-1");

    ledger
        .register_outbound_dispatch("bkash-002", tr2.id, "MFS", "BK-REF-2")
        .unwrap();

    // Crash-replay preserves outbound dispatches.
    let (replayed, _) = boot_ledger_from_wal(&wal_path, b"test-signing-key").unwrap();
    assert_eq!(
        replayed
            .get_outbound_dispatch("bkash-001")
            .unwrap()
            .external_ref,
        "BK-CONF-1"
    );

    // Statement: tr1 matched, tr2 missing from statement, ghost entry missing from ledger,
    // and an amount mismatch if tested with wrong amount.
    let stmt = vec![
        StatementEntry {
            external_ref: "BK-CONF-1".into(),
            amount: Amount(10_000),
            currency: Currency::BDT,
            settled_at: Utc::now(),
        },
        StatementEntry {
            external_ref: "BK-GHOST-999".into(),
            amount: Amount(5_000),
            currency: Currency::BDT,
            settled_at: Utc::now(),
        },
    ];
    let diff = reconcile_statement(&replayed, &stmt);
    assert_eq!(diff.matched, vec!["BK-CONF-1".to_string()]);
    assert_eq!(diff.missing_in_ledger.len(), 1);
    assert_eq!(diff.missing_in_ledger[0].external_ref, "BK-GHOST-999");
    assert_eq!(diff.missing_in_statement, vec![tr2.id]);
    assert!(diff.amount_mismatches.is_empty());

    let mismatch_stmt = vec![StatementEntry {
        external_ref: "BK-CONF-1".into(),
        amount: Amount(9_999),
        currency: Currency::BDT,
        settled_at: Utc::now(),
    }];
    let diff2 = reconcile_statement(&replayed, &mismatch_stmt);
    assert_eq!(diff2.amount_mismatches.len(), 1);
    assert_eq!(diff2.amount_mismatches[0].ledger_amount, Amount(10_000));
    assert_eq!(diff2.amount_mismatches[0].statement_amount, Amount(9_999));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn fx_quote_expiry_tolerance_and_partial_refund_with_rounding_account() {
    let ledger = Ledger::new();
    let router = PaymentRouter::new(&ledger);

    let nostro = ledger.create_account(AccountType::SettlementEscrow, Currency::USD);
    let merchant = ledger.create_account(AccountType::Liability, Currency::USD);
    let fee_acc = ledger.create_account(AccountType::Equity, Currency::USD);
    let rounding_acc = ledger.create_account(AccountType::Equity, Currency::USD);
    ledger
        .credit_inbound_settlement(nostro, Amount(10_000), Currency::USD)
        .unwrap();

    // 1% fee (100 bps) -> on 10_000 cents, fee = 100, net_source = 9_900.
    // Rate 1 USD = 120.00 BDT (12000 / 100).
    let orig_route = CrossBorderRoute::new(Currency::USD, Currency::BDT, 12_000, 100, 100);
    let mut pending = router
        .reserve_cross_border_settlement_with_ttl(nostro, merchant, Amount(10_000), &orig_route, 60)
        .unwrap();

    let expired_at = Utc::now() + Duration::seconds(120);
    // Expired quote with no current_route -> QuoteExpired
    assert!(matches!(
        router.capture_cross_border_settlement_with_tolerance(
            &mut pending,
            Some(fee_acc),
            None,
            50,
            expired_at,
        ),
        Err(PaySwitchError::QuoteExpired(_))
    ));

    // Expired quote with 200 bps move against 50 bps max tolerance -> QuoteSlippageExceeded
    let bad_route = CrossBorderRoute::new(Currency::USD, Currency::BDT, 12_240, 100, 100);
    assert!(matches!(
        router.capture_cross_border_settlement_with_tolerance(
            &mut pending,
            Some(fee_acc),
            Some(&bad_route),
            50,
            expired_at,
        ),
        Err(PaySwitchError::QuoteSlippageExceeded { .. })
    ));

    // Expired quote within 50 bps tolerance (12030 vs 12000 = 25 bps) -> auto-captures
    let ok_route = CrossBorderRoute::new(Currency::USD, Currency::BDT, 12_030, 100, 100);
    let cap = router
        .capture_cross_border_settlement_with_tolerance(
            &mut pending,
            Some(fee_acc),
            Some(&ok_route),
            50,
            expired_at,
        )
        .unwrap();
    assert!(cap.requoted);
    assert_eq!(cap.slippage_bps, 25);
    assert_eq!(
        ledger.get_account(merchant).unwrap().settled_balance,
        Amount(9_900)
    );
    assert_eq!(
        ledger.get_account(fee_acc).unwrap().settled_balance,
        Amount(100)
    );

    // Partial refund of 3_333 net cents: proportional fee = 3333 * 100 / 9900 = 33 rem 6600.
    // Rounding dust (1 cent) goes explicitly to rounding_acc.
    let refund = router
        .partial_refund_cross_border_settlement(
            &mut pending,
            Amount(3_333),
            Some(fee_acc),
            Some(rounding_acc),
        )
        .unwrap();
    assert_eq!(refund.fee_refund, Amount(33));
    assert_eq!(refund.rounding_dust, Amount(1));
    assert_eq!(
        ledger.get_account(rounding_acc).unwrap().settled_balance,
        Amount(1)
    );
    assert_eq!(
        ledger.get_account(merchant).unwrap().settled_balance,
        Amount(6_567)
    );
    assert_eq!(
        ledger.get_account(fee_acc).unwrap().settled_balance,
        Amount(66)
    );
    assert!(ledger.verify_ledger_invariants());
}
