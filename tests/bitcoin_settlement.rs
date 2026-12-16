use payswitch::adapters::bitcoin::{
    parse_bolt11_invoice, validate_btc_address, verify_htlc_preimage, BitcoinOnChainAdapter,
    BtcNetwork, BtcSettlementState, BtcUtxo, LightningAdapter,
};
use payswitch::currency::Currency;
use payswitch::ledger::{AccountType, Amount, Ledger, TransferStatus};
use sha2::{Digest, Sha256};

#[test]
fn test_btc_satoshi_precision_and_idempotency() {
    assert_eq!(Currency::BTC.precision(), 8);
    assert_eq!(Currency::BTC.atomic_multiplier(), 100_000_000);

    let ledger = Ledger::new();
    let vault = ledger.create_account(AccountType::Asset, Currency::BTC);
    let sender = ledger.create_account(AccountType::Liability, Currency::BTC);
    let merchant = ledger.create_account(AccountType::Liability, Currency::BTC);

    ledger
        .credit_inbound_settlement(vault, Amount(100_000_000), Currency::BTC)
        .unwrap();
    ledger
        .credit_inbound_settlement(sender, Amount(100_000_000), Currency::BTC)
        .unwrap();

    let t1 = ledger
        .execute_transfer_idempotent(
            "btc-payout-001",
            sender,
            merchant,
            Amount(25_000_000),
            Currency::BTC,
        )
        .unwrap();
    let t2 = ledger
        .execute_transfer_idempotent(
            "btc-payout-001",
            sender,
            merchant,
            Amount(25_000_000),
            Currency::BTC,
        )
        .unwrap();

    assert_eq!(t1.id, t2.id);
    assert_eq!(
        ledger.get_account(sender).unwrap().settled_balance.0,
        75_000_000
    );
    assert_eq!(
        ledger.get_account(merchant).unwrap().settled_balance.0,
        25_000_000
    );
    assert!(ledger.verify_ledger_invariants());
}

#[test]
fn test_two_phase_hold_commit_and_reorg_void() {
    let ledger = Ledger::new();
    let vault = ledger.create_account(AccountType::Asset, Currency::BTC);
    let sender = ledger.create_account(AccountType::Liability, Currency::BTC);
    let user = ledger.create_account(AccountType::Liability, Currency::BTC);

    ledger
        .credit_inbound_settlement(vault, Amount(500_000), Currency::BTC)
        .unwrap();
    ledger
        .credit_inbound_settlement(sender, Amount(500_000), Currency::BTC)
        .unwrap();

    // Hold 200k sats -> commit
    let pending = ledger
        .reserve_hold(sender, user, Amount(200_000), Currency::BTC)
        .unwrap();
    assert_eq!(pending.status, TransferStatus::Pending);
    assert_eq!(
        ledger.get_account(sender).unwrap().available_balance().0,
        300_000
    );

    let committed = ledger.commit_hold(pending.id).unwrap();
    assert_eq!(committed.status, TransferStatus::Committed);
    assert_eq!(ledger.get_account(user).unwrap().settled_balance.0, 200_000);
    assert!(ledger.verify_ledger_invariants());

    // Hold another 100k sats -> void (e.g. chain reorg / HTLC timeout)
    let hold2 = ledger
        .reserve_hold(sender, user, Amount(100_000), Currency::BTC)
        .unwrap();
    assert_eq!(
        ledger.get_account(sender).unwrap().available_balance().0,
        200_000
    );

    let voided = ledger.void_hold(hold2.id).unwrap();
    assert_eq!(voided.status, TransferStatus::Voided);
    assert_eq!(
        ledger.get_account(sender).unwrap().available_balance().0,
        300_000
    );
    assert!(ledger.verify_ledger_invariants());
}

#[test]
fn test_btc_address_and_utxo_selection() {
    // Official BIP-173 test vector
    assert_eq!(
        validate_btc_address("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4").unwrap(),
        BtcNetwork::Mainnet
    );
    // Corrupt last char -> checksum must fail
    assert!(validate_btc_address("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5").is_err());

    let utxos = vec![
        BtcUtxo {
            txid: "unconf".into(),
            vout: 0,
            amount_sats: 1_000_000,
            confirmations: 0,
        },
        BtcUtxo {
            txid: "u1".into(),
            vout: 0,
            amount_sats: 50_000,
            confirmations: 3,
        },
        BtcUtxo {
            txid: "u2".into(),
            vout: 1,
            amount_sats: 100_000,
            confirmations: 6,
        },
    ];
    let adapter = BitcoinOnChainAdapter::new(BtcNetwork::Mainnet, 3);
    let plan = adapter
        .prepare_payout(
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
            &utxos,
            80_000,
            10,
        )
        .unwrap();

    assert_eq!(plan.inputs.len(), 2);
    assert_eq!(plan.total_in_sats, 150_000);
    assert!(plan.fee_sats > 0);
    assert_eq!(
        plan.target_sats + plan.fee_sats + plan.change_sats,
        plan.total_in_sats
    );

    assert_eq!(
        adapter.settlement_state(0, false),
        BtcSettlementState::Mempool
    );
    assert_eq!(
        adapter.settlement_state(3, false),
        BtcSettlementState::Finalized
    );
    assert_eq!(
        adapter.settlement_state(2, true),
        BtcSettlementState::Reorged
    );
}

#[test]
fn test_lightning_bolt11_and_htlc_preimage() {
    let dummy_payload = "p".repeat(104);
    let inv = format!("lnbc2500u1{}", dummy_payload);
    let (net, amt) = parse_bolt11_invoice(&inv).unwrap();
    assert_eq!(net, BtcNetwork::Mainnet);
    assert_eq!(amt, Some(250_000));

    let ln = LightningAdapter::new(BtcNetwork::Mainnet);
    assert_eq!(ln.parse_and_validate_invoice(&inv).unwrap(), 250_000);

    let preimage = b"payswitch-secret-preimage-32byte";
    let payment_hash: [u8; 32] = Sha256::digest(preimage).into();
    assert!(verify_htlc_preimage(preimage, &payment_hash));
    assert!(!verify_htlc_preimage(b"wrong-preimage", &payment_hash));
}
