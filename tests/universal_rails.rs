use chrono::Utc;
use payswitch::adapters::bitcoin::RailAdapter;
use payswitch::adapters::instant_mfs::{
    hmac_sha256_hex, InstantMfsAdapter, InstantRail, InstantWebhookEvent,
};
use payswitch::adapters::iso20022::{
    Camt053BankStatement, Camt053StatementEntry, Pacs008CreditTransfer,
};
use payswitch::adapters::iso8583::{Iso8583CardAdapter, Iso8583Message};
use payswitch::adapters::stablecoin::{
    build_bitcoind_rpc, build_lnd_pay_payload, StablecoinAdapter, StablecoinChain,
    StablecoinTransferProof,
};
use payswitch::currency::Currency;
use payswitch::ledger::Amount;
use serde_json::json;
use uuid::Uuid;

#[test]
fn test_iso8583_pack_unpack_roundtrip() {
    let mut msg = Iso8583Message::new("0200").unwrap();
    msg.set_field(2, "411111******1111").unwrap();
    msg.set_field(3, "000000").unwrap();
    msg.set_field(4, "000000010000").unwrap();
    msg.set_field(11, "123456").unwrap();
    msg.set_field(41, "TERM0001").unwrap();
    msg.set_field(49, Iso8583Message::iso_currency_code(Currency::USD))
        .unwrap();

    let packed = msg.pack();
    let unpacked = Iso8583Message::unpack(&packed).unwrap();
    assert_eq!(unpacked, msg);
    assert_eq!(unpacked.get_field(49), Some("840"));

    let card = Iso8583CardAdapter;
    assert_eq!(card.rail_name(), "iso8583-card");
    assert!(card.supports_currency(Currency::USD));
    assert!(!card.supports_currency(Currency::BTC));
}

#[test]
fn test_iso20022_pacs008_and_camt053_xml() {
    let pacs = Pacs008CreditTransfer::new(
        "DEUTDEFF",
        "Alice",
        "DE89370400440532013000",
        Amount(250_00),
        Currency::EUR,
        "CITIUS33",
        "Bob",
        "US001234",
        None,
    );
    let xml = pacs.to_xml();
    assert!(xml.contains("<FIToFICstmrCdtTrf>"));
    assert!(xml.contains("Ccy=\"EUR\">25000<"));

    let stmt = Camt053BankStatement {
        statement_id: "STMT-2026-12".into(),
        account_iban: "DE89370400440532013000".into(),
        currency: Currency::EUR,
        closing_balance: Amount(500_00),
        entries: vec![Camt053StatementEntry {
            transfer_id: Uuid::new_v4(),
            amount: Amount(250_00),
            is_credit: true,
            booking_time: Utc::now(),
        }],
    };
    let sxml = stmt.to_xml();
    assert!(sxml.contains("<BkToCstmrStmt>"));
    assert!(sxml.contains("<CdtDbtInd>CRDT</CdtDbtInd>"));
}

#[test]
fn test_instant_mfs_hmac_webhook_and_aliases() {
    let secret = b"payswitch-webhook-secret";
    let adapter = InstantMfsAdapter::new(InstantRail::Bkash, secret.as_slice());
    assert_eq!(adapter.rail_name(), "bkash");
    assert!(adapter.supports_currency(Currency::BDT));

    let ev = InstantWebhookEvent {
        rail: InstantRail::Bkash,
        external_tx_id: "BK998877".into(),
        alias: "01711000000".into(),
        amount_atomic: 150_000,
        currency: Currency::BDT,
        status: "SETTLED".into(),
    };
    let raw = serde_json::to_vec(&ev).unwrap();
    let sig = hmac_sha256_hex(secret, &raw);

    let parsed = adapter.verify_and_parse_webhook(&raw, &sig).unwrap();
    assert_eq!(parsed.external_tx_id, "BK998877");
    assert!(adapter.verify_and_parse_webhook(&raw, "deadbeef").is_err());

    let upi = InstantMfsAdapter::new(InstantRail::Upi, secret.as_slice());
    let upi_ev = InstantWebhookEvent {
        rail: InstantRail::Upi,
        external_tx_id: "UPI123".into(),
        alias: "merchant@okicici".into(),
        amount_atomic: 5000,
        currency: Currency::USD,
        status: "SETTLED".into(),
    };
    let upi_raw = serde_json::to_vec(&upi_ev).unwrap();
    let upi_sig = hmac_sha256_hex(secret, &upi_raw);
    assert!(upi.verify_and_parse_webhook(&upi_raw, &upi_sig).is_ok());
}

#[test]
fn test_stablecoin_and_btc_lnd_rpc_builders() {
    let base_usdc = StablecoinAdapter::new(StablecoinChain::Base, 12);
    assert_eq!(base_usdc.rail_name(), "evm-base-usdc");
    assert!(base_usdc.supports_currency(Currency::USDC));

    let proof = StablecoinTransferProof {
        chain: StablecoinChain::Base,
        tx_hash: "0xabc123".into(),
        to_address: "0x742d35Cc6634C0532925a3b844Bc454e4438f44e".into(),
        amount_micros: 50_000_000,
        confirmations: 15,
    };
    assert!(base_usdc.verify_proof(&proof).unwrap());

    let sol_usdc = StablecoinAdapter::new(StablecoinChain::Solana, 32);
    let sol_proof = StablecoinTransferProof {
        chain: StablecoinChain::Solana,
        tx_hash: "5xYz".into(),
        to_address: "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v".into(),
        amount_micros: 10_000_000,
        confirmations: 10,
    };
    assert!(!sol_usdc.verify_proof(&sol_proof).unwrap());

    let rpc = build_bitcoind_rpc("getblockchaininfo", json!([]), 1);
    assert_eq!(rpc["method"], "getblockchaininfo");

    let lnd = build_lnd_pay_payload("lnbc1...", 500);
    assert_eq!(lnd["fee_limit"]["fixed"], "500");
}
