use axum::body::Body;
use axum::http::{Request, StatusCode};
use payswitch::adapters::mpesa_momo::{
    normalize_msisdn, parse_mpesa_statement_csv, parse_mtn_momo_statement_csv, MpesaConfig,
    MpesaDarajaAdapter, MpesaDarajaClient, MtnMomoAdapter, MtnMomoClient, MtnMomoConfig,
};
use payswitch::metrics::reconcile_statement;
use payswitch::{
    create_router, AccountType, Amount, AppState, ComplianceEngine, CompliancePolicy, Currency,
    Ledger, WriteAheadLog,
};
use std::sync::Arc;
use tower::ServiceExt;
use uuid::Uuid;

#[test]
fn mpesa_daraja_stk_b2c_callback_and_csv_statement() {
    assert_eq!(
        normalize_msisdn("0712345678", "254").unwrap(),
        "254712345678"
    );
    assert_eq!(
        normalize_msisdn("+254712345678", "254").unwrap(),
        "254712345678"
    );
    assert!(normalize_msisdn("abc", "254").is_err());

    let adapter = MpesaDarajaAdapter::new(MpesaConfig {
        short_code: "174379".into(),
        passkey: "bfb279f9aa9bdbcf158e97dd71a467cd2e0c893059b10f78e6b72ada1ed2c919".into(),
        callback_url: "https://example.com/mpesa/cb".into(),
        sandbox: true,
    });
    assert_eq!(adapter.base_url(), "https://sandbox.safaricom.co.ke");

    let stk = adapter
        .build_stk_push_request("0712345678", 500, "INV-1001", "Order pay", "20261223101500")
        .unwrap();
    assert_eq!(stk.party_a, "254712345678");
    assert_eq!(stk.amount, 500);
    assert!(!stk.password.is_empty());

    let b2c = adapter
        .build_b2c_payout_request("apiop", "sec", "+254722000111", 1200, "Payout", "Vendor")
        .unwrap();
    assert_eq!(b2c.party_b, "254722000111");
    assert_eq!(b2c.amount, 1200);

    let cb_json = r#"{
        "Body": {
            "stkCallback": {
                "MerchantRequestID": "29115-34620561-1",
                "CheckoutRequestID": "ws_CO_191220191020363925",
                "ResultCode": 0,
                "ResultDesc": "The service request is processed successfully.",
                "CallbackMetadata": {
                    "Item": [
                        { "Name": "Amount", "Value": 500.00 },
                        { "Name": "MpesaReceiptNumber", "Value": "NLJ7RT61SV" },
                        { "Name": "PhoneNumber", "Value": 254712345678 }
                    ]
                }
            }
        }
    }"#;
    let parsed = MpesaDarajaAdapter::parse_stk_callback(cb_json).unwrap();
    assert_eq!(parsed.result_code, 0);
    assert_eq!(parsed.mpesa_receipt_number.as_deref(), Some("NLJ7RT61SV"));
    assert_eq!(parsed.amount_atomic, Some(50_000));
    assert_eq!(parsed.phone_number.as_deref(), Some("254712345678"));

    let csv = "\
Receipt No.,Completion Time,Details,Transaction Status,Paid In,Withdrawn,Balance
NLJ7RT61SV,2026-12-23 10:15:00,PayBill from 254712345678,Completed,500.00,0.00,1500.00
FAIL0001,2026-12-23 10:16:00,Failed attempt,Failed,100.00,0.00,1500.00
";
    let entries = parse_mpesa_statement_csv(csv, Currency::KES).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].external_ref, "NLJ7RT61SV");
    assert_eq!(entries[0].amount, Amount(50_000));
    assert_eq!(entries[0].currency, Currency::KES);
}

#[test]
fn mtn_momo_payload_and_csv_statement_and_diff_export() {
    let momo = MtnMomoAdapter::new(MtnMomoConfig {
        subscription_key: "sub-key".into(),
        target_environment: "sandbox".into(),
        sandbox: false,
    });
    assert_eq!(momo.base_url(), "https://momodeveloper.mtn.com");

    let req = momo
        .build_request_to_pay(
            "momo-ref-1",
            "0772123456",
            "256",
            25_000,
            Currency::UGX,
            "Pay",
            "Thanks",
        )
        .unwrap();
    assert_eq!(req.party.party_id, "256772123456");
    assert_eq!(req.amount, "25000");
    assert_eq!(req.currency, "UGX");

    let csv = "\
Transaction ID,Date,Type,Status,Amount,Currency,External ID
MTN-991,2026-12-23 10:20:00,PAYMENT,SUCCESSFUL,25000,UGX,momo-ref-1
MTN-992,2026-12-23 10:21:00,PAYMENT,SUCCESSFUL,10000,UGX,momo-missing
";
    let entries = parse_mtn_momo_statement_csv(csv).unwrap();
    assert_eq!(entries.len(), 2);

    let dir = std::env::temp_dir().join(format!("payswitch_momo_{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let wal_path = dir.join("reconcile.wal");
    let ledger = Ledger::new();
    ledger.attach_wal(Arc::new(WriteAheadLog::open(&wal_path).unwrap()));

    let src = ledger.create_account(AccountType::Asset, Currency::UGX);
    let dst = ledger.create_account(AccountType::Liability, Currency::UGX);
    ledger
        .credit_inbound_settlement(src, Amount(100_000), Currency::UGX)
        .unwrap();
    let tr = ledger
        .execute_transfer(src, dst, Amount(20_000), Currency::UGX)
        .unwrap();
    let disp = ledger
        .register_outbound_dispatch("momo-ref-1", tr.id, "mtn-momo", "momo-ref-1")
        .unwrap();
    ledger
        .confirm_outbound_dispatch(&disp.key, "momo-ref-1")
        .unwrap();

    let diff = reconcile_statement(&ledger, &entries);
    assert!(diff.has_mismatches());
    assert_eq!(diff.missing_in_ledger.len(), 1);
    assert_eq!(diff.amount_mismatches.len(), 1);

    let csv_out = diff.to_csv();
    assert!(csv_out.contains("missing_in_ledger,momo-missing"));
    assert!(csv_out.contains("amount_mismatch,momo-ref-1"));

    let json_out = diff.to_json_pretty();
    assert!(json_out.contains("momo-missing"));
    assert!(json_out.contains("amount_mismatches"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn mpesa_and_momo_webhook_endpoints_confirm_dispatches() {
    let mpesa_client = MpesaDarajaClient::new(
        MpesaConfig {
            short_code: "174379".into(),
            passkey: "pass".into(),
            callback_url: "https://example.com/cb".into(),
            sandbox: true,
        },
        "key",
        "secret",
    )
    .unwrap();
    assert_eq!(mpesa_client.base_url(), "https://sandbox.safaricom.co.ke");

    let momo_client = MtnMomoClient::new(
        MtnMomoConfig {
            subscription_key: "sub".into(),
            target_environment: "sandbox".into(),
            sandbox: true,
        },
        "user",
        "apikey",
    )
    .unwrap();
    assert_eq!(
        momo_client.base_url(),
        "https://sandbox.momodeveloper.mtn.com"
    );

    let ledger = Arc::new(Ledger::new());
    let src = ledger.create_account(AccountType::Asset, Currency::KES);
    let dst = ledger.create_account(AccountType::Liability, Currency::KES);
    ledger
        .credit_inbound_settlement(src, Amount(100_000), Currency::KES)
        .unwrap();
    let tr = ledger
        .execute_transfer(src, dst, Amount(10_000), Currency::KES)
        .unwrap();
    ledger
        .register_outbound_dispatch("ws_CO_TEST_1", tr.id, "mpesa", "")
        .unwrap();
    ledger
        .register_outbound_dispatch("momo_ext_1", tr.id, "momo", "")
        .unwrap();

    let state = Arc::new(AppState::new(
        ledger.clone(),
        Arc::new(ComplianceEngine::new(CompliancePolicy::default())),
    ));
    let app = create_router(state);

    let cb_json = r#"{
        "Body": {
            "stkCallback": {
                "MerchantRequestID": "m1",
                "CheckoutRequestID": "ws_CO_TEST_1",
                "ResultCode": 0,
                "ResultDesc": "OK",
                "CallbackMetadata": {
                    "Item": [
                        { "Name": "MpesaReceiptNumber", "Value": "MPESA_RCPT_9" }
                    ]
                }
            }
        }
    }"#;
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/webhooks/mpesa")
                .header("content-type", "application/json")
                .body(Body::from(cb_json))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let d1 = ledger.get_outbound_dispatch("ws_CO_TEST_1").unwrap();
    assert!(d1.confirmed);
    assert_eq!(d1.external_ref, "MPESA_RCPT_9");

    let momo_cb =
        r#"{"externalId":"momo_ext_1","status":"SUCCESSFUL","financialTransactionId":"FIN_77"}"#;
    let resp2 = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/webhooks/momo")
                .header("content-type", "application/json")
                .body(Body::from(momo_cb))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp2.status(), StatusCode::OK);
    let d2 = ledger.get_outbound_dispatch("momo_ext_1").unwrap();
    assert!(d2.confirmed);
    assert_eq!(d2.external_ref, "FIN_77");
}
