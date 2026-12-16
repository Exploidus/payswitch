#![no_main]

use libfuzzer_sys::fuzz_target;
use payswitch::adapters::instant_mfs::{hmac_sha256_hex, InstantMfsAdapter, InstantRail};

fuzz_target!(|data: &[u8]| {
    let secret = b"fuzz-webhook-secret";
    let adapter = InstantMfsAdapter::new(InstantRail::Bkash, secret.to_vec());

    // Exercise JSON + rail validation with a valid HMAC signature.
    let valid_sig = hmac_sha256_hex(secret, data);
    let _ = adapter.verify_and_parse_webhook(data, &valid_sig);

    // Exercise signature verification with untrusted signature bytes.
    if data.len() >= 64 {
        let (sig_bytes, payload) = data.split_at(64);
        let sig = String::from_utf8_lossy(sig_bytes);
        let _ = adapter.verify_and_parse_webhook(payload, &sig);
    }
});
