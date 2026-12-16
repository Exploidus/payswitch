//! Generic Instant / Mobile Financial Service (MFS) webhook abstraction.
//!
//! Models HMAC-SHA256 webhook verification and local sandbox simulation for rails
//! such as UPI, Pix, bKash, Nagad, M-Pesa, and FedNow. Note: these are generic
//! webhook/alias adapters, not official bKash tokenized or Nagad RSA APIs.

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::adapters::bitcoin::RailAdapter;
use crate::currency::Currency;
use crate::error::PaySwitchError;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum InstantRail {
    Upi,
    Pix,
    Bkash,
    Nagad,
    MPesa,
    FedNow,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstantWebhookEvent {
    pub rail: InstantRail,
    pub external_tx_id: String,
    pub alias: String,
    pub amount_atomic: u128,
    pub currency: Currency,
    pub status: String,
}

pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts keys of any length");
    mac.update(msg);
    mac.finalize().into_bytes().into()
}

pub fn hmac_sha256_hex(key: &[u8], msg: &[u8]) -> String {
    let mac = hmac_sha256(key, msg);
    let mut s = String::with_capacity(64);
    for b in mac {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

pub fn verify_hmac_sha256_hex(key: &[u8], msg: &[u8], signature_hex: &str) -> bool {
    let provided = signature_hex.trim();
    if provided.len() != 64 || !provided.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    let mut sig_bytes = [0u8; 32];
    for i in 0..32 {
        let Ok(byte) = u8::from_str_radix(&provided[i * 2..i * 2 + 2], 16) else {
            return false;
        };
        sig_bytes[i] = byte;
    }
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts keys of any length");
    mac.update(msg);
    mac.verify_slice(&sig_bytes).is_ok()
}

pub fn validate_instant_alias(rail: InstantRail, alias: &str) -> Result<(), PaySwitchError> {
    let a = alias.trim();
    match rail {
        InstantRail::Upi => {
            let parts: Vec<&str> = a.split('@').collect();
            if parts.len() != 2 || parts[0].is_empty() || parts[1].is_empty() {
                return Err(PaySwitchError::InvalidAddress(format!(
                    "invalid UPI VPA: {}",
                    alias
                )));
            }
        }
        InstantRail::Bkash | InstantRail::Nagad => {
            // Accept an optional leading '+', then digits only (no silent stripping of junk).
            let digits = a.strip_prefix('+').unwrap_or(a);
            let all_digits = !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit());
            if !all_digits
                || (!(digits.starts_with("01") && digits.len() == 11)
                    && !(digits.starts_with("8801") && digits.len() == 13))
            {
                return Err(PaySwitchError::InvalidAddress(format!(
                    "invalid BD MFS number: {}",
                    alias
                )));
            }
        }
        InstantRail::Pix | InstantRail::MPesa | InstantRail::FedNow => {
            if a.len() < 4 {
                return Err(PaySwitchError::InvalidAddress(format!(
                    "invalid alias: {}",
                    alias
                )));
            }
        }
    }
    Ok(())
}

pub struct InstantMfsAdapter {
    pub rail: InstantRail,
    pub webhook_secret: Vec<u8>,
}

impl InstantMfsAdapter {
    pub fn new(rail: InstantRail, webhook_secret: impl Into<Vec<u8>>) -> Self {
        Self {
            rail,
            webhook_secret: webhook_secret.into(),
        }
    }

    pub fn verify_and_parse_webhook(
        &self,
        raw_payload: &[u8],
        signature_hex: &str,
    ) -> Result<InstantWebhookEvent, PaySwitchError> {
        if !verify_hmac_sha256_hex(&self.webhook_secret, raw_payload, signature_hex) {
            return Err(PaySwitchError::InvalidRailRequest(
                "invalid webhook HMAC-SHA256 signature".into(),
            ));
        }
        let ev: InstantWebhookEvent = serde_json::from_slice(raw_payload)
            .map_err(|e| PaySwitchError::InvalidRailRequest(format!("invalid JSON: {}", e)))?;
        // The signature only proves the payload came from the holder of THIS rail's secret, so the
        // event must not claim to belong to a different rail.
        if ev.rail != self.rail {
            return Err(PaySwitchError::InvalidRailRequest(
                "webhook rail does not match the verifying adapter".into(),
            ));
        }
        validate_instant_alias(ev.rail, &ev.alias)?;
        Ok(ev)
    }
}

impl RailAdapter for InstantMfsAdapter {
    fn rail_name(&self) -> &'static str {
        match self.rail {
            InstantRail::Upi => "upi",
            InstantRail::Pix => "pix",
            InstantRail::Bkash => "bkash",
            InstantRail::Nagad => "nagad",
            InstantRail::MPesa => "mpesa",
            InstantRail::FedNow => "fednow",
        }
    }

    fn supports_currency(&self, currency: Currency) -> bool {
        match self.rail {
            InstantRail::Bkash | InstantRail::Nagad => currency == Currency::BDT,
            InstantRail::FedNow => currency == Currency::USD,
            _ => matches!(
                currency,
                Currency::USD | Currency::EUR | Currency::GBP | Currency::SGD
            ),
        }
    }
}

/// Deterministic MFS sandbox simulator (bKash / Nagad) for generating signed test webhooks.
pub struct MfsSandboxSimulator {
    pub rail: InstantRail,
    pub webhook_secret: Vec<u8>,
}

impl MfsSandboxSimulator {
    pub fn new(rail: InstantRail, webhook_secret: impl Into<Vec<u8>>) -> Self {
        Self {
            rail,
            webhook_secret: webhook_secret.into(),
        }
    }

    pub fn simulate_payout_webhook(
        &self,
        external_tx_id: impl Into<String>,
        wallet_number: impl Into<String>,
        amount_atomic: u128,
        currency: Currency,
    ) -> Result<(Vec<u8>, String), PaySwitchError> {
        let alias = wallet_number.into();
        validate_instant_alias(self.rail, &alias)?;
        let ev = InstantWebhookEvent {
            rail: self.rail,
            external_tx_id: external_tx_id.into(),
            alias,
            amount_atomic,
            currency,
            status: "SETTLED".into(),
        };
        let raw = serde_json::to_vec(&ev)
            .map_err(|e| PaySwitchError::InvalidRailRequest(format!("sandbox encode: {}", e)))?;
        let sig = hmac_sha256_hex(&self.webhook_secret, &raw);
        Ok((raw, sig))
    }
}
