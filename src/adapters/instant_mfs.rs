use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::adapters::bitcoin::RailAdapter;
use crate::currency::Currency;
use crate::error::PaySwitchError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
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
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let hashed: [u8; 32] = Sha256::digest(key).into();
        k_block[..32].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(msg);
    let inner_hash: [u8; 32] = inner.finalize().into();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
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
    let expected = hmac_sha256_hex(key, msg);
    if expected.len() != signature_hex.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in expected.bytes().zip(signature_hex.to_ascii_lowercase().bytes()) {
        diff |= a ^ b;
    }
    diff == 0
}

pub fn validate_instant_alias(rail: InstantRail, alias: &str) -> Result<(), PaySwitchError> {
    let a = alias.trim();
    match rail {
        InstantRail::Upi => {
            let parts: Vec<&str> = a.split('@').collect();
            if parts.len() != 2 || parts[0].is_empty() || parts[1].is_empty() {
                return Err(PaySwitchError::InvalidAddress(format!("invalid UPI VPA: {}", alias)));
            }
        }
        InstantRail::Bkash | InstantRail::Nagad => {
            let digits: String = a.chars().filter(|c| c.is_ascii_digit()).collect();
            if !(digits.starts_with("01") && digits.len() == 11)
                && !(digits.starts_with("8801") && digits.len() == 13)
            {
                return Err(PaySwitchError::InvalidAddress(format!(
                    "invalid BD MFS number: {}",
                    alias
                )));
            }
        }
        InstantRail::Pix | InstantRail::MPesa | InstantRail::FedNow => {
            if a.len() < 4 {
                return Err(PaySwitchError::InvalidAddress(format!("invalid alias: {}", alias)));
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
            _ => matches!(currency, Currency::USD | Currency::EUR | Currency::GBP | Currency::SGD),
        }
    }
}
