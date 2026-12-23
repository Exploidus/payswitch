use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

use crate::adapters::bitcoin::RailAdapter;
use crate::currency::Currency;
use crate::error::PaySwitchError;

/// Longest value representable by the 4-digit length prefix of the wire format.
pub const MAX_FIELD_LEN: usize = 9999;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Iso8583Message {
    pub mti: String,
    pub fields: BTreeMap<u8, String>,
}

/// Parses a non-empty run of ASCII digits (rejects `+`, `-`, spaces and non-ASCII digits).
fn parse_digits(s: &str) -> Option<usize> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

impl Iso8583Message {
    pub fn new(mti: impl Into<String>) -> Result<Self, PaySwitchError> {
        let mti = mti.into();
        if mti.len() != 4 || !mti.bytes().all(|b| b.is_ascii_digit()) {
            return Err(PaySwitchError::InvalidRailRequest(format!(
                "invalid MTI: {}",
                mti
            )));
        }
        Ok(Self {
            mti,
            fields: BTreeMap::new(),
        })
    }

    /// Sets a primary-bitmap field. Values must be ASCII and at most 9999 bytes so that the
    /// fixed-width wire format stays unambiguous.
    pub fn set_field(&mut self, bit: u8, value: impl Into<String>) -> Result<(), PaySwitchError> {
        if !(2..=64).contains(&bit) {
            return Err(PaySwitchError::InvalidRailRequest(format!(
                "primary bitmap field must be 2..=64, got {}",
                bit
            )));
        }
        let value = value.into();
        if !value.is_ascii() {
            return Err(PaySwitchError::InvalidRailRequest(format!(
                "field {} must be ASCII",
                bit
            )));
        }
        if value.len() > MAX_FIELD_LEN {
            return Err(PaySwitchError::InvalidRailRequest(format!(
                "field {} exceeds {} bytes",
                bit, MAX_FIELD_LEN
            )));
        }
        self.fields.insert(bit, value);
        Ok(())
    }

    pub fn get_field(&self, bit: u8) -> Option<&str> {
        self.fields.get(&bit).map(|s| s.as_str())
    }

    pub fn primary_bitmap(&self) -> u64 {
        let mut bm = 0u64;
        for &bit in self.fields.keys() {
            bm |= 1u64 << (64 - bit);
        }
        bm
    }

    /// Packs MTI + 16-char hex primary bitmap + fields, each as `<bit:2 digits><len:4 digits><value>`.
    pub fn pack(&self) -> Vec<u8> {
        let mut out = format!("{}{:016X}", self.mti, self.primary_bitmap());
        for (&bit, val) in &self.fields {
            out.push_str(&format!("{:02}{:04}{}", bit, val.len(), val));
        }
        out.into_bytes()
    }

    pub fn unpack(raw: &[u8]) -> Result<Self, PaySwitchError> {
        let bad = |msg: &str| PaySwitchError::InvalidRailRequest(msg.to_string());

        let s = std::str::from_utf8(raw).map_err(|_| bad("non-UTF8 ISO8583 frame"))?;
        // ASCII-only guarantees every byte offset below is a valid char boundary.
        if !s.is_ascii() {
            return Err(bad("non-ASCII ISO8583 frame"));
        }
        if s.len() < 20 {
            return Err(bad("ISO8583 frame too short"));
        }
        let mti = &s[0..4];
        let bitmap_hex = &s[4..20];
        if !bitmap_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(bad("invalid primary bitmap"));
        }
        let bitmap =
            u64::from_str_radix(bitmap_hex, 16).map_err(|_| bad("invalid primary bitmap"))?;
        if bitmap & (1u64 << 63) != 0 {
            return Err(bad("secondary bitmap is not supported"));
        }

        let mut msg = Self::new(mti)?;
        let mut pos = 20usize;
        for bit in 2u8..=64 {
            if (bitmap & (1u64 << (64 - bit))) != 0 {
                if pos + 6 > s.len() {
                    return Err(bad("truncated field header"));
                }
                let f_bit =
                    parse_digits(&s[pos..pos + 2]).ok_or_else(|| bad("invalid field tag"))?;
                let f_len =
                    parse_digits(&s[pos + 2..pos + 6]).ok_or_else(|| bad("invalid field len"))?;
                pos += 6;
                if f_bit != bit as usize || pos + f_len > s.len() {
                    return Err(bad("malformed field payload"));
                }
                msg.fields.insert(bit, s[pos..pos + f_len].to_string());
                pos += f_len;
            }
        }
        if pos != s.len() {
            return Err(bad("trailing bytes after last field"));
        }
        Ok(msg)
    }

    pub fn iso_currency_code(currency: Currency) -> &'static str {
        match currency {
            Currency::USD => "840",
            Currency::EUR => "978",
            Currency::GBP => "826",
            Currency::BDT => "050",
            Currency::SGD => "702",
            Currency::KES => "404",
            Currency::UGX => "800",
            Currency::TZS => "834",
            Currency::GHS => "936",
            Currency::USDC | Currency::BTC => "999",
        }
    }
}

pub struct Iso8583CardAdapter;

impl RailAdapter for Iso8583CardAdapter {
    fn rail_name(&self) -> &'static str {
        "iso8583-card"
    }

    fn supports_currency(&self, currency: Currency) -> bool {
        matches!(
            currency,
            Currency::USD | Currency::EUR | Currency::GBP | Currency::BDT | Currency::SGD
        )
    }
}
