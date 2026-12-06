use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

use crate::adapters::bitcoin::RailAdapter;
use crate::currency::Currency;
use crate::error::PaySwitchError;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Iso8583Message {
    pub mti: String,
    pub fields: BTreeMap<u8, String>,
}

impl Iso8583Message {
    pub fn new(mti: impl Into<String>) -> Result<Self, PaySwitchError> {
        let mti = mti.into();
        if mti.len() != 4 || !mti.bytes().all(|b| b.is_ascii_digit()) {
            return Err(PaySwitchError::InvalidRailRequest(format!("invalid MTI: {}", mti)));
        }
        Ok(Self {
            mti,
            fields: BTreeMap::new(),
        })
    }

    pub fn set_field(&mut self, bit: u8, value: impl Into<String>) -> Result<(), PaySwitchError> {
        if !(2..=64).contains(&bit) {
            return Err(PaySwitchError::InvalidRailRequest(format!(
                "primary bitmap field must be 2..=64, got {}",
                bit
            )));
        }
        self.fields.insert(bit, value.into());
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

    /// Packs MTI + 16-char hex primary bitmap + length-prefixed ASCII fields (`F<bit>:<len>:<val>|`).
    pub fn pack(&self) -> Vec<u8> {
        let mut out = format!("{}{:016X}", self.mti, self.primary_bitmap());
        for (&bit, val) in &self.fields {
            out.push_str(&format!("{:02}{:04}{}", bit, val.len(), val));
        }
        out.into_bytes()
    }

    pub fn unpack(raw: &[u8]) -> Result<Self, PaySwitchError> {
        let s = std::str::from_utf8(raw)
            .map_err(|_| PaySwitchError::InvalidRailRequest("non-UTF8 ISO8583 frame".into()))?;
        if s.len() < 20 {
            return Err(PaySwitchError::InvalidRailRequest("ISO8583 frame too short".into()));
        }
        let mti = &s[0..4];
        let bitmap = u64::from_str_radix(&s[4..20], 16)
            .map_err(|_| PaySwitchError::InvalidRailRequest("invalid primary bitmap".into()))?;

        let mut msg = Self::new(mti)?;
        let mut pos = 20usize;
        for bit in 2u8..=64 {
            if (bitmap & (1u64 << (64 - bit))) != 0 {
                if pos + 6 > s.len() {
                    return Err(PaySwitchError::InvalidRailRequest("truncated field header".into()));
                }
                let f_bit: u8 = s[pos..pos + 2]
                    .parse()
                    .map_err(|_| PaySwitchError::InvalidRailRequest("invalid field tag".into()))?;
                let f_len: usize = s[pos + 2..pos + 6]
                    .parse()
                    .map_err(|_| PaySwitchError::InvalidRailRequest("invalid field len".into()))?;
                pos += 6;
                if f_bit != bit || pos + f_len > s.len() {
                    return Err(PaySwitchError::InvalidRailRequest("malformed field payload".into()));
                }
                msg.fields.insert(bit, s[pos..pos + f_len].to_string());
                pos += f_len;
            }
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
