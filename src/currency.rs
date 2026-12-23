use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Currency {
    USD,
    EUR,
    GBP,
    BDT,
    SGD,
    KES,
    UGX,
    TZS,
    GHS,
    USDC,
    BTC,
}

impl Currency {
    /// Returns the decimal exponent (precision) for internal representation.
    pub fn precision(&self) -> u32 {
        match self {
            Currency::USD
            | Currency::EUR
            | Currency::GBP
            | Currency::BDT
            | Currency::SGD
            | Currency::KES
            | Currency::TZS
            | Currency::GHS => 2,
            Currency::UGX => 0,
            Currency::USDC => 6,
            Currency::BTC => 8,
        }
    }

    /// Multiplier to convert whole units into atomic integer units.
    pub fn atomic_multiplier(&self) -> u128 {
        10u128.pow(self.precision())
    }

    /// Formats an atomic integer amount as a decimal major-unit string
    /// (e.g. `25000` USD cents -> `"250.00"`), as required by ISO 20022.
    pub fn format_atomic(&self, atomic: u128) -> String {
        let mult = self.atomic_multiplier();
        let whole = atomic / mult;
        let frac = atomic % mult;
        format!(
            "{}.{:0width$}",
            whole,
            frac,
            width = self.precision() as usize
        )
    }
}

impl fmt::Display for Currency {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self)
    }
}
