use serde::{Deserialize, Serialize};

use crate::adapters::bitcoin::{base58_decode, RailAdapter};
use crate::currency::Currency;
use crate::error::PaySwitchError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StablecoinChain {
    Ethereum,
    Base,
    Arbitrum,
    Solana,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StablecoinTransferProof {
    pub chain: StablecoinChain,
    pub tx_hash: String,
    pub to_address: String,
    pub amount_micros: u128,
    pub confirmations: u32,
}

/// Validates the shape of an EVM address and rejects the zero (burn) address.
///
/// The EIP-55 mixed-case checksum is NOT verified (that needs Keccak-256); callers that move
/// real funds should only accept addresses that came from a checksummed source.
pub fn validate_evm_address(addr: &str) -> Result<(), PaySwitchError> {
    let bad = || PaySwitchError::InvalidAddress(format!("invalid EVM address: {}", addr));
    if addr.len() != 42 || !addr.starts_with("0x") {
        return Err(bad());
    }
    let hex_part = &addr[2..];
    if !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(bad());
    }
    if hex_part.bytes().all(|b| b == b'0') {
        return Err(PaySwitchError::InvalidAddress(
            "zero address is not a valid payout destination".into(),
        ));
    }
    Ok(())
}

/// A Solana address is a Base58-encoded 32-byte public key.
pub fn validate_solana_address(addr: &str) -> Result<(), PaySwitchError> {
    let ok = (32..=44).contains(&addr.len())
        && base58_decode(addr).map_or(false, |bytes| bytes.len() == 32);
    if ok {
        Ok(())
    } else {
        Err(PaySwitchError::InvalidAddress(format!(
            "invalid Solana address: {}",
            addr
        )))
    }
}

pub struct StablecoinAdapter {
    pub chain: StablecoinChain,
    pub min_confirmations: u32,
}

impl StablecoinAdapter {
    pub fn new(chain: StablecoinChain, min_confirmations: u32) -> Self {
        Self {
            chain,
            min_confirmations,
        }
    }

    pub fn verify_proof(&self, proof: &StablecoinTransferProof) -> Result<bool, PaySwitchError> {
        if proof.chain != self.chain {
            return Err(PaySwitchError::InvalidRailRequest("chain mismatch".into()));
        }
        match self.chain {
            StablecoinChain::Solana => validate_solana_address(&proof.to_address)?,
            _ => validate_evm_address(&proof.to_address)?,
        }
        if proof.amount_micros == 0 {
            return Err(PaySwitchError::InvalidRailRequest(
                "zero stablecoin amount".into(),
            ));
        }
        if proof.tx_hash.trim().is_empty() {
            return Err(PaySwitchError::InvalidRailRequest(
                "empty transaction hash".into(),
            ));
        }
        // NOTE: `confirmations` is whatever the caller put in the proof; confirm it against a chain
        // node (see `EvmJsonRpcClient`) before crediting anything.
        Ok(proof.confirmations >= self.min_confirmations)
    }
}

impl RailAdapter for StablecoinAdapter {
    fn rail_name(&self) -> &'static str {
        match self.chain {
            StablecoinChain::Ethereum => "evm-ethereum-usdc",
            StablecoinChain::Base => "evm-base-usdc",
            StablecoinChain::Arbitrum => "evm-arbitrum-usdc",
            StablecoinChain::Solana => "solana-usdc",
        }
    }

    fn supports_currency(&self, currency: Currency) -> bool {
        currency == Currency::USDC
    }
}

// The Bitcoin/Lightning request builders live with the other node clients; re-exported here so
// existing `adapters::stablecoin::build_*` paths keep working.
pub use crate::adapters::transport::{build_bitcoind_rpc, build_lnd_pay_payload};
