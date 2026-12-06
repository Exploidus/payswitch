use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::adapters::bitcoin::RailAdapter;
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

pub fn validate_evm_address(addr: &str) -> Result<(), PaySwitchError> {
    if addr.len() == 42
        && addr.starts_with("0x")
        && addr[2..].bytes().all(|b| b.is_ascii_hexdigit())
    {
        Ok(())
    } else {
        Err(PaySwitchError::InvalidAddress(format!("invalid EVM address: {}", addr)))
    }
}

pub fn validate_solana_address(addr: &str) -> Result<(), PaySwitchError> {
    if (32..=44).contains(&addr.len())
        && addr
            .chars()
            .all(|c| "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz".contains(c))
    {
        Ok(())
    } else {
        Err(PaySwitchError::InvalidAddress(format!("invalid Solana address: {}", addr)))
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
            return Err(PaySwitchError::InvalidRailRequest("zero stablecoin amount".into()));
        }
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

/// JSON-RPC 2.0 request builder for `bitcoind` (`getblockchaininfo`, `getrawtransaction`, `sendrawtransaction`).
pub fn build_bitcoind_rpc(method: &str, params: Value, id: u64) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": method,
        "params": params
    })
}

/// LND REST `/v1/channels/transactions` payment request payload.
pub fn build_lnd_pay_payload(payment_request: &str, fee_limit_sats: u64) -> Value {
    json!({
        "payment_request": payment_request,
        "fee_limit": { "fixed": fee_limit_sats.to_string() }
    })
}
