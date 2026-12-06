use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::currency::Currency;
use crate::error::PaySwitchError;

pub const DUST_LIMIT_SATS: u64 = 546;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BtcNetwork {
    Mainnet,
    Testnet,
    Regtest,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BtcSettlementState {
    Mempool,
    Confirming { confirmations: u32, required: u32 },
    Finalized,
    Reorged,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BtcUtxo {
    pub txid: String,
    pub vout: u32,
    pub amount_sats: u64,
    pub confirmations: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectedBtcPlan {
    pub inputs: Vec<BtcUtxo>,
    pub total_in_sats: u64,
    pub target_sats: u64,
    pub fee_sats: u64,
    pub change_sats: u64,
}

const BECH32_CHARSET: &str = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

fn bech32_polymod(values: &[u8]) -> u32 {
    const GEN: [u32; 5] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
    let mut chk: u32 = 1;
    for &v in values {
        let top = chk >> 25;
        chk = ((chk & 0x1ffffff) << 5) ^ (v as u32);
        for (i, g) in GEN.iter().enumerate() {
            if (top >> i) & 1 != 0 {
                chk ^= g;
            }
        }
    }
    chk
}

fn bech32_hrp_expand(hrp: &str) -> Vec<u8> {
    let mut ret = Vec::with_capacity(hrp.len() * 2 + 1);
    for b in hrp.bytes() {
        ret.push(b >> 5);
    }
    ret.push(0);
    for b in hrp.bytes() {
        ret.push(b & 31);
    }
    ret
}

pub fn validate_bech32_address(addr: &str) -> Result<(BtcNetwork, u8), PaySwitchError> {
    let lower = addr.to_ascii_lowercase();
    if addr != lower && addr != addr.to_ascii_uppercase() {
        return Err(PaySwitchError::InvalidAddress("mixed case bech32".into()));
    }
    let pos = lower
        .rfind('1')
        .ok_or_else(|| PaySwitchError::InvalidAddress("missing bech32 separator".into()))?;
    let hrp = &lower[..pos];
    let data_part = &lower[pos + 1..];
    if data_part.len() < 7 {
        return Err(PaySwitchError::InvalidAddress("bech32 payload too short".into()));
    }
    let network = match hrp {
        "bc" => BtcNetwork::Mainnet,
        "tb" => BtcNetwork::Testnet,
        "bcrt" => BtcNetwork::Regtest,
        _ => return Err(PaySwitchError::InvalidAddress(format!("unknown HRP: {}", hrp))),
    };

    let mut data = Vec::with_capacity(data_part.len());
    for c in data_part.chars() {
        let idx = BECH32_CHARSET
            .find(c)
            .ok_or_else(|| PaySwitchError::InvalidAddress(format!("invalid bech32 char '{}'", c)))?;
        data.push(idx as u8);
    }

    let mut combined = bech32_hrp_expand(hrp);
    combined.extend_from_slice(&data);
    let polymod = bech32_polymod(&combined);
    let witness_ver = data[0];
    let expected_const = if witness_ver == 0 { 1 } else { 0x2bc830a3 };
    if polymod != expected_const {
        return Err(PaySwitchError::InvalidAddress("bech32 checksum mismatch".into()));
    }
    Ok((network, witness_ver))
}

pub fn validate_btc_address(addr: &str) -> Result<BtcNetwork, PaySwitchError> {
    if addr.to_ascii_lowercase().starts_with("bc1")
        || addr.to_ascii_lowercase().starts_with("tb1")
        || addr.to_ascii_lowercase().starts_with("bcrt1")
    {
        return validate_bech32_address(addr).map(|(net, _)| net);
    }
    if (26..=35).contains(&addr.len())
        && addr
            .chars()
            .all(|c| "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz".contains(c))
    {
        if addr.starts_with('1') || addr.starts_with('3') {
            return Ok(BtcNetwork::Mainnet);
        }
        if addr.starts_with('m') || addr.starts_with('n') || addr.starts_with('2') {
            return Ok(BtcNetwork::Testnet);
        }
    }
    Err(PaySwitchError::InvalidAddress(addr.to_string()))
}

pub fn select_utxos(
    utxos: &[BtcUtxo],
    target_sats: u64,
    fee_rate_sat_vb: u64,
    min_confirmations: u32,
) -> Result<SelectedBtcPlan, PaySwitchError> {
    if target_sats < DUST_LIMIT_SATS {
        return Err(PaySwitchError::InvalidRailRequest(format!(
            "amount {} sats below dust limit {}",
            target_sats, DUST_LIMIT_SATS
        )));
    }
    let mut eligible: Vec<BtcUtxo> = utxos
        .iter()
        .filter(|u| u.confirmations >= min_confirmations)
        .cloned()
        .collect();
    eligible.sort_by_key(|u| u.amount_sats);

    let mut chosen = Vec::new();
    let mut total_in = 0u64;
    for u in eligible {
        chosen.push(u.clone());
        total_in += u.amount_sats;
        let vbytes_with_change = 10 + (chosen.len() as u64) * 68 + 2 * 31;
        let fee = vbytes_with_change * fee_rate_sat_vb;
        if total_in >= target_sats + fee {
            let raw_change = total_in - target_sats - fee;
            let (final_fee, change_sats) = if raw_change < DUST_LIMIT_SATS {
                (fee + raw_change, 0)
            } else {
                (fee, raw_change)
            };
            return Ok(SelectedBtcPlan {
                inputs: chosen,
                total_in_sats: total_in,
                target_sats,
                fee_sats: final_fee,
                change_sats,
            });
        }
    }

    Err(PaySwitchError::InvalidRailRequest(
        "insufficient confirmed UTXOs for target + fee".into(),
    ))
}

/// Parses a BOLT-11 Lightning invoice HRP and returns `(network, amount_sats)`.
pub fn parse_bolt11_invoice(invoice: &str) -> Result<(BtcNetwork, Option<u64>), PaySwitchError> {
    let lower = invoice.to_ascii_lowercase();
    let sep = lower
        .rfind('1')
        .ok_or_else(|| PaySwitchError::InvalidInvoice("missing bech32 separator".into()))?;
    let hrp = &lower[..sep];
    let payload = &lower[sep + 1..];
    if payload.len() < 104 {
        return Err(PaySwitchError::InvalidInvoice("invoice payload too short".into()));
    }

    let (net, rest) = if let Some(r) = hrp.strip_prefix("lnbcrt") {
        (BtcNetwork::Regtest, r)
    } else if let Some(r) = hrp.strip_prefix("lnbc") {
        (BtcNetwork::Mainnet, r)
    } else if let Some(r) = hrp.strip_prefix("lntb") {
        (BtcNetwork::Testnet, r)
    } else {
        return Err(PaySwitchError::InvalidInvoice(format!("unsupported HRP: {}", hrp)));
    };

    if rest.is_empty() {
        return Ok((net, None));
    }

    let last = rest.chars().last().unwrap();
    let (digits, mult_num, mult_den): (&str, u128, u128) = match last {
        'm' => (&rest[..rest.len() - 1], 100_000, 1),
        'u' => (&rest[..rest.len() - 1], 100, 1),
        'n' => (&rest[..rest.len() - 1], 1, 10),
        'p' => (&rest[..rest.len() - 1], 1, 10_000),
        '0'..='9' => (rest, 100_000_000, 1),
        _ => return Err(PaySwitchError::InvalidInvoice("invalid amount multiplier".into())),
    };

    let base: u128 = digits
        .parse()
        .map_err(|_| PaySwitchError::InvalidInvoice("invalid invoice amount".into()))?;
    let sats = (base * mult_num) / mult_den;
    Ok((net, Some(sats as u64)))
}

pub fn verify_htlc_preimage(preimage: &[u8], expected_payment_hash: &[u8; 32]) -> bool {
    let digest: [u8; 32] = Sha256::digest(preimage).into();
    &digest == expected_payment_hash
}

pub struct BitcoinOnChainAdapter {
    pub network: BtcNetwork,
    pub required_confirmations: u32,
}

impl BitcoinOnChainAdapter {
    pub fn new(network: BtcNetwork, required_confirmations: u32) -> Self {
        Self {
            network,
            required_confirmations,
        }
    }

    pub fn prepare_payout(
        &self,
        destination: &str,
        utxos: &[BtcUtxo],
        amount_sats: u64,
        fee_rate_sat_vb: u64,
    ) -> Result<SelectedBtcPlan, PaySwitchError> {
        let addr_net = validate_btc_address(destination)?;
        if addr_net != self.network {
            return Err(PaySwitchError::InvalidAddress(format!(
                "address network {:?} does not match adapter {:?}",
                addr_net, self.network
            )));
        }
        select_utxos(utxos, amount_sats, fee_rate_sat_vb, 1)
    }

    pub fn settlement_state(&self, confirmations: u32, reorged: bool) -> BtcSettlementState {
        if reorged {
            BtcSettlementState::Reorged
        } else if confirmations == 0 {
            BtcSettlementState::Mempool
        } else if confirmations < self.required_confirmations {
            BtcSettlementState::Confirming {
                confirmations,
                required: self.required_confirmations,
            }
        } else {
            BtcSettlementState::Finalized
        }
    }
}

pub struct LightningAdapter {
    pub network: BtcNetwork,
}

impl LightningAdapter {
    pub fn new(network: BtcNetwork) -> Self {
        Self { network }
    }

    pub fn parse_and_validate_invoice(&self, invoice: &str) -> Result<u64, PaySwitchError> {
        let (net, amount_opt) = parse_bolt11_invoice(invoice)?;
        if net != self.network {
            return Err(PaySwitchError::InvalidInvoice(format!(
                "invoice network {:?} does not match {:?}",
                net, self.network
            )));
        }
        amount_opt.ok_or_else(|| PaySwitchError::InvalidInvoice("amountless invoice not allowed".into()))
    }
}

pub trait RailAdapter: Send + Sync {
    fn rail_name(&self) -> &'static str;
    fn supports_currency(&self, currency: Currency) -> bool;
}

impl RailAdapter for BitcoinOnChainAdapter {
    fn rail_name(&self) -> &'static str {
        "bitcoin-l1"
    }
    fn supports_currency(&self, currency: Currency) -> bool {
        currency == Currency::BTC
    }
}

impl RailAdapter for LightningAdapter {
    fn rail_name(&self) -> &'static str {
        "bitcoin-lightning"
    }
    fn supports_currency(&self, currency: Currency) -> bool {
        currency == Currency::BTC
    }
}
