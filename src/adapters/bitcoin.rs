use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;

use crate::currency::Currency;
use crate::error::PaySwitchError;

pub const DUST_LIMIT_SATS: u64 = 546;
/// Sanity ceiling for caller-supplied fee rates (sat/vB); protects against fat-finger/hostile values.
pub const MAX_FEE_RATE_SAT_VB: u64 = 10_000;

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

/// Decodes a Base58 string to bytes (leading '1's become leading zero bytes).
/// Returns `None` if the string contains a character outside the Base58 alphabet.
pub(crate) fn base58_decode(s: &str) -> Option<Vec<u8>> {
    const ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let mut bytes: Vec<u8> = Vec::new(); // little-endian base-256
    for c in s.bytes() {
        let mut carry = ALPHABET.iter().position(|&a| a == c)? as u32;
        for b in bytes.iter_mut() {
            carry += (*b as u32) * 58;
            *b = (carry & 0xff) as u8;
            carry >>= 8;
        }
        while carry > 0 {
            bytes.push((carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    for c in s.bytes() {
        if c == b'1' {
            bytes.push(0);
        } else {
            break;
        }
    }
    bytes.reverse();
    Some(bytes)
}

/// Regroups 5-bit values into bytes; rejects non-zero or oversized padding (BIP-173).
fn convert_bits_5_to_8(data: &[u8]) -> Option<Vec<u8>> {
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut out = Vec::new();
    for &v in data {
        if v > 31 {
            return None;
        }
        acc = (acc << 5) | (v as u32);
        bits += 5;
        while bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
        acc &= (1u32 << bits) - 1;
    }
    if bits >= 5 || acc != 0 {
        return None;
    }
    Some(out)
}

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
    let bad = |msg: &str| PaySwitchError::InvalidAddress(msg.to_string());

    if addr.len() > 90 {
        return Err(bad("bech32 address too long"));
    }
    let lower = addr.to_ascii_lowercase();
    if addr != lower && addr != addr.to_ascii_uppercase() {
        return Err(bad("mixed case bech32"));
    }
    let pos = lower
        .rfind('1')
        .ok_or_else(|| bad("missing bech32 separator"))?;
    let hrp = &lower[..pos];
    let data_part = &lower[pos + 1..];
    if data_part.len() < 7 {
        return Err(bad("bech32 payload too short"));
    }
    let network = match hrp {
        "bc" => BtcNetwork::Mainnet,
        "tb" => BtcNetwork::Testnet,
        "bcrt" => BtcNetwork::Regtest,
        _ => {
            return Err(PaySwitchError::InvalidAddress(format!(
                "unknown HRP: {}",
                hrp
            )))
        }
    };

    let mut data = Vec::with_capacity(data_part.len());
    for c in data_part.chars() {
        let idx = BECH32_CHARSET.find(c).ok_or_else(|| {
            PaySwitchError::InvalidAddress(format!("invalid bech32 char '{}'", c))
        })?;
        data.push(idx as u8);
    }

    let mut combined = bech32_hrp_expand(hrp);
    combined.extend_from_slice(&data);
    let polymod = bech32_polymod(&combined);
    let witness_ver = data[0];
    let expected_const = if witness_ver == 0 { 1 } else { 0x2bc830a3 };
    if polymod != expected_const {
        return Err(bad("bech32 checksum mismatch"));
    }

    // Witness program rules (BIP-141 / BIP-173).
    if witness_ver > 16 {
        return Err(bad("invalid witness version"));
    }
    let program = convert_bits_5_to_8(&data[1..data.len() - 6])
        .ok_or_else(|| bad("invalid witness program padding"))?;
    if !(2..=40).contains(&program.len()) {
        return Err(bad("invalid witness program length"));
    }
    if witness_ver == 0 && program.len() != 20 && program.len() != 32 {
        return Err(bad("invalid v0 witness program length"));
    }
    Ok((network, witness_ver))
}

/// Validates a legacy Base58Check address (P2PKH / P2SH), including its 4-byte checksum.
fn validate_base58check_address(addr: &str) -> Result<BtcNetwork, PaySwitchError> {
    let bad = || PaySwitchError::InvalidAddress(addr.to_string());
    if !(26..=35).contains(&addr.len()) {
        return Err(bad());
    }
    let raw = base58_decode(addr).ok_or_else(bad)?;
    if raw.len() != 25 {
        return Err(bad());
    }
    let (payload, checksum) = raw.split_at(21);
    let first: [u8; 32] = Sha256::digest(payload).into();
    let second: [u8; 32] = Sha256::digest(first).into();
    if &second[..4] != checksum {
        return Err(bad());
    }
    match payload[0] {
        0x00 | 0x05 => Ok(BtcNetwork::Mainnet),
        0x6f | 0xc4 => Ok(BtcNetwork::Testnet),
        _ => Err(bad()),
    }
}

pub fn validate_btc_address(addr: &str) -> Result<BtcNetwork, PaySwitchError> {
    let lower = addr.to_ascii_lowercase();
    if lower.starts_with("bc1") || lower.starts_with("tb1") || lower.starts_with("bcrt1") {
        return validate_bech32_address(addr).map(|(net, _)| net);
    }
    validate_base58check_address(addr)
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
    if fee_rate_sat_vb == 0 || fee_rate_sat_vb > MAX_FEE_RATE_SAT_VB {
        return Err(PaySwitchError::InvalidRailRequest(format!(
            "fee rate {} sat/vB outside 1..={}",
            fee_rate_sat_vb, MAX_FEE_RATE_SAT_VB
        )));
    }

    // A UTXO may only be spent once: drop duplicate (txid, vout) entries.
    let mut seen: HashSet<(String, u32)> = HashSet::new();
    let mut eligible: Vec<BtcUtxo> = utxos
        .iter()
        .filter(|u| u.confirmations >= min_confirmations)
        .filter(|u| seen.insert((u.txid.clone(), u.vout)))
        .cloned()
        .collect();
    eligible.sort_by_key(|u| u.amount_sats);

    let mut chosen: Vec<BtcUtxo> = Vec::new();
    let mut total_in = 0u64;
    for u in eligible {
        total_in = total_in
            .checked_add(u.amount_sats)
            .ok_or(PaySwitchError::Overflow)?;
        chosen.push(u);
        let vbytes_with_change = 10 + (chosen.len() as u64) * 68 + 2 * 31;
        let fee = vbytes_with_change
            .checked_mul(fee_rate_sat_vb)
            .ok_or(PaySwitchError::Overflow)?;
        let needed = target_sats
            .checked_add(fee)
            .ok_or(PaySwitchError::Overflow)?;
        if total_in >= needed {
            let raw_change = total_in - needed;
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
///
/// This only reads the human-readable part. It does NOT verify the bech32 checksum, the
/// payee signature or the expiry; use a full BOLT-11 decoder before moving real funds.
/// Amounts that are not a whole number of satoshis are rejected rather than rounded down.
pub fn parse_bolt11_invoice(invoice: &str) -> Result<(BtcNetwork, Option<u64>), PaySwitchError> {
    let bad = |msg: &str| PaySwitchError::InvalidInvoice(msg.to_string());

    let lower = invoice.to_ascii_lowercase();
    let sep = lower
        .rfind('1')
        .ok_or_else(|| bad("missing bech32 separator"))?;
    let hrp = &lower[..sep];
    let payload = &lower[sep + 1..];
    if payload.len() < 104 {
        return Err(bad("invoice payload too short"));
    }

    let (net, rest) = if let Some(r) = hrp.strip_prefix("lnbcrt") {
        (BtcNetwork::Regtest, r)
    } else if let Some(r) = hrp.strip_prefix("lnbc") {
        (BtcNetwork::Mainnet, r)
    } else if let Some(r) = hrp.strip_prefix("lntb") {
        (BtcNetwork::Testnet, r)
    } else {
        return Err(PaySwitchError::InvalidInvoice(format!(
            "unsupported HRP: {}",
            hrp
        )));
    };

    let last = match rest.chars().last() {
        Some(c) => c,
        None => return Ok((net, None)),
    };
    let (digits, unit): (&str, Option<char>) = match last {
        'm' | 'u' | 'n' | 'p' => (&rest[..rest.len() - 1], Some(last)),
        '0'..='9' => (rest, None),
        _ => return Err(bad("invalid amount multiplier")),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad("invalid invoice amount"));
    }

    let base: u128 = digits.parse().map_err(|_| bad("invalid invoice amount"))?;
    let sats: u128 = match unit {
        None => base.checked_mul(100_000_000),
        Some('m') => base.checked_mul(100_000),
        Some('u') => base.checked_mul(100),
        Some('n') => {
            if !base.is_multiple_of(10) {
                return Err(bad("sub-satoshi amount not supported"));
            }
            Some(base / 10)
        }
        Some('p') => {
            if !base.is_multiple_of(10_000) {
                return Err(bad("sub-satoshi amount not supported"));
            }
            Some(base / 10_000)
        }
        Some(_) => None,
    }
    .ok_or_else(|| bad("invoice amount overflow"))?;
    let sats = u64::try_from(sats).map_err(|_| bad("invoice amount exceeds u64"))?;
    Ok((net, Some(sats)))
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

    /// Plans a payout using only UTXOs with at least `required_confirmations` confirmations.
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
        select_utxos(
            utxos,
            amount_sats,
            fee_rate_sat_vb,
            self.required_confirmations,
        )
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
        let sats = amount_opt.ok_or_else(|| {
            PaySwitchError::InvalidInvoice("amountless invoice not allowed".into())
        })?;
        if sats == 0 {
            return Err(PaySwitchError::InvalidInvoice(
                "zero amount invoice not allowed".into(),
            ));
        }
        Ok(sats)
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
