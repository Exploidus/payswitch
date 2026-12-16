use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashSet, VecDeque};
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use uuid::Uuid;

use crate::adapters::transport::{BitcoindRpcClient, EvmJsonRpcClient};
use crate::error::PaySwitchError;
use crate::ledger::Ledger;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum SettlementJob {
    BtcHoldConfirmation {
        hold_transfer_id: Uuid,
        txid: String,
        required_confirmations: u32,
        attempts: u32,
        max_attempts: u32,
        #[serde(default)]
        expected_address: Option<String>,
        #[serde(default)]
        expected_amount_sats: Option<u64>,
    },
    EvmHoldConfirmation {
        hold_transfer_id: Uuid,
        tx_hash: String,
        required_confirmations: u64,
        attempts: u32,
        max_attempts: u32,
        /// ERC-20 token contract that must emit the matching `Transfer` log. REQUIRED.
        #[serde(default)]
        expected_to: Option<String>,
        /// Recipient address that must appear in the `Transfer` log. REQUIRED.
        #[serde(default)]
        expected_recipient: Option<String>,
        /// Minimum token amount (base units) that must be transferred. REQUIRED.
        #[serde(default)]
        expected_amount: Option<u128>,
    },
}

impl SettlementJob {
    /// Lower-cased on-chain transaction reference of this job.
    fn tx_ref(&self) -> String {
        match self {
            SettlementJob::BtcHoldConfirmation { txid, .. } => txid.to_ascii_lowercase(),
            SettlementJob::EvmHoldConfirmation { tx_hash, .. } => tx_hash.to_ascii_lowercase(),
        }
    }
}

/// `keccak256("Transfer(address,address,uint256)")`.
const ERC20_TRANSFER_TOPIC: &str =
    "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";

/// A BTC payout is only accepted when the transaction pays AT LEAST `expected_sats` to
/// `expected_addr`. Missing expectations fail closed: a confirmed but unrelated transaction must
/// never release a hold.
fn btc_vout_matches(
    result: &Value,
    expected_addr: Option<&str>,
    expected_sats: Option<u64>,
) -> bool {
    let (Some(target), Some(min_sats)) = (expected_addr, expected_sats) else {
        return false;
    };
    let Some(vouts) = result["vout"].as_array() else {
        return false;
    };
    vouts.iter().any(|vout| {
        let addr_ok = vout["scriptPubKey"]["address"].as_str() == Some(target)
            || vout["scriptPubKey"]["addresses"]
                .as_array()
                .map(|arr| arr.iter().any(|a| a.as_str() == Some(target)))
                .unwrap_or(false);
        let amt_ok = vout["value"]
            .as_f64()
            .filter(|btc| btc.is_finite() && *btc >= 0.0)
            .map(|btc| (btc * 100_000_000.0).round() as u64 >= min_sats)
            .unwrap_or(false);
        addr_ok && amt_ok
    })
}

fn hex_digits(s: &str) -> &str {
    s.strip_prefix("0x").unwrap_or(s)
}

/// Parses a 32-byte ABI word (hex) as an amount; values above `u128::MAX` saturate.
fn abi_word_to_u128(word: &str) -> Option<u128> {
    let w = hex_digits(word);
    if w.is_empty() || w.len() > 64 || !w.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let padded = format!("{:0>64}", w);
    let (hi, lo) = padded.split_at(32);
    if hi.bytes().any(|b| b != b'0') {
        return Some(u128::MAX);
    }
    u128::from_str_radix(lo, 16).ok()
}

/// An EVM payout is only accepted when the receipt contains an ERC-20 `Transfer` log emitted by
/// `expected_to` (the token contract) to `expected_recipient` for at least `expected_amount`.
/// Missing expectations fail closed.
fn evm_receipt_matches(
    receipt: &Value,
    expected_to: Option<&str>,
    expected_recipient: Option<&str>,
    expected_amount: Option<u128>,
) -> bool {
    let (Some(token), Some(recipient), Some(min_amount)) =
        (expected_to, expected_recipient, expected_amount)
    else {
        return false;
    };
    let recipient = hex_digits(recipient).to_ascii_lowercase();
    if recipient.len() != 40 || !recipient.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    let Some(logs) = receipt["logs"].as_array() else {
        return false;
    };
    logs.iter().any(|log| {
        let from_token = log["address"]
            .as_str()
            .map(|a| a.eq_ignore_ascii_case(token))
            .unwrap_or(false);
        let Some(topics) = log["topics"].as_array() else {
            return false;
        };
        if !from_token || topics.len() < 3 {
            return false;
        }
        let is_transfer = topics[0]
            .as_str()
            .map(|t| t.eq_ignore_ascii_case(ERC20_TRANSFER_TOPIC))
            .unwrap_or(false);
        let to_ok = topics[2]
            .as_str()
            .map(|t| {
                let t = hex_digits(t).to_ascii_lowercase();
                t.len() == 64
                    && t.bytes().all(|b| b.is_ascii_hexdigit())
                    && t[..24].bytes().all(|b| b == b'0')
                    && t.ends_with(&recipient)
            })
            .unwrap_or(false);
        let amount_ok = log["data"]
            .as_str()
            .and_then(abi_word_to_u128)
            .map(|v| v >= min_amount)
            .unwrap_or(false);
        is_transfer && to_ok && amount_ok
    })
}

fn parse_hex_u64(v: &Value) -> Option<u64> {
    v.as_str()
        .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct QueueSnapshot {
    pending: VecDeque<SettlementJob>,
    dead_letters: Vec<SettlementJob>,
    /// Transactions that already released a hold; one transaction may settle only ONE hold.
    #[serde(default)]
    completed_txs: HashSet<String>,
}

#[derive(Default)]
pub struct SettlementQueue {
    pending: Mutex<VecDeque<SettlementJob>>,
    dead_letters: Mutex<Vec<SettlementJob>>,
    completed_txs: Mutex<HashSet<String>>,
    persist_path: Option<PathBuf>,
    /// Serialises writers so concurrent persists never share the same temp file.
    io_lock: Mutex<()>,
}

impl SettlementQueue {
    pub fn new() -> Self {
        Self::default()
    }

    /// Opens a durable `SettlementQueue` backed by an atomic JSON state file (`tmp` + `fsync` + `rename`).
    /// Existing pending jobs and dead-letters are recovered on startup.
    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self, PaySwitchError> {
        let path_buf = path.as_ref().to_path_buf();
        let snap = if path_buf.exists() {
            let raw = std::fs::read(&path_buf).map_err(|e| {
                PaySwitchError::Internal(format!("Failed to read settlement queue: {}", e))
            })?;
            serde_json::from_slice::<QueueSnapshot>(&raw).map_err(|e| {
                PaySwitchError::Internal(format!("Failed to decode settlement queue: {}", e))
            })?
        } else {
            QueueSnapshot::default()
        };
        Ok(Self {
            pending: Mutex::new(snap.pending),
            dead_letters: Mutex::new(snap.dead_letters),
            completed_txs: Mutex::new(snap.completed_txs),
            persist_path: Some(path_buf),
            io_lock: Mutex::new(()),
        })
    }

    /// Writes the queue (plus an optional not-yet-queued job) atomically. Caller holds `io_lock`.
    fn write_snapshot(&self, extra: Option<&SettlementJob>) -> Result<(), PaySwitchError> {
        let Some(ref path) = self.persist_path else {
            return Ok(());
        };
        let mut pending = self.pending.lock().clone();
        if let Some(job) = extra {
            pending.push_back(job.clone());
        }
        let snap = QueueSnapshot {
            pending,
            dead_letters: self.dead_letters.lock().clone(),
            completed_txs: self.completed_txs.lock().clone(),
        };
        let bytes = serde_json::to_vec_pretty(&snap).map_err(|e| {
            PaySwitchError::Internal(format!("Failed to encode settlement queue: {}", e))
        })?;
        let tmp = path.with_extension("queue.tmp");
        {
            let mut f = File::create(&tmp).map_err(|e| {
                PaySwitchError::Internal(format!("Failed to create queue temp file: {}", e))
            })?;
            f.write_all(&bytes).map_err(|e| {
                PaySwitchError::Internal(format!("Failed to write queue temp file: {}", e))
            })?;
            f.sync_data().map_err(|e| {
                PaySwitchError::Internal(format!("Failed to sync queue temp file: {}", e))
            })?;
        }
        std::fs::rename(&tmp, path).map_err(|e| {
            PaySwitchError::Internal(format!("Failed to atomically persist queue: {}", e))
        })?;
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            if let Ok(dir) = File::open(parent) {
                let _ = dir.sync_all();
            }
        }
        Ok(())
    }

    fn persist(&self) -> Result<(), PaySwitchError> {
        let _guard = self.io_lock.lock();
        self.write_snapshot(None)
    }

    /// Best-effort enqueue: the job is always queued in memory, a persistence failure is only logged.
    /// Use [`try_enqueue`](Self::try_enqueue) when the job must be durable.
    pub fn enqueue(&self, job: SettlementJob) {
        self.pending.lock().push_back(job);
        if let Err(e) = self.persist() {
            tracing::warn!("settlement queue persistence failed: {}", e);
        }
    }

    /// Durable enqueue: the job is written to disk BEFORE it becomes visible to the worker, and
    /// is not queued at all if that write fails.
    ///
    /// A transaction that is already queued, dead-lettered or was already used to release a hold
    /// is refused: otherwise one real payment could be presented as the proof for many holds.
    pub fn try_enqueue(&self, job: SettlementJob) -> Result<(), PaySwitchError> {
        let _guard = self.io_lock.lock();
        let tx = job.tx_ref();
        let known = self.completed_txs.lock().contains(&tx)
            || self.pending.lock().iter().any(|j| j.tx_ref() == tx)
            || self.dead_letters.lock().iter().any(|j| j.tx_ref() == tx);
        if known {
            return Err(PaySwitchError::InvalidRailRequest(
                "transaction is already used by another settlement job".into(),
            ));
        }
        self.write_snapshot(Some(&job))?;
        self.pending.lock().push_back(job);
        Ok(())
    }

    pub fn pending_len(&self) -> usize {
        self.pending.lock().len()
    }

    pub fn dead_letter_len(&self) -> usize {
        self.dead_letters.lock().len()
    }

    pub fn drain_dead_letters(&self) -> Vec<SettlementJob> {
        let drained = std::mem::take(&mut *self.dead_letters.lock());
        if let Err(e) = self.persist() {
            tracing::warn!("settlement queue persistence failed: {}", e);
        }
        drained
    }

    /// Re-queues a job that is not ready yet, or dead-letters it for manual review once it has
    /// used up its attempts. Never touches the ledger: an unconfirmed or unverifiable payout must
    /// not release funds that may already have left the building.
    fn retry_or_dead_letter(&self, job: SettlementJob, exhausted: bool) {
        if exhausted {
            self.dead_letters.lock().push(job);
        } else {
            self.pending.lock().push_back(job);
        }
    }

    /// Processes all currently queued confirmation jobs using the supplied RPC clients.
    ///
    /// - Never aborts the tick on a single job failure; failed/mismatched jobs go to dead-letter.
    /// - Never voids a hold because of RPC errors, missing transactions or too few confirmations
    ///   (the transaction may still confirm later, which would make the funds spendable twice).
    ///   Only an on-chain revert (`status == 0x0`) releases a hold.
    /// - A hold is committed only when the transaction demonstrably pays the expected recipient
    ///   the expected amount; jobs without those expectations are dead-lettered, never committed.
    /// - Computes EVM confirmations from `eth_blockNumber - receipt.blockNumber + 1`.
    pub async fn process_tick(
        &self,
        ledger: &Ledger,
        btc_client: Option<&BitcoindRpcClient>,
        evm_client: Option<&EvmJsonRpcClient>,
    ) -> Result<usize, PaySwitchError> {
        let count = self.pending_len();
        let mut committed = 0usize;
        for _ in 0..count {
            let Some(mut job) = self.pending.lock().pop_front() else {
                break;
            };
            match &mut job {
                SettlementJob::BtcHoldConfirmation {
                    hold_transfer_id,
                    txid,
                    required_confirmations,
                    attempts,
                    max_attempts,
                    expected_address,
                    expected_amount_sats,
                } => {
                    let rpc_res = match btc_client {
                        Some(client) => {
                            client
                                .call("getrawtransaction", json!([txid, true]), 1)
                                .await
                        }
                        None => Err(PaySwitchError::InvalidRailRequest("no btc_client".into())),
                    };
                    match rpc_res {
                        Ok(v) if !v["result"].is_null() => {
                            let confs = v["result"]["confirmations"].as_u64().unwrap_or(0) as u32;
                            if confs >= *required_confirmations {
                                if !btc_vout_matches(
                                    &v["result"],
                                    expected_address.as_deref(),
                                    *expected_amount_sats,
                                ) {
                                    // Wrong destination/amount (or no expectation): manual review.
                                    self.dead_letters.lock().push(job);
                                } else if ledger.commit_hold(*hold_transfer_id).is_ok() {
                                    committed += 1;
                                    self.completed_txs.lock().insert(job.tx_ref());
                                } else {
                                    self.dead_letters.lock().push(job);
                                }
                            } else {
                                // Mempool / shallow tx: NEVER void, it may still confirm.
                                *attempts += 1;
                                let exhausted = *attempts >= *max_attempts;
                                self.retry_or_dead_letter(job, exhausted);
                            }
                        }
                        _ => {
                            *attempts += 1;
                            let exhausted = *attempts >= *max_attempts;
                            self.retry_or_dead_letter(job, exhausted);
                        }
                    }
                }
                SettlementJob::EvmHoldConfirmation {
                    hold_transfer_id,
                    tx_hash,
                    required_confirmations,
                    attempts,
                    max_attempts,
                    expected_to,
                    expected_recipient,
                    expected_amount,
                } => {
                    let rpc_res = match evm_client {
                        Some(client) => {
                            let tip_res = client.get_block_number().await;
                            let rec_res = client.get_transaction_receipt(tx_hash).await;
                            match (tip_res, rec_res) {
                                (Ok(tip), Ok(rec)) => Ok((tip, rec)),
                                (Err(e), _) | (_, Err(e)) => Err(e),
                            }
                        }
                        None => Err(PaySwitchError::InvalidRailRequest("no evm_client".into())),
                    };
                    match rpc_res {
                        Ok((tip_block, v)) if !v["result"].is_null() => {
                            let receipt = &v["result"];
                            let status = receipt["status"].as_str();
                            if status == Some("0x0") {
                                // Explicitly reverted on-chain: safe to void hold.
                                let _ = ledger.void_hold(*hold_transfer_id);
                                self.dead_letters.lock().push(job);
                            } else if status == Some("0x1") {
                                let confs = parse_hex_u64(&receipt["blockNumber"])
                                    .filter(|&tx_blk| tip_block >= tx_blk)
                                    .map(|tx_blk| tip_block - tx_blk + 1)
                                    .unwrap_or(0);
                                if confs >= *required_confirmations {
                                    if !evm_receipt_matches(
                                        receipt,
                                        expected_to.as_deref(),
                                        expected_recipient.as_deref(),
                                        *expected_amount,
                                    ) {
                                        self.dead_letters.lock().push(job);
                                    } else if ledger.commit_hold(*hold_transfer_id).is_ok() {
                                        committed += 1;
                                        self.completed_txs.lock().insert(job.tx_ref());
                                    } else {
                                        self.dead_letters.lock().push(job);
                                    }
                                } else {
                                    *attempts += 1;
                                    let exhausted = *attempts >= *max_attempts;
                                    self.retry_or_dead_letter(job, exhausted);
                                }
                            } else {
                                *attempts += 1;
                                let exhausted = *attempts >= *max_attempts;
                                self.retry_or_dead_letter(job, exhausted);
                            }
                        }
                        _ => {
                            *attempts += 1;
                            let exhausted = *attempts >= *max_attempts;
                            self.retry_or_dead_letter(job, exhausted);
                        }
                    }
                }
            }
        }
        self.persist()?;
        Ok(committed)
    }
}
