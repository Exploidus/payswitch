use std::collections::VecDeque;
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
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
        #[serde(default)]
        expected_to: Option<String>,
    },
}

fn btc_vout_matches(result: &Value, expected_addr: Option<&str>, expected_sats: Option<u64>) -> bool {
    if expected_addr.is_none() && expected_sats.is_none() {
        return true;
    }
    let Some(vouts) = result["vout"].as_array() else {
        return false;
    };
    vouts.iter().any(|vout| {
        let addr_ok = match expected_addr {
            None => true,
            Some(target) => {
                let single = vout["scriptPubKey"]["address"].as_str() == Some(target);
                let multi = vout["scriptPubKey"]["addresses"]
                    .as_array()
                    .map(|arr| arr.iter().any(|a| a.as_str() == Some(target)))
                    .unwrap_or(false);
                single || multi
            }
        };
        let amt_ok = match expected_sats {
            None => true,
            Some(min_sats) => vout["value"]
                .as_f64()
                .map(|btc| (btc * 100_000_000.0).round() as u64 >= min_sats)
                .unwrap_or(false),
        };
        addr_ok && amt_ok
    })
}

fn evm_receipt_matches_to(receipt: &Value, expected_to: Option<&str>) -> bool {
    let Some(target) = expected_to else {
        return true;
    };
    if receipt["to"]
        .as_str()
        .map(|s| s.eq_ignore_ascii_case(target))
        .unwrap_or(false)
    {
        return true;
    }
    receipt["logs"]
        .as_array()
        .map(|logs| {
            logs.iter().any(|log| {
                log["address"]
                    .as_str()
                    .map(|s| s.eq_ignore_ascii_case(target))
                    .unwrap_or(false)
            })
        })
        .unwrap_or(false)
}

fn parse_hex_u64(v: &Value) -> Option<u64> {
    v.as_str()
        .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct QueueSnapshot {
    pending: VecDeque<SettlementJob>,
    dead_letters: Vec<SettlementJob>,
}

#[derive(Default)]
pub struct SettlementQueue {
    pending: Mutex<VecDeque<SettlementJob>>,
    dead_letters: Mutex<Vec<SettlementJob>>,
    persist_path: Option<PathBuf>,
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
            persist_path: Some(path_buf),
        })
    }

    fn persist(&self) -> Result<(), PaySwitchError> {
        let Some(ref path) = self.persist_path else {
            return Ok(());
        };
        let snap = QueueSnapshot {
            pending: self.pending.lock().clone(),
            dead_letters: self.dead_letters.lock().clone(),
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
        Ok(())
    }

    pub fn enqueue(&self, job: SettlementJob) {
        self.pending.lock().push_back(job);
        let _ = self.persist();
    }

    pub fn try_enqueue(&self, job: SettlementJob) -> Result<(), PaySwitchError> {
        self.pending.lock().push_back(job);
        self.persist()
    }

    pub fn pending_len(&self) -> usize {
        self.pending.lock().len()
    }

    pub fn dead_letter_len(&self) -> usize {
        self.dead_letters.lock().len()
    }

    pub fn drain_dead_letters(&self) -> Vec<SettlementJob> {
        let drained = std::mem::take(&mut *self.dead_letters.lock());
        let _ = self.persist();
        drained
    }

    /// Processes all currently queued confirmation jobs using the supplied RPC clients.
    ///
    /// - Never aborts the tick on a single job failure; failed/mismatched jobs go to dead-letter.
    /// - Never auto-voids on RPC/network errors or missing transactions (requires manual review).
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
                        Some(client) => client.call("getrawtransaction", json!([txid, true]), 1).await,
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
                                    // Payout destination/amount mismatch: move to dead-letter without committing.
                                    self.dead_letters.lock().push(job);
                                } else if ledger.commit_hold(*hold_transfer_id).is_ok() {
                                    committed += 1;
                                } else {
                                    self.dead_letters.lock().push(job);
                                }
                            } else {
                                *attempts += 1;
                                if *attempts >= *max_attempts {
                                    let _ = ledger.void_hold(*hold_transfer_id);
                                    self.dead_letters.lock().push(job);
                                } else {
                                    self.pending.lock().push_back(job);
                                }
                            }
                        }
                        _ => {
                            // RPC failure or tx not found yet: never auto-void (could confirm later -> double-spend).
                            *attempts += 1;
                            if *attempts >= *max_attempts {
                                self.dead_letters.lock().push(job);
                            } else {
                                self.pending.lock().push_back(job);
                            }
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
                                    if !evm_receipt_matches_to(receipt, expected_to.as_deref()) {
                                        self.dead_letters.lock().push(job);
                                    } else if ledger.commit_hold(*hold_transfer_id).is_ok() {
                                        committed += 1;
                                    } else {
                                        self.dead_letters.lock().push(job);
                                    }
                                } else {
                                    *attempts += 1;
                                    if *attempts >= *max_attempts {
                                        // Low confirmations: dead-letter for manual review without voiding.
                                        self.dead_letters.lock().push(job);
                                    } else {
                                        self.pending.lock().push_back(job);
                                    }
                                }
                            } else {
                                *attempts += 1;
                                if *attempts >= *max_attempts {
                                    self.dead_letters.lock().push(job);
                                } else {
                                    self.pending.lock().push_back(job);
                                }
                            }
                        }
                        _ => {
                            // RPC error or receipt not mined yet: dead-letter without voiding.
                            *attempts += 1;
                            if *attempts >= *max_attempts {
                                self.dead_letters.lock().push(job);
                            } else {
                                self.pending.lock().push_back(job);
                            }
                        }
                    }
                }
            }
        }
        self.persist()?;
        Ok(committed)
    }
}
