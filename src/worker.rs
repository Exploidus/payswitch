use std::collections::VecDeque;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::json;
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
    },
    EvmHoldConfirmation {
        hold_transfer_id: Uuid,
        tx_hash: String,
        required_confirmations: u64,
        attempts: u32,
        max_attempts: u32,
    },
}

pub struct SettlementQueue {
    pending: Mutex<VecDeque<SettlementJob>>,
    dead_letters: Mutex<Vec<SettlementJob>>,
}

impl SettlementQueue {
    pub fn new() -> Self {
        Self {
            pending: Mutex::new(VecDeque::new()),
            dead_letters: Mutex::new(Vec::new()),
        }
    }

    pub fn enqueue(&self, job: SettlementJob) {
        self.pending.lock().push_back(job);
    }

    pub fn pending_len(&self) -> usize {
        self.pending.lock().len()
    }

    pub fn dead_letter_len(&self) -> usize {
        self.dead_letters.lock().len()
    }

    pub fn drain_dead_letters(&self) -> Vec<SettlementJob> {
        std::mem::take(&mut *self.dead_letters.lock())
    }

    /// Processes all currently queued confirmation jobs using the supplied RPC clients.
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
                } => {
                    let confs = if let Some(client) = btc_client {
                        client
                            .call("getrawtransaction", json!([txid, true]), 1)
                            .await
                            .ok()
                            .and_then(|v| v["result"]["confirmations"].as_u64())
                            .unwrap_or(0) as u32
                    } else {
                        0
                    };
                    if confs >= *required_confirmations {
                        ledger.commit_hold(*hold_transfer_id)?;
                        committed += 1;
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
                SettlementJob::EvmHoldConfirmation {
                    hold_transfer_id,
                    tx_hash,
                    required_confirmations,
                    attempts,
                    max_attempts,
                } => {
                    let ok = if let Some(client) = evm_client {
                        client
                            .get_transaction_receipt(tx_hash)
                            .await
                            .ok()
                            .map(|v| {
                                let status_ok = v["result"]["status"].as_str() == Some("0x1");
                                let confs = v["result"]["confirmations"]
                                    .as_u64()
                                    .unwrap_or(if status_ok { *required_confirmations } else { 0 });
                                status_ok && confs >= *required_confirmations
                            })
                            .unwrap_or(false)
                    } else {
                        false
                    };
                    if ok {
                        ledger.commit_hold(*hold_transfer_id)?;
                        committed += 1;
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
            }
        }
        Ok(committed)
    }
}
