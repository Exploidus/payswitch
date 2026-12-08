use std::collections::VecDeque;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};

use crate::error::PaySwitchError;
use crate::ledger::Ledger;
use crate::wal::{replay_wal_records, WalRecord};

const MAX_FEED_ENTRIES: usize = 100_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplicatedEntry {
    pub seq: u64,
    pub record: WalRecord,
}

/// Primary-to-replica ordered WAL replication stream with bounded memory and O(log n) lookup.
pub struct ReplicationFeed {
    entries: RwLock<VecDeque<ReplicatedEntry>>,
    next_seq: RwLock<u64>,
}

impl Default for ReplicationFeed {
    fn default() -> Self {
        Self::new()
    }
}

impl ReplicationFeed {
    pub fn new() -> Self {
        Self {
            entries: RwLock::new(VecDeque::new()),
            next_seq: RwLock::new(1),
        }
    }

    pub fn publish(&self, record: WalRecord) -> u64 {
        let mut seq_guard = self.next_seq.write();
        let seq = *seq_guard;
        *seq_guard += 1;
        let mut guard = self.entries.write();
        if guard.len() >= MAX_FEED_ENTRIES {
            guard.pop_front();
        }
        guard.push_back(ReplicatedEntry { seq, record });
        seq
    }

    pub fn fetch_since(&self, after_seq: u64) -> Vec<ReplicatedEntry> {
        let guard = self.entries.read();
        let idx = guard.partition_point(|e| e.seq <= after_seq);
        guard.iter().skip(idx).cloned().collect()
    }
}

/// Standby replica ledger that catches up deterministically from a primary `ReplicationFeed`.
pub struct ReplicaLedger {
    pub ledger: Ledger,
    last_applied_seq: RwLock<u64>,
}

impl Default for ReplicaLedger {
    fn default() -> Self {
        Self::new()
    }
}

impl ReplicaLedger {
    pub fn new() -> Self {
        Self {
            ledger: Ledger::new(),
            last_applied_seq: RwLock::new(0),
        }
    }

    pub fn sync_from_feed(&self, feed: &ReplicationFeed) -> Result<usize, PaySwitchError> {
        let mut seq_guard = self.last_applied_seq.write();
        let delta = feed.fetch_since(*seq_guard);
        let count = delta.len();
        if count == 0 {
            return Ok(0);
        }
        let records: Vec<WalRecord> = delta.iter().map(|e| e.record.clone()).collect();
        replay_wal_records(&self.ledger, &records)?;
        *seq_guard = delta.last().map(|e| e.seq).unwrap_or(*seq_guard);
        Ok(count)
    }

    pub fn last_seq(&self) -> u64 {
        *self.last_applied_seq.read()
    }
}
