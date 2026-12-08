use parking_lot::RwLock;
use serde::{Deserialize, Serialize};

use crate::ledger::Ledger;
use crate::wal::{replay_wal_records, WalRecord};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplicatedEntry {
    pub seq: u64,
    pub record: WalRecord,
}

/// Primary-to-replica ordered WAL replication stream.
pub struct ReplicationFeed {
    entries: RwLock<Vec<ReplicatedEntry>>,
}

impl ReplicationFeed {
    pub fn new() -> Self {
        Self {
            entries: RwLock::new(Vec::new()),
        }
    }

    pub fn publish(&self, record: WalRecord) -> u64 {
        let mut guard = self.entries.write();
        let seq = guard.len() as u64 + 1;
        guard.push(ReplicatedEntry { seq, record });
        seq
    }

    pub fn fetch_since(&self, after_seq: u64) -> Vec<ReplicatedEntry> {
        self.entries
            .read()
            .iter()
            .filter(|e| e.seq > after_seq)
            .cloned()
            .collect()
    }
}

/// Standby replica ledger that catches up deterministically from a primary `ReplicationFeed`.
pub struct ReplicaLedger {
    pub ledger: Ledger,
    last_applied_seq: RwLock<u64>,
}

impl ReplicaLedger {
    pub fn new() -> Self {
        Self {
            ledger: Ledger::new(),
            last_applied_seq: RwLock::new(0),
        }
    }

    pub fn sync_from_feed(&self, feed: &ReplicationFeed) -> usize {
        let mut seq_guard = self.last_applied_seq.write();
        let delta = feed.fetch_since(*seq_guard);
        let count = delta.len();
        if count == 0 {
            return 0;
        }
        let records: Vec<WalRecord> = delta.iter().map(|e| e.record.clone()).collect();
        replay_wal_records(&self.ledger, &records);
        *seq_guard = delta.last().map(|e| e.seq).unwrap_or(*seq_guard);
        count
    }

    pub fn last_seq(&self) -> u64 {
        *self.last_applied_seq.read()
    }
}
