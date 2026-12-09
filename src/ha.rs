use std::collections::VecDeque;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};

use crate::error::PaySwitchError;
use crate::ledger::Ledger;
use crate::wal::WalRecord;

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

    /// Like `fetch_since`, but fails if entries after `after_seq` were already evicted from the
    /// bounded feed (a silent gap would make a replica diverge), and caps the batch at `limit`.
    pub fn fetch_since_checked(
        &self,
        after_seq: u64,
        limit: usize,
    ) -> Result<Vec<ReplicatedEntry>, PaySwitchError> {
        let guard = self.entries.read();
        if let Some(front) = guard.front() {
            if front.seq > after_seq.saturating_add(1) {
                return Err(PaySwitchError::Internal(format!(
                    "replication gap: oldest retained seq is {}, requested after {}",
                    front.seq, after_seq
                )));
            }
        }
        let idx = guard.partition_point(|e| e.seq <= after_seq);
        Ok(guard.iter().skip(idx).take(limit).cloned().collect())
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

    /// Applies every record after `last_seq`, in order. Progress is recorded per record, so a
    /// failure never re-applies records that already succeeded; a gap in the feed is an error.
    pub fn sync_from_feed(&self, feed: &ReplicationFeed) -> Result<usize, PaySwitchError> {
        let mut seq_guard = self.last_applied_seq.write();
        let delta = feed.fetch_since_checked(*seq_guard, usize::MAX)?;
        let mut applied = 0usize;
        for entry in delta {
            if entry.seq != *seq_guard + 1 {
                return Err(PaySwitchError::Internal(format!(
                    "replication gap: expected seq {}, got {}",
                    *seq_guard + 1,
                    entry.seq
                )));
            }
            self.ledger.apply_wal_record(entry.record)?;
            *seq_guard = entry.seq;
            applied += 1;
        }
        Ok(applied)
    }

    pub fn last_seq(&self) -> u64 {
        *self.last_applied_seq.read()
    }
}
