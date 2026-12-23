// Copyright (C) 2026 Rahad Bhuiya (Exploidus Labs) <rahadbhuiya2021@gmail.com>
// Licensed under the GNU AGPL-3.0-or-later with Dual Commercial Licensing terms.

use crc32fast::Hasher as Crc32Hasher;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use uuid::Uuid;

use crate::currency::Currency;
use crate::error::PaySwitchError;
use crate::ledger::{AccountType, Amount, Transfer};

const WAL_MAGIC: &[u8; 4] = b"PSWL";
/// Version 2: the CRC-32 now covers the length prefix as well as the payload.
const WAL_VERSION: u16 = 2;
const HEADER_LEN: usize = 6;
const FRAME_HEADER_LEN: usize = 8;
/// Upper bound for a single record; anything larger is treated as corruption.
const MAX_RECORD_LEN: usize = 16 * 1024 * 1024;

/// A serialized operation recorded in the Write-Ahead Log before it is applied in memory.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum WalRecord {
    CreateAccount {
        id: Uuid,
        account_type: AccountType,
        currency: Currency,
    },
    CreditInbound {
        account_id: Uuid,
        amount: Amount,
        currency: Currency,
    },
    CreditInboundWithKey {
        key: String,
        account_id: Uuid,
        amount: Amount,
        currency: Currency,
    },
    /// A committed transfer, recorded exactly as executed (id, timestamp and hashes included).
    Transfer(Transfer),
    TransferWithKey {
        key: String,
        transfer: Transfer,
    },
    /// Several committed legs from one debit account, applied atomically.
    Batch(Vec<Transfer>),
    /// A pending hold (reservation).
    Hold(Transfer),
    CommitHold {
        transfer_id: Uuid,
    },
    VoidHold {
        transfer_id: Uuid,
    },
    SetAccountActive {
        id: Uuid,
        active: bool,
    },
    /// A hold commit and its platform-fee transfer, journaled as ONE record so a crash or a
    /// failed write can never commit the hold without the fee (or the reverse).
    CommitHoldWithFee {
        transfer_id: Uuid,
        fee: Transfer,
    },
    /// Marks the start of a WAL that was compacted right after the snapshot with the same id.
    Checkpoint {
        id: Uuid,
    },
    /// Batch-voids expired holds in one WAL record.
    SweepExpiredHolds {
        transfer_ids: Vec<Uuid>,
    },
    /// Idempotent outbound rail dispatch record for crash recovery.
    RecordOutboundDispatch {
        key: String,
        transfer_id: Uuid,
        rail: String,
        external_ref: String,
        confirmed: bool,
    },
}

struct Inner {
    file: File,
    /// Length in bytes of the valid log; used to roll back a failed append.
    len: u64,
    /// Id of the checkpoint marker this WAL file starts with (if it was compacted by `checkpoint`).
    checkpoint_id: Option<Uuid>,
}

/// Durable, crash-consistent Write-Ahead Log backed by an append-only binary file.
///
/// Frame layout: `[len: u32 BE][crc32(len || payload): u32 BE][payload: JSON]`.
pub struct WriteAheadLog {
    path: PathBuf,
    inner: Mutex<Inner>,
}

fn io_err(ctx: &str, e: std::io::Error) -> PaySwitchError {
    PaySwitchError::Internal(format!("{}: {}", ctx, e))
}

fn be_u32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

fn frame_crc(len_bytes: &[u8], payload: &[u8]) -> u32 {
    let mut h = Crc32Hasher::new();
    h.update(len_bytes);
    h.update(payload);
    h.finalize()
}

fn encode_frame(record: &WalRecord) -> Result<Vec<u8>, PaySwitchError> {
    let payload = serde_json::to_vec(record)
        .map_err(|e| PaySwitchError::Internal(format!("Serialization error: {}", e)))?;
    if payload.len() > MAX_RECORD_LEN {
        return Err(PaySwitchError::Internal("WAL record too large".into()));
    }
    let len_bytes = (payload.len() as u32).to_be_bytes();
    let checksum = frame_crc(&len_bytes, &payload);
    // Single contiguous buffer so a crash can only leave a torn tail, never an interleaved frame.
    let mut frame = Vec::with_capacity(FRAME_HEADER_LEN + payload.len());
    frame.extend_from_slice(&len_bytes);
    frame.extend_from_slice(&checksum.to_be_bytes());
    frame.extend_from_slice(&payload);
    Ok(frame)
}

fn sync_parent_dir(path: &Path) {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
    }
}

fn write_header(file: &mut File) -> Result<(), PaySwitchError> {
    let mut header = Vec::with_capacity(HEADER_LEN);
    header.extend_from_slice(WAL_MAGIC);
    header.extend_from_slice(&WAL_VERSION.to_be_bytes());
    file.write_all(&header)
        .map_err(|e| io_err("Failed to write WAL header", e))?;
    file.sync_data()
        .map_err(|e| io_err("Failed to sync WAL header", e))
}

fn check_header(bytes: &[u8]) -> Result<(), PaySwitchError> {
    if bytes.len() < HEADER_LEN || &bytes[..4] != WAL_MAGIC {
        return Err(PaySwitchError::Internal(
            "Invalid WAL magic signature".into(),
        ));
    }
    let version = u16::from_be_bytes([bytes[4], bytes[5]]);
    if version != WAL_VERSION {
        return Err(PaySwitchError::Internal(format!(
            "Unsupported WAL version {} (expected {})",
            version, WAL_VERSION
        )));
    }
    Ok(())
}

impl WriteAheadLog {
    /// Opens or creates a Write-Ahead Log at the specified path.
    ///
    /// The file is opened in append mode, so new records always land after the
    /// existing ones. An existing file's header is validated.
    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self, PaySwitchError> {
        let path_buf = path.as_ref().to_path_buf();

        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path_buf)
            .map_err(|e| io_err("Failed to open WAL file", e))?;

        let mut len = file
            .metadata()
            .map_err(|e| io_err("Failed to stat WAL file", e))?
            .len();

        if len < HEADER_LEN as u64 {
            // New file, or a crash while the header itself was being written:
            // no record can exist yet, so (re)initialise.
            file.set_len(0)
                .map_err(|e| io_err("Failed to reset WAL file", e))?;
            write_header(&mut file)?;
            len = HEADER_LEN as u64;
        } else {
            let mut head = [0u8; HEADER_LEN];
            File::open(&path_buf)
                .and_then(|mut f| f.read_exact(&mut head))
                .map_err(|e| io_err("Failed to read WAL header", e))?;
            check_header(&head)?;
        }

        Ok(Self {
            path: path_buf,
            inner: Mutex::new(Inner {
                file,
                len,
                checkpoint_id: None,
            }),
        })
    }

    /// Appends a record and forces it to stable storage (`fdatasync`) before returning.
    pub fn append(&self, record: &WalRecord) -> Result<(), PaySwitchError> {
        let frame = encode_frame(record)?;

        let mut inner = self.inner.lock();
        let pos = inner.len;
        let result = inner
            .file
            .seek(SeekFrom::Start(pos))
            .and_then(|_| inner.file.write_all(&frame))
            .and_then(|_| inner.file.sync_data());
        match result {
            Ok(()) => {
                inner.len += frame.len() as u64;
                Ok(())
            }
            Err(e) => {
                // Best effort: drop any partial frame so later appends stay well-formed.
                let valid_len = inner.len;
                let _ = inner.file.set_len(valid_len);
                Err(io_err("WAL append failed", e))
            }
        }
    }

    /// Replays the WAL from the start and returns all valid records.
    ///
    /// A torn or corrupt *final* record (an interrupted append) is discarded and the
    /// file is truncated to the last good record. Corruption anywhere else is an error.
    pub fn recover(&self) -> Result<Vec<WalRecord>, PaySwitchError> {
        let mut inner = self.inner.lock();
        let data =
            std::fs::read(&self.path).map_err(|e| io_err("Failed to read WAL for replay", e))?;
        check_header(&data)?;

        let mut records = Vec::new();
        let mut pos = HEADER_LEN;
        let mut valid_end = HEADER_LEN;

        while pos < data.len() {
            if data.len() - pos < FRAME_HEADER_LEN {
                break; // torn frame header
            }
            let len = be_u32(&data[pos..pos + 4]) as usize;
            let expected = be_u32(&data[pos + 4..pos + 8]);
            if len > MAX_RECORD_LEN {
                return Err(PaySwitchError::Internal(format!(
                    "WAL corruption: implausible record length {} at offset {}",
                    len, pos
                )));
            }
            let body_start = pos + FRAME_HEADER_LEN;
            if data.len() - body_start < len {
                break; // torn payload
            }
            let payload = &data[body_start..body_start + len];
            let actual = frame_crc(&data[pos..pos + 4], payload);
            if actual != expected {
                if body_start + len == data.len() {
                    break; // last record never fully hit the disk
                }
                return Err(PaySwitchError::Internal(format!(
                    "WAL record corruption detected at offset {}! Checksum mismatch: expected {}, got {}",
                    pos, expected, actual
                )));
            }
            let record: WalRecord = serde_json::from_slice(payload).map_err(|e| {
                PaySwitchError::Internal(format!(
                    "WAL deserialization failed at offset {}: {}",
                    pos, e
                ))
            })?;
            records.push(record);
            pos = body_start + len;
            valid_end = pos;
        }

        if valid_end < data.len() {
            tracing::warn!(
                "WAL has {} trailing bytes from an interrupted write; truncating to {}",
                data.len() - valid_end,
                valid_end
            );
            inner
                .file
                .set_len(valid_end as u64)
                .map_err(|e| io_err("Failed to truncate torn WAL tail", e))?;
            inner
                .file
                .sync_data()
                .map_err(|e| io_err("Failed to sync truncated WAL", e))?;
        }
        inner.len = valid_end as u64;

        Ok(records)
    }

    /// Writes an HMAC-SHA256 signed ledger snapshot atomically (`tmp` + `fsync` + `rename`).
    pub fn write_signed_snapshot(
        &self,
        accounts: Vec<crate::ledger::Account>,
        merkle_tip: [u8; 32],
        signing_key: &[u8],
    ) -> Result<PathBuf, PaySwitchError> {
        let payload = SnapshotPayload {
            accounts,
            merkle_tip,
            created_at: chrono::Utc::now(),
            full_snapshot: None,
        };
        self.write_snapshot_payload(&payload, signing_key)
    }

    /// Writes a full HMAC-SHA256 signed ledger snapshot (accounts, transfers, holds, idempotency,
    /// Merkle tip, and `total_inbound`) atomically.
    pub fn write_full_snapshot(
        &self,
        snapshot: crate::ledger::LedgerSnapshot,
        signing_key: &[u8],
    ) -> Result<PathBuf, PaySwitchError> {
        let payload = SnapshotPayload {
            accounts: snapshot.accounts.clone(),
            merkle_tip: snapshot.merkle_tip,
            created_at: chrono::Utc::now(),
            full_snapshot: Some(snapshot),
        };
        self.write_snapshot_payload(&payload, signing_key)
    }

    fn write_snapshot_payload(
        &self,
        payload: &SnapshotPayload,
        signing_key: &[u8],
    ) -> Result<PathBuf, PaySwitchError> {
        let raw = serde_json::to_vec(payload)
            .map_err(|e| PaySwitchError::Internal(format!("Snapshot serialize failed: {}", e)))?;
        let signature_hex = crate::adapters::instant_mfs::hmac_sha256_hex(signing_key, &raw);
        let signed = SignedLedgerSnapshot {
            payload_json: String::from_utf8(raw)
                .map_err(|e| PaySwitchError::Internal(format!("UTF-8 snapshot error: {}", e)))?,
            signature_hex,
        };
        let snap_path = self.path.with_extension("snapshot.json");
        let tmp_path = self.path.with_extension("snapshot.json.tmp");
        let snap_bytes = serde_json::to_vec_pretty(&signed).map_err(|e| {
            PaySwitchError::Internal(format!("Signed snapshot encode failed: {}", e))
        })?;
        {
            let mut f =
                File::create(&tmp_path).map_err(|e| io_err("Failed to create temp snapshot", e))?;
            f.write_all(&snap_bytes)
                .map_err(|e| io_err("Failed to write temp snapshot", e))?;
            f.sync_data()
                .map_err(|e| io_err("Failed to sync temp snapshot", e))?;
        }
        std::fs::rename(&tmp_path, &snap_path)
            .map_err(|e| io_err("Failed to atomically replace snapshot", e))?;
        if let Some(parent) = snap_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            if let Ok(dir) = File::open(parent) {
                let _ = dir.sync_all();
            }
        }
        Ok(snap_path)
    }

    /// Loads and verifies an HMAC-SHA256 signed ledger snapshot.
    pub fn load_signed_snapshot(
        &self,
        signing_key: &[u8],
    ) -> Result<SnapshotPayload, PaySwitchError> {
        let snap_path = self.path.with_extension("snapshot.json");
        let raw = std::fs::read(&snap_path)
            .map_err(|e| PaySwitchError::Internal(format!("Failed to read snapshot: {}", e)))?;
        let signed: SignedLedgerSnapshot = serde_json::from_slice(&raw)
            .map_err(|e| PaySwitchError::Internal(format!("Snapshot decode failed: {}", e)))?;
        if !crate::adapters::instant_mfs::verify_hmac_sha256_hex(
            signing_key,
            signed.payload_json.as_bytes(),
            &signed.signature_hex,
        ) {
            return Err(PaySwitchError::Internal(
                "Signed snapshot HMAC-SHA256 verification failed".into(),
            ));
        }
        serde_json::from_str(&signed.payload_json)
            .map_err(|e| PaySwitchError::Internal(format!("Snapshot payload decode failed: {}", e)))
    }

    /// Atomically compacts the WAL file back to a fresh header (`tmp` + `fsync` + `rename`).
    pub fn compact(&self) -> Result<(), PaySwitchError> {
        let mut inner = self.inner.lock();
        let tmp_path = self.path.with_extension("wal.compact.tmp");
        {
            let mut tmp_file = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .open(&tmp_path)
                .map_err(|e| io_err("Failed to create temp WAL for compaction", e))?;
            write_header(&mut tmp_file)?;
        }
        std::fs::rename(&tmp_path, &self.path)
            .map_err(|e| io_err("Failed to atomically replace WAL during compaction", e))?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&self.path)
            .map_err(|e| io_err("Failed to reopen compacted WAL", e))?;
        inner.file = file;
        inner.len = HEADER_LEN as u64;
        inner.checkpoint_id = None;
        sync_parent_dir(&self.path);
        Ok(())
    }

    /// Id of the checkpoint marker this WAL currently starts with, if any.
    pub fn checkpoint_id(&self) -> Option<Uuid> {
        self.inner.lock().checkpoint_id
    }

    fn set_checkpoint_id(&self, id: Option<Uuid>) {
        self.inner.lock().checkpoint_id = id;
    }

    /// Atomically replaces the WAL with a fresh file that contains only the header and a
    /// `Checkpoint { id }` marker (`tmp` + `fsync` + `rename` + directory `fsync`).
    pub fn compact_with_checkpoint(&self, id: Uuid) -> Result<(), PaySwitchError> {
        let frame = encode_frame(&WalRecord::Checkpoint { id })?;
        let mut inner = self.inner.lock();
        let tmp_path = self.path.with_extension("wal.compact.tmp");
        {
            let mut tmp_file = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .open(&tmp_path)
                .map_err(|e| io_err("Failed to create temp WAL for compaction", e))?;
            write_header(&mut tmp_file)?;
            tmp_file
                .write_all(&frame)
                .map_err(|e| io_err("Failed to write checkpoint marker", e))?;
            tmp_file
                .sync_data()
                .map_err(|e| io_err("Failed to sync compacted WAL", e))?;
        }
        std::fs::rename(&tmp_path, &self.path)
            .map_err(|e| io_err("Failed to atomically replace WAL during compaction", e))?;
        sync_parent_dir(&self.path);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&self.path)
            .map_err(|e| io_err("Failed to reopen compacted WAL", e))?;
        inner.file = file;
        inner.len = (HEADER_LEN + frame.len()) as u64;
        inner.checkpoint_id = Some(id);
        Ok(())
    }

    /// Writes a full signed snapshot and compacts the WAL behind it as one checkpoint.
    ///
    /// The caller MUST hold the ledger quiescent (the ledger's `checkpoint` does, by keeping its
    /// state lock) so the snapshot covers exactly the records currently in this WAL. The snapshot
    /// carries a fresh checkpoint id and the id of the previous one, which lets boot tell the
    /// crash window "snapshot written, WAL not yet compacted" apart from a stale snapshot.
    pub fn checkpoint(
        &self,
        mut snapshot: crate::ledger::LedgerSnapshot,
        signing_key: &[u8],
    ) -> Result<PathBuf, PaySwitchError> {
        let id = Uuid::new_v4();
        snapshot.previous_checkpoint_id = self.checkpoint_id();
        snapshot.checkpoint_id = Some(id);
        let path = self.write_full_snapshot(snapshot, signing_key)?;
        self.compact_with_checkpoint(id)?;
        Ok(path)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotPayload {
    pub accounts: Vec<crate::ledger::Account>,
    pub merkle_tip: [u8; 32],
    pub created_at: chrono::DateTime<chrono::Utc>,
    #[serde(default)]
    pub full_snapshot: Option<crate::ledger::LedgerSnapshot>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedLedgerSnapshot {
    pub payload_json: String,
    pub signature_hex: String,
}

/// Applies a slice of WAL records sequentially to a ledger, failing fast on any invalid record.
pub fn replay_wal_records(
    ledger: &crate::ledger::Ledger,
    records: &[WalRecord],
) -> Result<(), PaySwitchError> {
    for record in records {
        ledger.apply_wal_record(record.clone())?;
    }
    Ok(())
}

fn boot_core(
    wal_path: &Path,
    snapshot_key: &[u8],
) -> Result<(crate::ledger::Ledger, WriteAheadLog), PaySwitchError> {
    let wal = WriteAheadLog::open(wal_path)?;
    let ledger = crate::ledger::Ledger::new();
    let snap_path = wal_path.with_extension("snapshot.json");
    let mut snapshot_ids: Option<(Uuid, Option<Uuid>)> = None;
    if snap_path.exists() {
        let snap = wal.load_signed_snapshot(snapshot_key)?;
        match snap.full_snapshot {
            Some(full) => {
                if let Some(id) = full.checkpoint_id {
                    snapshot_ids = Some((id, full.previous_checkpoint_id));
                }
                ledger.restore_full_snapshot(full);
                // The snapshot is authenticated, but never boot a ledger that violates double-entry.
                if !ledger.verify_ledger_invariants() {
                    return Err(PaySwitchError::Internal(
                        "restored snapshot violates ledger invariants".into(),
                    ));
                }
            }
            None => ledger.restore_snapshot(snap.accounts, snap.merkle_tip),
        }
    }
    let records = wal.recover()?;
    let first_marker = match records.first() {
        Some(WalRecord::Checkpoint { id }) => Some(*id),
        _ => None,
    };
    let to_replay: &[WalRecord] = match snapshot_ids {
        None => {
            if first_marker.is_some() {
                return Err(PaySwitchError::Internal(
                    "WAL was compacted at a checkpoint but no matching full snapshot was found; \
                     refusing to boot with partial state"
                        .into(),
                ));
            }
            &records
        }
        Some((id, prev)) => match records.first() {
            None => &records[..0],
            Some(WalRecord::Checkpoint { id: wid }) if *wid == id => {
                wal.set_checkpoint_id(Some(id));
                &records[1..]
            }
            Some(WalRecord::Checkpoint { id: wid }) if Some(*wid) == prev => {
                // Crash after the snapshot was written but before the WAL was compacted:
                // every record in this WAL is already inside the snapshot.
                wal.compact_with_checkpoint(id)?;
                &records[..0]
            }
            Some(WalRecord::Checkpoint { .. }) => {
                return Err(PaySwitchError::Internal(
                    "snapshot and WAL belong to different checkpoints (stale or mismatched snapshot)"
                        .into(),
                ));
            }
            Some(_) if prev.is_none() => {
                wal.compact_with_checkpoint(id)?;
                &records[..0]
            }
            Some(_) => {
                return Err(PaySwitchError::Internal(
                    "WAL is missing the checkpoint marker its snapshot expects".into(),
                ));
            }
        },
    };
    replay_wal_records(&ledger, to_replay)?;
    Ok((ledger, wal))
}

/// Boots a `Ledger` from any verified signed snapshot followed by the WAL records written after it.
/// Fails closed if an existing snapshot is corrupt/forged, mismatched with the WAL, or any record
/// fails replay. The returned ledger is NOT attached to the WAL (callers decide); use
/// [`boot_durable_ledger`] for a ledger that journals new writes.
pub fn boot_ledger_from_wal<P: AsRef<Path>>(
    wal_path: P,
    snapshot_key: &[u8],
) -> Result<(crate::ledger::Ledger, WriteAheadLog), PaySwitchError> {
    boot_core(wal_path.as_ref(), snapshot_key)
}

/// Like [`boot_ledger_from_wal`], but attaches the WAL so every later mutation is journaled
/// (write-ahead) and checkpoints can be taken with `Ledger::checkpoint`.
pub fn boot_durable_ledger<P: AsRef<Path>>(
    wal_path: P,
    snapshot_key: &[u8],
) -> Result<(crate::ledger::Ledger, std::sync::Arc<WriteAheadLog>), PaySwitchError> {
    let (ledger, wal) = boot_core(wal_path.as_ref(), snapshot_key)?;
    let wal = std::sync::Arc::new(wal);
    ledger.attach_wal(wal.clone());
    Ok((ledger, wal))
}
