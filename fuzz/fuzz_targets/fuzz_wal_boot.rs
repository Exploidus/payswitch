#![no_main]

use libfuzzer_sys::fuzz_target;
use payswitch::wal::boot_durable_ledger;
use std::fs::OpenOptions;
use std::io::Write;
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fuzz_target!(|data: &[u8]| {
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "payswitch_fuzz_wal_{}_{id}.wal",
        std::process::id()
    ));
    if let Ok(mut f) = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&path)
    {
        let _ = f.write_all(data);
        let _ = f.sync_all();
    }
    let _ = boot_durable_ledger(&path, b"fuzz-snapshot-key-16b");
    let _ = std::fs::remove_file(&path);
});
