use proptest::prelude::*;
use std::fs::OpenOptions;
use std::io::Write;
use std::time::{SystemTime, UNIX_EPOCH};

use payswitch::currency::Currency;
use payswitch::ledger::{AccountType, Amount, Ledger};
use payswitch::wal::boot_durable_ledger;

#[derive(Debug, Clone)]
enum Op {
    Transfer(usize, usize, u64),
    Hold(usize, usize, u64),
    Commit(usize),
    Void(usize),
}

fn op_strategy() -> impl Strategy<Value = Op> {
    prop_oneof![
        (0..4usize, 0..4usize, 1u64..=5_000u64).prop_map(|(a, b, amt)| Op::Transfer(a, b, amt)),
        (0..4usize, 0..4usize, 1u64..=5_000u64).prop_map(|(a, b, amt)| Op::Hold(a, b, amt)),
        (0..16usize).prop_map(Op::Commit),
        (0..16usize).prop_map(Op::Void),
    ]
}

proptest! {
    #[test]
    fn random_transfer_hold_commit_void_preserves_ledger_invariants(
        ops in prop::collection::vec(op_strategy(), 1..80)
    ) {
        let ledger = Ledger::new();
        let a0 = ledger.create_account(AccountType::Asset, Currency::USD);
        let a1 = ledger.create_account(AccountType::Liability, Currency::USD);
        let a2 = ledger.create_account(AccountType::Equity, Currency::USD);
        let a3 = ledger.create_account(AccountType::SettlementEscrow, Currency::USD);
        let accts = [a0, a1, a2, a3];

        let initial_seed: u128 = 100_000;
        for &acc in &accts {
            ledger
                .credit_inbound_settlement(acc, Amount(initial_seed), Currency::USD)
                .unwrap();
        }
        let expected_total = initial_seed * 4;
        let mut open_holds = Vec::new();

        for op in ops {
            match op {
                Op::Transfer(i, j, amt) => {
                    let _ = ledger.execute_transfer(
                        accts[i],
                        accts[j],
                        Amount(amt as u128),
                        Currency::USD,
                    );
                }
                Op::Hold(i, j, amt) => {
                    if let Ok(tr) = ledger.reserve_hold(
                        accts[i],
                        accts[j],
                        Amount(amt as u128),
                        Currency::USD,
                    ) {
                        open_holds.push(tr.id);
                    }
                }
                Op::Commit(idx) => {
                    if !open_holds.is_empty() {
                        let id = open_holds.swap_remove(idx % open_holds.len());
                        let _ = ledger.commit_hold(id);
                    }
                }
                Op::Void(idx) => {
                    if !open_holds.is_empty() {
                        let id = open_holds.swap_remove(idx % open_holds.len());
                        let _ = ledger.void_hold(id);
                    }
                }
            }
            prop_assert!(ledger.verify_ledger_invariants());
            let sum: u128 = ledger
                .export_accounts()
                .iter()
                .map(|a| a.settled_balance.0)
                .sum();
            prop_assert_eq!(sum, expected_total);
        }
    }
}

#[test]
fn wal_crash_recovery_preserves_committed_state_and_rejects_corrupt_tail() {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let wal_path = std::env::temp_dir().join(format!("payswitch_crash_{nanos}.wal"));
    let snap_key = b"test-snapshot-key-16b";

    let (id_a, id_b, committed_tip) = {
        let (ledger, _wal) = boot_durable_ledger(&wal_path, snap_key).unwrap();
        let a = ledger.create_account(AccountType::Asset, Currency::USD);
        let b = ledger.create_account(AccountType::Liability, Currency::USD);
        ledger
            .credit_inbound_settlement(a, Amount(10_000), Currency::USD)
            .unwrap();
        ledger
            .execute_transfer(a, b, Amount(2_500), Currency::USD)
            .unwrap();
        let hold = ledger
            .reserve_hold(a, b, Amount(1_000), Currency::USD)
            .unwrap();
        ledger.commit_hold(hold.id).unwrap();
        (a, b, ledger.audit_chain_tip())
    };

    // Simulate a torn / partial WAL write at EOF from a sudden process crash.
    {
        let mut f = OpenOptions::new().append(true).open(&wal_path).unwrap();
        f.write_all(&[0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02]).unwrap();
        f.sync_all().unwrap();
    }

    // Booting from a WAL with a torn trailing write must safely discard the incomplete
    // tail and recover the exact committed state up to the last valid frame.
    let (recovered, _wal2) = boot_durable_ledger(&wal_path, snap_key)
        .expect("torn trailing WAL write should be truncated to last valid frame");
    assert!(recovered.verify_ledger_invariants());
    assert_eq!(
        recovered.get_account(id_a).unwrap().settled_balance.0,
        6_500
    );
    assert_eq!(
        recovered.get_account(id_b).unwrap().settled_balance.0,
        3_500
    );
    assert_eq!(recovered.audit_chain_tip(), committed_tip);

    // Mid-log corruption (not a torn EOF tail) must still be rejected fail-closed.
    drop(_wal2);
    {
        use std::io::{Seek, SeekFrom};
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&wal_path)
            .unwrap();
        let len = f.metadata().unwrap().len();
        assert!(len > 40, "WAL must contain committed frames");
        f.seek(SeekFrom::Start(len / 2)).unwrap();
        f.write_all(&[0xFF, 0xFF, 0xFF, 0xFF]).unwrap();
        f.sync_all().unwrap();
    }
    assert!(
        boot_durable_ledger(&wal_path, snap_key).is_err(),
        "mid-log WAL corruption must fail closed"
    );

    let _ = std::fs::remove_file(&wal_path);
}
