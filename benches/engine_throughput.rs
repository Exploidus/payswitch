// Copyright (C) 2026 Rahad Bhuiya (Exploidus Labs) <rahadbhuiya2021@gmail.com>
// Licensed under the GNU AGPL-3.0-or-later with Dual Commercial Licensing terms.

use chrono::{Duration, Utc};
use criterion::{black_box, criterion_group, criterion_main, Criterion};
use payswitch::{AccountType, Amount, Currency, Ledger};
use std::sync::Arc;
use std::thread;

fn bench_ledger_transfers(c: &mut Criterion) {
    let ledger = Ledger::new();
    let usd = Currency::USD;

    let source = ledger.create_account(AccountType::Asset, usd);
    let dest = ledger.create_account(AccountType::Liability, usd);

    ledger
        .credit_inbound_settlement(source, Amount(1_000_000_000_000), usd)
        .unwrap();

    c.bench_function("ledger_transfer_throughput", |b| {
        b.iter(|| {
            ledger
                .execute_transfer(
                    black_box(source),
                    black_box(dest),
                    black_box(Amount(10)),
                    black_box(usd),
                )
                .unwrap();
        })
    });
}

fn bench_lock_contention_with_sweeper(c: &mut Criterion) {
    let ledger = Arc::new(Ledger::new());
    let usd = Currency::USD;
    let source = ledger.create_account(AccountType::Asset, usd);
    let dest = ledger.create_account(AccountType::Liability, usd);
    ledger
        .credit_inbound_settlement(source, Amount(10_000_000_000_000), usd)
        .unwrap();

    c.bench_function("lock_contention_4_writers_plus_sweeper", |b| {
        b.iter(|| {
            let mut handles = Vec::with_capacity(5);
            for _ in 0..4 {
                let l = Arc::clone(&ledger);
                handles.push(thread::spawn(move || {
                    for _ in 0..25 {
                        l.execute_transfer(source, dest, Amount(1), usd).unwrap();
                    }
                }));
            }
            {
                let l = Arc::clone(&ledger);
                handles.push(thread::spawn(move || {
                    let exp = Utc::now() + Duration::seconds(60);
                    for _ in 0..5 {
                        let _ = l.reserve_hold_with_ttl(source, dest, Amount(1), usd, exp);
                        let _ = l.sweep_expired_holds(Utc::now(), 16);
                    }
                }));
            }
            for h in handles {
                h.join().unwrap();
            }
        })
    });
}

criterion_group!(
    benches,
    bench_ledger_transfers,
    bench_lock_contention_with_sweeper
);
criterion_main!(benches);
