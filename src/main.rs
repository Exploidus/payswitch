// Copyright (C) 2026 Rahad Bhuiya (Exploidus Labs) <rahadbhuiya2021@gmail.com>
// Licensed under the GNU AGPL-3.0-or-later with Dual Commercial Licensing terms.

use payswitch::adapters::bitcoin::BtcNetwork;
use payswitch::adapters::instant_mfs::InstantRail;
use payswitch::adapters::mpesa_momo::{parse_mpesa_statement_csv, parse_mtn_momo_statement_csv};
use payswitch::adapters::transport::{BitcoindRpcClient, EvmJsonRpcClient};
use payswitch::auth::{ApiRole, AuthRegistry, RateLimiter};
use payswitch::metrics::{reconcile_statement, StatementEntry};
use payswitch::server::create_protected_router;
use payswitch::wal::boot_durable_ledger;
use payswitch::worker::SettlementQueue;
use payswitch::{
    create_router, AccountType, Amount, AppState, ComplianceEngine, CompliancePolicy, Currency,
    Ledger, WriteAheadLog,
};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tracing::{info, warn, Level};
use tracing_subscriber::FmtSubscriber;
use uuid::Uuid;

/// Fixed IDs so the optional demo accounts are created once and survive restarts via the WAL.
const DEMO_NOSTRO_ID: u128 = 0x5041_5953_5749_5443_4800_0000_0000_0001;
const DEMO_REVENUE_ID: u128 = 0x5041_5953_5749_5443_4800_0000_0000_0002;
const DEMO_MERCHANT_ID: u128 = 0x5041_5953_5749_5443_4800_0000_0000_0003;

const MIN_API_KEY_LEN: usize = 16;

fn env_flag(name: &str) -> bool {
    matches!(
        std::env::var(name).as_deref(),
        Ok("1") | Ok("true") | Ok("TRUE") | Ok("yes")
    )
}

fn parse_btc_network(value: &str) -> Result<BtcNetwork, String> {
    match value.to_ascii_lowercase().as_str() {
        "mainnet" => Ok(BtcNetwork::Mainnet),
        "testnet" => Ok(BtcNetwork::Testnet),
        "regtest" => Ok(BtcNetwork::Regtest),
        other => Err(format!(
            "PAYSWITCH_BTC_NETWORK must be mainnet, testnet or regtest (got '{}')",
            other
        )),
    }
}

fn run_reconcile_cli(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let mut wal_path =
        std::env::var("PAYSWITCH_WAL_PATH").unwrap_or_else(|_| "payswitch.wal".to_string());
    let mut statement_path: Option<String> = None;
    let mut provider = "json".to_string();
    let mut currency_str = "KES".to_string();
    let mut format = "csv".to_string();
    let mut out_path: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--wal" if i + 1 < args.len() => {
                wal_path = args[i + 1].clone();
                i += 2;
            }
            "--statement" if i + 1 < args.len() => {
                statement_path = Some(args[i + 1].clone());
                i += 2;
            }
            "--provider" if i + 1 < args.len() => {
                provider = args[i + 1].to_ascii_lowercase();
                i += 2;
            }
            "--currency" if i + 1 < args.len() => {
                currency_str = args[i + 1].to_ascii_uppercase();
                i += 2;
            }
            "--format" if i + 1 < args.len() => {
                format = args[i + 1].to_ascii_lowercase();
                i += 2;
            }
            "--out" if i + 1 < args.len() => {
                out_path = Some(args[i + 1].clone());
                i += 2;
            }
            "--help" | "-h" => {
                println!(
                    "Usage: payswitch-node reconcile --wal <path> --statement <file> [--provider mpesa|momo|json] [--currency KES] [--format csv|json] [--out <file>]"
                );
                return Ok(());
            }
            other => return Err(format!("unknown reconcile flag '{}'", other).into()),
        }
    }

    let stmt_file = statement_path.ok_or("missing required --statement <file> argument")?;
    let raw = std::fs::read_to_string(&stmt_file)?;
    let currency = match currency_str.as_str() {
        "USD" => Currency::USD,
        "EUR" => Currency::EUR,
        "GBP" => Currency::GBP,
        "BDT" => Currency::BDT,
        "SGD" => Currency::SGD,
        "KES" => Currency::KES,
        "UGX" => Currency::UGX,
        "TZS" => Currency::TZS,
        "GHS" => Currency::GHS,
        "USDC" => Currency::USDC,
        "BTC" => Currency::BTC,
        other => return Err(format!("unsupported currency '{}'", other).into()),
    };

    let entries: Vec<StatementEntry> = match provider.as_str() {
        "mpesa" => parse_mpesa_statement_csv(&raw, currency)?,
        "momo" => parse_mtn_momo_statement_csv(&raw)?,
        "json" => serde_json::from_str(&raw)?,
        other => {
            return Err(format!(
                "unsupported provider '{}' (expected mpesa|momo|json)",
                other
            )
            .into())
        }
    };

    let ledger = Ledger::new();
    let wal = WriteAheadLog::open(&wal_path)?;
    for record in wal.recover()? {
        ledger.apply_wal_record(record)?;
    }

    let diff = reconcile_statement(&ledger, &entries);
    let rendered = match format.as_str() {
        "json" => diff.to_json_pretty(),
        "csv" => diff.to_csv(),
        other => return Err(format!("unsupported format '{}' (expected csv|json)", other).into()),
    };

    if let Some(path) = out_path {
        std::fs::write(&path, rendered)?;
    } else {
        print!("{}", rendered);
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(|s| s.as_str()) == Some("reconcile") {
        return run_reconcile_cli(&args[2..]);
    }
    let subscriber = FmtSubscriber::builder()
        .with_max_level(Level::INFO)
        .finish();
    tracing::subscriber::set_global_default(subscriber)?;

    info!(
        "Initializing PaySwitch Sovereign Financial Node v{}...",
        env!("CARGO_PKG_VERSION")
    );

    // Optional signed-snapshot support. With a snapshot key the node boots from the newest signed
    // snapshot plus the WAL written after it (and can compact the WAL with periodic checkpoints).
    // Without one, a compacted WAL would silently lose state, so an existing snapshot is refused.
    let snapshot_key = std::env::var("PAYSWITCH_SNAPSHOT_KEY")
        .ok()
        .filter(|k| !k.is_empty());
    if let Some(ref key) = snapshot_key {
        if key.len() < MIN_API_KEY_LEN {
            return Err(format!(
                "PAYSWITCH_SNAPSHOT_KEY must be at least {} characters",
                MIN_API_KEY_LEN
            )
            .into());
        }
    }
    let wal_path_for_snapshot =
        std::env::var("PAYSWITCH_WAL_PATH").unwrap_or_else(|_| "payswitch.wal".to_string());
    if snapshot_key.is_none()
        && std::path::Path::new(&wal_path_for_snapshot)
            .with_extension("snapshot.json")
            .exists()
    {
        return Err(
            "a signed snapshot exists next to the WAL but PAYSWITCH_SNAPSHOT_KEY is not set; \
             refusing to boot with partial state"
                .into(),
        );
    }

    let ledger = match snapshot_key.as_deref() {
        Some(key) => {
            let (l, _wal) = boot_durable_ledger(&wal_path_for_snapshot, key.as_bytes())
                .map_err(|e| format!("snapshot/WAL boot failed: {}", e))?;
            info!(
                "Ledger restored from signed snapshot + WAL at '{}'.",
                wal_path_for_snapshot
            );
            Arc::new(l)
        }
        None => Arc::new(Ledger::new()),
    };

    // Replay the WAL first, then attach so replayed records are not re-journaled.
    //    A financial node must not silently run without durability, so failure to open the WAL or to
    //    replay it aborts startup unless in-memory mode is explicitly requested.
    let wal_path =
        std::env::var("PAYSWITCH_WAL_PATH").unwrap_or_else(|_| "payswitch.wal".to_string());
    if snapshot_key.is_none() {
        match WriteAheadLog::open(&wal_path) {
            Ok(w) => {
                info!("WAL storage initialized at '{}'", wal_path);
                let records = w.recover()?;
                if !records.is_empty() {
                    info!(
                        "Replaying {} WAL records to reconstruct state...",
                        records.len()
                    );
                    for (index, record) in records.into_iter().enumerate() {
                        ledger.apply_wal_record(record).map_err(|e| {
                            format!("WAL replay failed at record #{}: {}", index, e)
                        })?;
                    }
                    info!("WAL replay completed successfully.");
                }
                ledger.attach_wal(Arc::new(w));
            }
            Err(e) if env_flag("PAYSWITCH_ALLOW_IN_MEMORY") => {
                warn!(
                "Failed to initialize WAL ({}); running IN-MEMORY ONLY, all state is lost on exit",
                e
            );
            }
            Err(e) => {
                return Err(format!(
                "cannot open WAL at '{}': {} (set PAYSWITCH_ALLOW_IN_MEMORY=1 to run without durability)",
                wal_path, e
            )
            .into());
            }
        }
    }

    let compliance = Arc::new(ComplianceEngine::new(CompliancePolicy::default()));
    info!("Compliance and AML Watchlist Screening Engine active.");

    // Optional demonstration accounts (opt-in; journaled through the WAL like any other write).
    if env_flag("PAYSWITCH_DEMO") {
        let nostro_usd = Uuid::from_u128(DEMO_NOSTRO_ID);
        let platform_revenue_usd = Uuid::from_u128(DEMO_REVENUE_ID);
        let merchant_usd = Uuid::from_u128(DEMO_MERCHANT_ID);

        if ledger.get_account(nostro_usd).is_err() {
            ledger.create_account_with_id(nostro_usd, AccountType::Asset, Currency::USD)?;
            ledger.create_account_with_id(
                platform_revenue_usd,
                AccountType::Equity,
                Currency::USD,
            )?;
            ledger.create_account_with_id(merchant_usd, AccountType::Liability, Currency::USD)?;
            let initial_reserve = Amount(100_000 * Currency::USD.atomic_multiplier()); // $100,000.00
            ledger.credit_inbound_settlement(nostro_usd, initial_reserve, Currency::USD)?;
            info!("Demonstration accounts provisioned with a $100,000.00 USD nostro reserve.");
        }
        info!("  - Inbound Nostro Reserve [USD]: {}", nostro_usd);
        info!("  - Platform Fee Account   [USD]: {}", platform_revenue_usd);
        info!("  - Demonstration Merchant [USD]: {}", merchant_usd);
    }

    // API security configuration.
    let api_key = std::env::var("PAYSWITCH_API_KEY")
        .ok()
        .filter(|k| !k.is_empty());
    if let Some(ref key) = api_key {
        if key.len() < MIN_API_KEY_LEN {
            return Err(format!(
                "PAYSWITCH_API_KEY must be at least {} characters",
                MIN_API_KEY_LEN
            )
            .into());
        }
    }

    let hmac_admin = std::env::var("PAYSWITCH_AUTH_KEY_ID")
        .ok()
        .filter(|s| !s.is_empty())
        .zip(
            std::env::var("PAYSWITCH_AUTH_SECRET")
                .ok()
                .filter(|s| !s.is_empty()),
        );
    let hmac_operator = std::env::var("PAYSWITCH_OPERATOR_KEY_ID")
        .ok()
        .filter(|s| !s.is_empty())
        .zip(
            std::env::var("PAYSWITCH_OPERATOR_SECRET")
                .ok()
                .filter(|s| !s.is_empty()),
        );
    let hmac_auditor = std::env::var("PAYSWITCH_AUDITOR_KEY_ID")
        .ok()
        .filter(|s| !s.is_empty())
        .zip(
            std::env::var("PAYSWITCH_AUDITOR_SECRET")
                .ok()
                .filter(|s| !s.is_empty()),
        );
    let has_hmac_auth = hmac_admin.is_some() || hmac_operator.is_some() || hmac_auditor.is_some();

    let bind_ip: IpAddr = std::env::var("PAYSWITCH_BIND")
        .unwrap_or_else(|_| "127.0.0.1".to_string())
        .parse()
        .map_err(|e| format!("invalid PAYSWITCH_BIND: {}", e))?;
    if api_key.is_none() && !has_hmac_auth && !bind_ip.is_loopback() {
        return Err(
            "refusing to listen on a non-loopback address without PAYSWITCH_API_KEY or HMAC auth: \
             the API can move money and is unauthenticated"
                .into(),
        );
    }
    if api_key.is_none() && !has_hmac_auth {
        warn!(
            "Neither PAYSWITCH_API_KEY nor HMAC auth is set: API is UNAUTHENTICATED and only reachable from loopback"
        );
    }

    let btc_network = match std::env::var("PAYSWITCH_BTC_NETWORK") {
        Ok(v) => parse_btc_network(&v)?,
        Err(_) => BtcNetwork::Mainnet,
    };

    let mut state = AppState::new(ledger, compliance).with_btc_network(btc_network);
    if let Some(key) = api_key {
        state = state.with_api_key(key);
    }
    for (rail, name) in [
        (InstantRail::Upi, "UPI"),
        (InstantRail::Pix, "PIX"),
        (InstantRail::Bkash, "BKASH"),
        (InstantRail::Nagad, "NAGAD"),
        (InstantRail::MPesa, "MPESA"),
        (InstantRail::FedNow, "FEDNOW"),
    ] {
        if let Ok(secret) = std::env::var(format!("PAYSWITCH_WEBHOOK_SECRET_{}", name)) {
            if !secret.is_empty() {
                state = state.with_webhook_secret(rail, secret.into_bytes());
            }
        }
    }

    if let Ok(raw) = std::env::var("PAYSWITCH_FEE_ACCOUNT_ID") {
        if !raw.is_empty() {
            let id = Uuid::parse_str(&raw)
                .map_err(|e| format!("invalid PAYSWITCH_FEE_ACCOUNT_ID: {}", e))?;
            state = state.with_platform_fee_account(id);
        }
    }

    let worker_ledger = state.ledger.clone();
    let queue_path = std::env::var("PAYSWITCH_QUEUE_PATH")
        .unwrap_or_else(|_| "payswitch.queue.json".to_string());
    let settlement_queue = Arc::new(SettlementQueue::open(&queue_path)?);
    state = state.with_settlement_queue(settlement_queue.clone());

    if let (Some(key), Ok(raw)) = (
        snapshot_key.clone(),
        std::env::var("PAYSWITCH_CHECKPOINT_INTERVAL_SECS"),
    ) {
        let secs: u64 = raw
            .parse()
            .map_err(|e| format!("invalid PAYSWITCH_CHECKPOINT_INTERVAL_SECS: {}", e))?;
        if secs > 0 {
            let ckpt_ledger = state.ledger.clone();
            tokio::spawn(async move {
                let mut interval = tokio::time::interval(std::time::Duration::from_secs(secs));
                interval.tick().await; // the first tick fires immediately; skip it
                loop {
                    interval.tick().await;
                    let l = ckpt_ledger.clone();
                    let k = key.clone();
                    match tokio::task::spawn_blocking(move || l.checkpoint(k.as_bytes())).await {
                        Ok(Ok(path)) => info!("Checkpoint written to '{}'.", path.display()),
                        Ok(Err(e)) => warn!("Checkpoint failed: {}", e),
                        Err(e) => warn!("Checkpoint task panicked: {}", e),
                    }
                }
            });
            info!("Periodic checkpoints every {}s.", secs);
        }
    }
    let btc_rpc = std::env::var("PAYSWITCH_BITCOIND_RPC")
        .ok()
        .filter(|s| !s.is_empty())
        .map(|url| {
            BitcoindRpcClient::new(
                url,
                std::env::var("PAYSWITCH_BITCOIND_USER").ok(),
                std::env::var("PAYSWITCH_BITCOIND_PASS").ok(),
            )
        });
    let evm_rpc = std::env::var("PAYSWITCH_EVM_RPC")
        .ok()
        .filter(|s| !s.is_empty())
        .map(EvmJsonRpcClient::new);
    if btc_rpc.is_some() || evm_rpc.is_some() {
        let q = settlement_queue.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(10));
            loop {
                interval.tick().await;
                if let Err(e) = q
                    .process_tick(&worker_ledger, btc_rpc.as_ref(), evm_rpc.as_ref())
                    .await
                {
                    warn!("Settlement worker tick error: {}", e);
                }
            }
        });
        info!(
            "Durable settlement worker active (queue: '{}').",
            queue_path
        );
    }

    let state = Arc::new(state);
    let app = if has_hmac_auth {
        let auth = Arc::new(AuthRegistry::new(300));
        if let Some((key_id, secret)) = hmac_admin {
            if secret.len() < MIN_API_KEY_LEN {
                return Err(format!(
                    "PAYSWITCH_AUTH_SECRET must be at least {} characters",
                    MIN_API_KEY_LEN
                )
                .into());
            }
            auth.register_key(key_id, secret.into_bytes(), ApiRole::Admin);
        }
        if let Some((key_id, secret)) = hmac_operator {
            if secret.len() < MIN_API_KEY_LEN {
                return Err(format!(
                    "PAYSWITCH_OPERATOR_SECRET must be at least {} characters",
                    MIN_API_KEY_LEN
                )
                .into());
            }
            auth.register_key(key_id, secret.into_bytes(), ApiRole::Operator);
        }
        if let Some((key_id, secret)) = hmac_auditor {
            if secret.len() < MIN_API_KEY_LEN {
                return Err(format!(
                    "PAYSWITCH_AUDITOR_SECRET must be at least {} characters",
                    MIN_API_KEY_LEN
                )
                .into());
            }
            auth.register_key(key_id, secret.into_bytes(), ApiRole::Auditor);
        }
        let limiter = Arc::new(RateLimiter::new(1000, 60));
        info!("HMAC-SHA256 API authentication and rate limiting ENABLED.");
        create_protected_router(state, auth, Some(limiter))
    } else {
        create_router(state)
    };

    let port: u16 = match std::env::var("PORT") {
        Ok(p) => p
            .parse()
            .map_err(|e| format!("invalid PORT '{}': {}", p, e))?,
        Err(_) => 8080,
    };

    let addr = SocketAddr::new(bind_ip, port);
    info!("PaySwitch Ingress API server listening on http://{}", addr);
    info!("Available API Endpoints:");
    info!("  - GET  /health");
    info!("  - POST /api/v1/accounts");
    info!("  - GET  /api/v1/accounts/:id");
    info!("  - POST /api/v1/accounts/:id/credit");
    info!("  - POST /api/v1/transfers");
    info!("  - POST /api/v1/holds/:id/commit | /void");
    info!("  - POST /api/v1/settlements/cross-border");
    info!("  - POST /api/v1/btc/payout | /lightning/pay | /stablecoin/payout");
    info!("  - GET  /api/v1/audit/tip");

    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
            info!("Shutdown signal received; draining in-flight requests");
        })
        .await?;

    Ok(())
}
