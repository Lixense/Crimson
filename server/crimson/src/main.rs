use std::env;
use std::process::ExitCode;

use crimson_server::config::ServerConfig;
use crimson_server::crypto::{
    generate_keypair, now_unix_sec, parse_ed25519_private_key, pubkey_hex_from_signing_key,
    random_hex, sign_lease, LeasePayload,
};
use crimson_server::db::Database;
use crimson_server::routes::{build_router, AppState};
use serde_json::json;
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

fn run_keygen(args: &[String]) -> ExitCode {
    let as_json = args.iter().any(|a| a == "--json");
    let pair = match generate_keypair() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&pair).expect("serialize keypair")
        );
    } else {
        println!("# Server signing secret (.env -> ED25519_PRIVATE_KEY):");
        println!("ED25519_PRIVATE_KEY={}", pair.private_key_pkcs8_b64);
        println!();
        println!("# Chromium build flag (export CRIMSON_LICENSE_PUBKEY before build.sh):");
        println!("CRIMSON_LICENSE_PUBKEY={}", pair.pubkey_hex);
    }
    ExitCode::SUCCESS
}

fn flag_value(args: &[String], name: &str) -> Option<String> {
    for (idx, arg) in args.iter().enumerate() {
        if let Some(v) = arg.strip_prefix(&format!("{name}=")) {
            return Some(v.to_string());
        }
        if arg == name {
            return args.get(idx + 1).cloned();
        }
    }
    None
}

fn run_sign_dev_lease(args: &[String]) -> ExitCode {
    let as_json = args.iter().any(|a| a == "--json");
    let (signing_key, priv_b64) = match flag_value(args, "--private-key") {
        Some(raw) => match parse_ed25519_private_key(&raw) {
            Ok(k) => (k, raw),
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::FAILURE;
            }
        },
        None => match generate_keypair() {
            Ok(p) => match parse_ed25519_private_key(&p.private_key_pkcs8_b64) {
                Ok(k) => (k, p.private_key_pkcs8_b64),
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            },
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::FAILURE;
            }
        },
    };

    let now = now_unix_sec();
    let ttl: i64 = flag_value(args, "--ttl")
        .and_then(|v| v.parse().ok())
        .unwrap_or(900);
    let grace: i64 = flag_value(args, "--grace")
        .and_then(|v| v.parse().ok())
        .unwrap_or(900);
    let seats: u32 = flag_value(args, "--seats")
        .and_then(|v| v.parse().ok())
        .unwrap_or(5);
    let sub = flag_value(args, "--sub").unwrap_or_else(|| "dev-local".to_string());
    let tier = flag_value(args, "--tier").unwrap_or_else(|| "pro".to_string());
    let machine = flag_value(args, "--machine")
        .unwrap_or_default()
        .to_ascii_lowercase()
        .chars()
        .take(16)
        .collect();
    let nonce = flag_value(args, "--nonce")
        .unwrap_or_else(|| random_hex(32))
        .to_ascii_lowercase();
    let sealed_key = flag_value(args, "--sealed-key")
        .unwrap_or_else(|| random_hex(32))
        .to_ascii_lowercase();

    let payload = LeasePayload {
        v: 1,
        sub,
        tier,
        iat: now,
        exp: now + ttl,
        grace,
        nonce,
        machine,
        seats,
        sealed_key,
    };

    let lease = match sign_lease(&payload, &signing_key) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };
    let pubkey_hex = pubkey_hex_from_signing_key(&signing_key);

    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "lease": lease,
                "payload": payload,
                "pubkey_hex": pubkey_hex,
                "private_key_pkcs8_b64": priv_b64
            }))
            .expect("serialize dev lease")
        );
    } else {
        println!("CRIMSON_LICENSE_PUBKEY={pubkey_hex}");
        println!("CRIMSON_LEASE={lease}");
    }
    ExitCode::SUCCESS
}

fn print_help() {
    println!("crimson-server — CrimsonBrowser License & Gated Binary Server");
    println!();
    println!("Usage:");
    println!("  crimson-server [serve]              Start the HTTP server (default)");
    println!("  crimson-server keygen [--json]      Generate Ed25519 PKCS#8 keypair + 64-hex pubkey");
    println!("  crimson-server sign-dev-lease ...   Sign a Patch 0058 dev lease");
    println!("  crimson-server --help               Show this help");
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    tracing::info!("shutdown signal received, draining connections");
}

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if let Some(cmd) = args.first().map(String::as_str) {
        match cmd {
            "keygen" => return run_keygen(&args[1..]),
            "sign-dev-lease" => return run_sign_dev_lease(&args[1..]),
            "--help" | "-h" | "help" => {
                print_help();
                return ExitCode::SUCCESS;
            }
            "serve" => {}
            other => {
                eprintln!("unknown subcommand: {other}");
                print_help();
                return ExitCode::FAILURE;
            }
        }
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("crimson_server=info,tower_http=info")),
        )
        .init();

    let config = match ServerConfig::from_env() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("configuration error: {e}");
            return ExitCode::FAILURE;
        }
    };

    let db = match Database::open(&config.db_path) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("database error: {e}");
            return ExitCode::FAILURE;
        }
    };

    let bind_addr = config.bind_addr.clone();
    let state = match AppState::new(config, db) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("startup error: {e}");
            return ExitCode::FAILURE;
        }
    };
    let pubkey_hex = pubkey_hex_from_signing_key(&state.signing_key);

    let listener = match TcpListener::bind(&bind_addr).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("failed to bind {bind_addr}: {e}");
            return ExitCode::FAILURE;
        }
    };

    tracing::info!(
        bind = %bind_addr,
        pubkey = %pubkey_hex,
        r2_enabled = state.config.r2.is_some(),
        polar_enabled = state.config.polar_webhook_secret.is_some(),
        "crimson-server listening"
    );

    let app = build_router(state);
    if let Err(e) = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
    {
        tracing::error!("server error: {e}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
