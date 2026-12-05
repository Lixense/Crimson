use std::env;
use std::path::PathBuf;

pub const DEFAULT_LEASE_TTL_SEC: i64 = 900;
pub const DEFAULT_LEASE_GRACE_SEC: i64 = 900;
pub const DEFAULT_REFRESH_RATIO: f64 = 0.66;
pub const MIN_REFRESH_SEC: i64 = 30;
pub const DEFAULT_R2_PRESIGN_TTL_SEC: u64 = 300;

#[derive(Clone, Debug)]
pub struct R2Config {
    pub account_id: String,
    pub bucket: String,
    pub access_key_id: String,
    pub secret_access_key: String,
    pub key_prefix: String,
    pub presign_ttl_sec: u64,
}

impl R2Config {
    pub fn from_env() -> Option<Self> {
        let account_id = non_empty_env("R2_ACCOUNT_ID")?;
        let bucket = non_empty_env("R2_BUCKET")?;
        let access_key_id = non_empty_env("R2_ACCESS_KEY_ID")?;
        let secret_access_key = non_empty_env("R2_SECRET_ACCESS_KEY")?;
        let key_prefix = env::var("R2_KEY_PREFIX")
            .unwrap_or_default()
            .trim()
            .trim_matches('/')
            .to_string();
        let presign_ttl_sec = env::var("R2_PRESIGN_TTL_SECONDS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|&v| (30..=3600).contains(&v))
            .unwrap_or(DEFAULT_R2_PRESIGN_TTL_SEC);
        Some(Self {
            account_id,
            bucket,
            access_key_id,
            secret_access_key,
            key_prefix,
            presign_ttl_sec,
        })
    }
}

#[derive(Clone, Debug)]
pub struct ServerConfig {
    pub bind_addr: String,
    pub db_path: PathBuf,
    pub ed25519_private_key: String,
    pub admin_token: String,
    pub lease_ttl_sec: i64,
    pub lease_grace_sec: i64,
    pub refresh_ratio: f64,
    pub binaries_dir: Option<PathBuf>,
    pub default_version: Option<String>,
    pub r2: Option<R2Config>,
    pub polar_webhook_secret: Option<String>,
}

impl ServerConfig {
    pub fn from_env() -> Result<Self, String> {
        let bind_addr =
            non_empty_env("BIND_ADDR").unwrap_or_else(|| "0.0.0.0:8787".to_string());
        let db_path = PathBuf::from(
            non_empty_env("DATABASE_PATH").unwrap_or_else(|| "./data/crimson.db".to_string()),
        );
        let ed25519_private_key = non_empty_env("ED25519_PRIVATE_KEY").ok_or_else(|| {
            "ED25519_PRIVATE_KEY is required (run `crimson-server keygen` to generate one)"
                .to_string()
        })?;
        let admin_token = non_empty_env("ADMIN_TOKEN")
            .ok_or_else(|| "ADMIN_TOKEN is required to protect /v1/admin/* endpoints".to_string())?;

        let lease_ttl_sec = env::var("LEASE_TTL_SECONDS")
            .ok()
            .and_then(|v| v.parse::<i64>().ok())
            .filter(|&v| v > 0)
            .unwrap_or(DEFAULT_LEASE_TTL_SEC);
        let lease_grace_sec = env::var("LEASE_GRACE_SECONDS")
            .ok()
            .and_then(|v| v.parse::<i64>().ok())
            .filter(|&v| v >= 0)
            .unwrap_or(DEFAULT_LEASE_GRACE_SEC);
        let refresh_ratio = env::var("REFRESH_RATIO")
            .ok()
            .and_then(|v| v.parse::<f64>().ok())
            .filter(|&v| v.is_finite() && v > 0.1 && v < 0.95)
            .unwrap_or(DEFAULT_REFRESH_RATIO);

        let binaries_dir = non_empty_env("CRIMSON_BINARIES_DIR").map(PathBuf::from);
        let default_version = non_empty_env("CRIMSON_DEFAULT_VERSION");
        let r2 = R2Config::from_env();
        let polar_webhook_secret = non_empty_env("POLAR_WEBHOOK_SECRET");

        Ok(Self {
            bind_addr,
            db_path,
            ed25519_private_key,
            admin_token,
            lease_ttl_sec,
            lease_grace_sec,
            refresh_ratio,
            binaries_dir,
            default_version,
            r2,
            polar_webhook_secret,
        })
    }
}

fn non_empty_env(name: &str) -> Option<String> {
    env::var(name)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}
