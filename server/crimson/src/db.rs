use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::Serialize;

use crate::crypto::{now_unix_sec, random_hex, sha256_hex};

#[derive(Clone, Debug, Serialize)]
pub struct LicenseRow {
    pub id: String,
    pub key_hash: String,
    pub key_prefix: String,
    pub sub: String,
    pub tier: String,
    pub max_seats: u32,
    pub active_seats: u32,
    pub expires_at: Option<i64>,
    pub revoked: bool,
    pub external_id: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Clone, Debug, Serialize)]
pub struct CreatedLicense {
    pub id: String,
    pub license_key: String,
    pub key_hash: String,
    pub key_prefix: String,
    pub sub: String,
    pub tier: String,
    pub max_seats: u32,
    pub expires_at: Option<i64>,
    pub revoked: bool,
    pub external_id: Option<String>,
    pub created_at: i64,
}

#[derive(Clone, Debug, Serialize)]
pub struct SeatRow {
    pub sub: String,
    pub session_id: String,
    pub machine: String,
    pub exp: i64,
    pub updated_at: i64,
}

#[derive(Clone, Debug)]
pub struct SeatAcquisition {
    pub sub: String,
    pub tier: String,
    pub max_seats: u32,
    pub exp: i64,
    pub grace: i64,
    pub session_id: String,
}

#[derive(Clone, Debug)]
pub struct VerifiedLicense {
    pub id: String,
    pub sub: String,
    pub tier: String,
    pub max_seats: u32,
    pub expires_at: Option<i64>,
}

#[derive(Clone, Debug)]
pub struct HealthStats {
    pub keys: u64,
    pub active_seats: u64,
}

#[derive(Debug)]
pub enum LicenseAuthError {
    InvalidKey,
    Revoked { sub: String },
    Expired { sub: String, expires_at: i64 },
    SeatLimit {
        sub: String,
        active_seats: u32,
        max_seats: u32,
    },
    Db(String),
}

#[derive(Clone)]
pub struct Database {
    conn: Arc<Mutex<Connection>>,
}

impl Database {
    pub fn open(path: &Path) -> Result<Self, String> {
        if path != Path::new(":memory:") {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)
                        .map_err(|e| format!("failed to create db directory: {e}"))?;
                }
            }
        }
        let conn = Connection::open(path)
            .map_err(|e| format!("failed to open SQLite database {}: {e}", path.display()))?;
        Self::init(conn)
    }

    pub fn open_in_memory() -> Result<Self, String> {
        let conn = Connection::open_in_memory()
            .map_err(|e| format!("failed to open in-memory SQLite: {e}"))?;
        Self::init(conn)
    }

    fn init(conn: Connection) -> Result<Self, String> {
        conn.busy_timeout(Duration::from_millis(5000))
            .map_err(|e| format!("failed to set busy_timeout: {e}"))?;
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA foreign_keys = ON;
            PRAGMA temp_store = MEMORY;

            CREATE TABLE IF NOT EXISTS licenses (
                id TEXT PRIMARY KEY,
                key_hash TEXT NOT NULL UNIQUE,
                key_prefix TEXT NOT NULL,
                sub TEXT NOT NULL,
                tier TEXT NOT NULL DEFAULT 'pro',
                max_seats INTEGER NOT NULL DEFAULT 1,
                expires_at INTEGER,
                revoked INTEGER NOT NULL DEFAULT 0,
                external_id TEXT UNIQUE,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS seats (
                sub TEXT NOT NULL,
                session_id TEXT NOT NULL,
                machine TEXT NOT NULL DEFAULT '',
                exp INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                PRIMARY KEY (sub, session_id)
            );

            CREATE INDEX IF NOT EXISTS idx_seats_exp ON seats(exp);
            CREATE INDEX IF NOT EXISTS idx_licenses_sub ON licenses(sub);
            ",
        )
        .map_err(|e| format!("failed to initialize schema: {e}"))?;

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub fn stats(&self, now_sec: i64) -> Result<HealthStats, String> {
        let conn = self.conn.lock().map_err(|_| "db mutex poisoned".to_string())?;
        let keys: i64 = conn
            .query_row("SELECT COUNT(*) FROM licenses WHERE revoked = 0", [], |r| {
                r.get(0)
            })
            .map_err(|e| format!("stats keys query failed: {e}"))?;
        let active_seats: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM seats WHERE exp > ?1",
                params![now_sec],
                |r| r.get(0),
            )
            .map_err(|e| format!("stats seats query failed: {e}"))?;
        Ok(HealthStats {
            keys: keys.max(0) as u64,
            active_seats: active_seats.max(0) as u64,
        })
    }

    /// Validate an active (non-revoked, non-expired) license key without
    /// consuming a seat (used by gated `/v1/download`).
    pub fn verify_active_key(
        &self,
        raw_key: &str,
        now_sec: i64,
    ) -> Result<VerifiedLicense, LicenseAuthError> {
        let key_hash = sha256_hex(raw_key.as_bytes());
        let conn = self
            .conn
            .lock()
            .map_err(|_| LicenseAuthError::Db("db mutex poisoned".to_string()))?;
        let row: Option<(String, String, String, u32, Option<i64>, i64)> = conn
            .query_row(
                "SELECT id, sub, tier, max_seats, expires_at, revoked
                 FROM licenses WHERE key_hash = ?1",
                params![key_hash],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
            )
            .optional()
            .map_err(|e| LicenseAuthError::Db(format!("license lookup failed: {e}")))?;

        let Some((id, sub, tier, max_seats, expires_at, revoked)) = row else {
            return Err(LicenseAuthError::InvalidKey);
        };
        if revoked != 0 {
            return Err(LicenseAuthError::Revoked { sub });
        }
        if let Some(exp_at) = expires_at {
            if now_sec >= exp_at {
                return Err(LicenseAuthError::Expired {
                    sub,
                    expires_at: exp_at,
                });
            }
        }
        Ok(VerifiedLicense {
            id,
            sub,
            tier,
            max_seats,
            expires_at,
        })
    }

    /// Atomically verify license, prune expired seats, check `max_seats`, and
    /// upsert `(sub, session_id)` inside a single `BEGIN IMMEDIATE` SQLite
    /// transaction so concurrent floods can never exceed `max_seats`.
    #[allow(clippy::too_many_arguments)]
    pub fn acquire_or_renew_seat(
        &self,
        raw_key: &str,
        session_id: &str,
        machine: &str,
        now_sec: i64,
        lease_ttl_sec: i64,
        lease_grace_sec: i64,
    ) -> Result<SeatAcquisition, LicenseAuthError> {
        let key_hash = sha256_hex(raw_key.as_bytes());
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| LicenseAuthError::Db("db mutex poisoned".to_string()))?;

        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| LicenseAuthError::Db(format!("BEGIN IMMEDIATE failed: {e}")))?;

        let row: Option<(String, String, u32, Option<i64>, i64)> = tx
            .query_row(
                "SELECT sub, tier, max_seats, expires_at, revoked
                 FROM licenses WHERE key_hash = ?1",
                params![key_hash],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()
            .map_err(|e| LicenseAuthError::Db(format!("license lookup failed: {e}")))?;

        let Some((sub, tier, max_seats, expires_at, revoked)) = row else {
            return Err(LicenseAuthError::InvalidKey);
        };
        if revoked != 0 {
            return Err(LicenseAuthError::Revoked { sub });
        }
        if let Some(exp_at) = expires_at {
            if now_sec >= exp_at {
                return Err(LicenseAuthError::Expired {
                    sub,
                    expires_at: exp_at,
                });
            }
        }

        // Prune expired seats for this subject inside the same write transaction.
        tx.execute(
            "DELETE FROM seats WHERE sub = ?1 AND exp <= ?2",
            params![sub, now_sec],
        )
        .map_err(|e| LicenseAuthError::Db(format!("prune seats failed: {e}")))?;

        let already_active: bool = tx
            .query_row(
                "SELECT 1 FROM seats WHERE sub = ?1 AND session_id = ?2",
                params![sub, session_id],
                |_| Ok(true),
            )
            .optional()
            .map_err(|e| LicenseAuthError::Db(format!("seat check failed: {e}")))?
            .unwrap_or(false);

        let active_count: u32 = tx
            .query_row(
                "SELECT COUNT(*) FROM seats WHERE sub = ?1 AND exp > ?2",
                params![sub, now_sec],
                |r| r.get(0),
            )
            .map_err(|e| LicenseAuthError::Db(format!("seat count failed: {e}")))?;

        if !already_active && active_count >= max_seats {
            return Err(LicenseAuthError::SeatLimit {
                sub,
                active_seats: active_count,
                max_seats,
            });
        }

        let exp = match expires_at {
            Some(limit) => (now_sec + lease_ttl_sec).min(limit),
            None => now_sec + lease_ttl_sec,
        };
        let effective_grace = match expires_at {
            Some(limit) => lease_grace_sec.min((limit - exp).max(0)).max(0),
            None => lease_grace_sec.max(0),
        };
        let seat_exp = exp + effective_grace;

        tx.execute(
            "INSERT INTO seats (sub, session_id, machine, exp, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(sub, session_id) DO UPDATE SET
                 machine = excluded.machine,
                 exp = excluded.exp,
                 updated_at = excluded.updated_at",
            params![sub, session_id, machine, seat_exp, now_sec],
        )
        .map_err(|e| LicenseAuthError::Db(format!("seat upsert failed: {e}")))?;

        tx.commit()
            .map_err(|e| LicenseAuthError::Db(format!("commit failed: {e}")))?;

        Ok(SeatAcquisition {
            sub,
            tier,
            max_seats,
            exp,
            grace: effective_grace,
            session_id: session_id.to_string(),
        })
    }

    pub fn create_key(
        &self,
        sub: &str,
        tier: &str,
        max_seats: u32,
        expires_at: Option<i64>,
        custom_key: Option<&str>,
        external_id: Option<&str>,
    ) -> Result<CreatedLicense, String> {
        let now = now_unix_sec();
        let raw_key = match custom_key.map(str::trim).filter(|s| !s.is_empty()) {
            Some(k) => k.to_string(),
            None => format!("crim_live_{}", random_hex(24)),
        };
        let key_hash = sha256_hex(raw_key.as_bytes());
        let key_prefix = safe_key_prefix(&raw_key);
        let id = format!("lic_{}", random_hex(8));

        let conn = self.conn.lock().map_err(|_| "db mutex poisoned".to_string())?;
        conn.execute(
            "INSERT INTO licenses
             (id, key_hash, key_prefix, sub, tier, max_seats, expires_at, revoked, external_id, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8, ?9, ?9)",
            params![
                id,
                key_hash,
                key_prefix,
                sub,
                tier,
                max_seats,
                expires_at,
                external_id,
                now
            ],
        )
        .map_err(|e| format!("failed to insert license key: {e}"))?;

        Ok(CreatedLicense {
            id,
            license_key: raw_key,
            key_hash,
            key_prefix,
            sub: sub.to_string(),
            tier: tier.to_string(),
            max_seats,
            expires_at,
            revoked: false,
            external_id: external_id.map(str::to_string),
            created_at: now,
        })
    }

    /// Idempotently issue or reactivate a license for an external billing ID
    /// (Polar subscription/order ID). Returns `(id, Option<new_raw_key>, sub, created)`.
    pub fn upsert_external_license(
        &self,
        external_id: &str,
        sub: &str,
        tier: &str,
        max_seats: u32,
        expires_at: Option<i64>,
    ) -> Result<(String, Option<String>, String, bool), String> {
        let now = now_unix_sec();
        let mut conn = self.conn.lock().map_err(|_| "db mutex poisoned".to_string())?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| format!("BEGIN IMMEDIATE failed: {e}"))?;

        let existing: Option<(String, String)> = tx
            .query_row(
                "SELECT id, sub FROM licenses WHERE external_id = ?1",
                params![external_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| format!("external_id lookup failed: {e}"))?;

        if let Some((id, existing_sub)) = existing {
            tx.execute(
                "UPDATE licenses
                 SET revoked = 0, tier = ?1, max_seats = ?2, expires_at = ?3, updated_at = ?4
                 WHERE id = ?5",
                params![tier, max_seats, expires_at, now, id],
            )
            .map_err(|e| format!("external license reactivate failed: {e}"))?;
            tx.commit().map_err(|e| format!("commit failed: {e}"))?;
            return Ok((id, None, existing_sub, false));
        }

        let raw_key = format!("crim_live_{}", random_hex(24));
        let key_hash = sha256_hex(raw_key.as_bytes());
        let key_prefix = safe_key_prefix(&raw_key);
        let id = format!("lic_{}", random_hex(8));

        tx.execute(
            "INSERT INTO licenses
             (id, key_hash, key_prefix, sub, tier, max_seats, expires_at, revoked, external_id, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8, ?9, ?9)",
            params![
                id,
                key_hash,
                key_prefix,
                sub,
                tier,
                max_seats,
                expires_at,
                external_id,
                now
            ],
        )
        .map_err(|e| format!("external license insert failed: {e}"))?;
        tx.commit().map_err(|e| format!("commit failed: {e}"))?;
        Ok((id, Some(raw_key), sub.to_string(), true))
    }

    pub fn revoke_by_external_id(&self, external_id: &str) -> Result<Option<(String, String)>, String> {
        let now = now_unix_sec();
        let mut conn = self.conn.lock().map_err(|_| "db mutex poisoned".to_string())?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| format!("BEGIN IMMEDIATE failed: {e}"))?;
        let existing: Option<(String, String)> = tx
            .query_row(
                "SELECT id, sub FROM licenses WHERE external_id = ?1",
                params![external_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| format!("external lookup failed: {e}"))?;
        let Some((id, sub)) = existing else {
            return Ok(None);
        };
        tx.execute(
            "UPDATE licenses SET revoked = 1, updated_at = ?1 WHERE id = ?2",
            params![now, id],
        )
        .map_err(|e| format!("external revoke failed: {e}"))?;
        tx.execute("DELETE FROM seats WHERE sub = ?1", params![sub])
            .map_err(|e| format!("clear seats failed: {e}"))?;
        tx.commit().map_err(|e| format!("commit failed: {e}"))?;
        Ok(Some((id, sub)))
    }

    /// Revoke by admin `id`, `sha256:<hash>`, or raw license key.
    pub fn revoke_key(&self, identifier: &str) -> Result<Option<(String, String, String)>, String> {
        let now = now_unix_sec();
        let trimmed = identifier.trim();
        let by_hash = if let Some(h) = trimmed.strip_prefix("sha256:") {
            h.to_ascii_lowercase()
        } else {
            sha256_hex(trimmed.as_bytes())
        };

        let mut conn = self.conn.lock().map_err(|_| "db mutex poisoned".to_string())?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| format!("BEGIN IMMEDIATE failed: {e}"))?;

        let row: Option<(String, String, String)> = tx
            .query_row(
                "SELECT id, sub, key_hash FROM licenses WHERE id = ?1 OR key_hash = ?2",
                params![trimmed, by_hash],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(|e| format!("revoke lookup failed: {e}"))?;

        let Some((id, sub, key_hash)) = row else {
            return Ok(None);
        };

        tx.execute(
            "UPDATE licenses SET revoked = 1, updated_at = ?1 WHERE id = ?2",
            params![now, id],
        )
        .map_err(|e| format!("revoke update failed: {e}"))?;
        tx.execute("DELETE FROM seats WHERE sub = ?1", params![sub])
            .map_err(|e| format!("revoke seats clear failed: {e}"))?;
        tx.commit().map_err(|e| format!("commit failed: {e}"))?;
        Ok(Some((id, sub, key_hash)))
    }

    pub fn list_keys(&self, now_sec: i64) -> Result<Vec<LicenseRow>, String> {
        let conn = self.conn.lock().map_err(|_| "db mutex poisoned".to_string())?;
        let mut stmt = conn
            .prepare(
                "SELECT l.id, l.key_hash, l.key_prefix, l.sub, l.tier, l.max_seats,
                        (SELECT COUNT(*) FROM seats s WHERE s.sub = l.sub AND s.exp > ?1) AS active_seats,
                        l.expires_at, l.revoked, l.external_id, l.created_at, l.updated_at
                 FROM licenses l
                 ORDER BY l.created_at DESC",
            )
            .map_err(|e| format!("list keys prepare failed: {e}"))?;

        let rows = stmt
            .query_map(params![now_sec], |r| {
                let revoked_int: i64 = r.get(8)?;
                Ok(LicenseRow {
                    id: r.get(0)?,
                    key_hash: r.get(1)?,
                    key_prefix: r.get(2)?,
                    sub: r.get(3)?,
                    tier: r.get(4)?,
                    max_seats: r.get(5)?,
                    active_seats: r.get(6)?,
                    expires_at: r.get(7)?,
                    revoked: revoked_int != 0,
                    external_id: r.get(9)?,
                    created_at: r.get(10)?,
                    updated_at: r.get(11)?,
                })
            })
            .map_err(|e| format!("list keys query failed: {e}"))?;

        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| format!("list keys row error: {e}"))?);
        }
        Ok(out)
    }

    pub fn list_active_seats(&self, now_sec: i64) -> Result<Vec<SeatRow>, String> {
        let conn = self.conn.lock().map_err(|_| "db mutex poisoned".to_string())?;
        let mut stmt = conn
            .prepare(
                "SELECT sub, session_id, machine, exp, updated_at
                 FROM seats
                 WHERE exp > ?1
                 ORDER BY updated_at DESC",
            )
            .map_err(|e| format!("list seats prepare failed: {e}"))?;
        let rows = stmt
            .query_map(params![now_sec], |r| {
                Ok(SeatRow {
                    sub: r.get(0)?,
                    session_id: r.get(1)?,
                    machine: r.get(2)?,
                    exp: r.get(3)?,
                    updated_at: r.get(4)?,
                })
            })
            .map_err(|e| format!("list seats query failed: {e}"))?;

        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| format!("list seats row error: {e}"))?);
        }
        Ok(out)
    }
}

fn safe_key_prefix(raw_key: &str) -> String {
    let prefix: String = raw_key.chars().take(14).collect();
    if raw_key.chars().count() > 14 {
        format!("{prefix}...")
    } else {
        prefix
    }
}
