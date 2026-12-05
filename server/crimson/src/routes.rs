use std::sync::Arc;

use axum::body::{Body, Bytes};
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use ed25519_dalek::SigningKey;
use serde::Deserialize;
use serde_json::{json, Value};
use tokio_util::io::ReaderStream;
use tower_http::cors::{Any, CorsLayer};
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::trace::TraceLayer;

use crate::config::{ServerConfig, MIN_REFRESH_SEC};
use crate::crypto::{
    constant_time_str_eq, now_unix_sec, parse_ed25519_private_key, random_hex, sign_lease,
    verify_polar_webhook_signature, LeasePayload,
};
use crate::db::{Database, LicenseAuthError};
use crate::r2::presign_r2_get_url;

const ADMIN_HTML: &str = include_str!("admin.html");
const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");
const MAX_BODY_BYTES: usize = 1024 * 1024; // 1 MiB
const WEBHOOK_MAX_SKEW_SEC: i64 = 300;

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<ServerConfig>,
    pub db: Database,
    pub signing_key: Arc<SigningKey>,
}

impl AppState {
    pub fn new(config: ServerConfig, db: Database) -> Result<Self, String> {
        let signing_key = parse_ed25519_private_key(&config.ed25519_private_key)?;
        Ok(Self {
            config: Arc::new(config),
            db,
            signing_key: Arc::new(signing_key),
        })
    }
}

pub fn build_router(state: AppState) -> Router {
    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods(Any)
        .allow_headers(Any);

    Router::new()
        .route("/health", get(handle_health))
        .route("/admin", get(handle_admin_ui))
        .route("/v1/lease", post(handle_lease))
        .route("/v1/heartbeat", post(handle_heartbeat))
        .route("/v1/download", get(handle_download))
        .route("/v1/webhooks/polar", post(handle_polar_webhook))
        .route("/v1/admin/keys", get(handle_admin_list_keys).post(handle_admin_create_key))
        .route("/v1/admin/keys/{id}", delete(handle_admin_revoke_key))
        .route("/v1/admin/seats", get(handle_admin_list_seats))
        .layer(RequestBodyLimitLayer::new(MAX_BODY_BYTES))
        .layer(cors)
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

fn json_no_store(status: StatusCode, body: Value) -> Response {
    let mut res = (status, Json(body)).into_response();
    res.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    res
}

fn extract_bearer(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?.trim();
    let rest = raw
        .strip_prefix("Bearer ")
        .or_else(|| raw.strip_prefix("bearer "))?;
    let trimmed = rest.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn authorize_admin(headers: &HeaderMap, expected: &str) -> bool {
    if expected.is_empty() {
        return false;
    }
    match extract_bearer(headers) {
        Some(token) => constant_time_str_eq(&token, expected),
        None => false,
    }
}

fn sanitize_machine(raw: Option<&str>) -> String {
    let Some(s) = raw else {
        return String::new();
    };
    let cleaned = s.trim().to_ascii_lowercase();
    if cleaned.is_empty()
        || cleaned.len() > 64
        || !cleaned.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return String::new();
    }
    cleaned.chars().take(16).collect()
}

fn map_auth_error(err: LicenseAuthError, key_len: usize) -> Response {
    match err {
        LicenseAuthError::InvalidKey => json_no_store(
            StatusCode::UNAUTHORIZED,
            json!({
                "error": "invalid_license_key",
                "key_length": key_len,
                "message": format!(
                    "License key is invalid or unrecognized (received key length: {key_len} chars; verify the key was not truncated)."
                )
            }),
        ),
        LicenseAuthError::Revoked { sub } => json_no_store(
            StatusCode::FORBIDDEN,
            json!({
                "error": "license_revoked",
                "sub": sub,
                "message": format!("License for '{sub}' has been revoked.")
            }),
        ),
        LicenseAuthError::Expired { sub, expires_at } => json_no_store(
            StatusCode::FORBIDDEN,
            json!({
                "error": "license_expired",
                "sub": sub,
                "expires_at": expires_at,
                "message": format!("License for '{sub}' expired at {expires_at}.")
            }),
        ),
        LicenseAuthError::SeatLimit {
            sub,
            active_seats,
            max_seats,
        } => json_no_store(
            StatusCode::TOO_MANY_REQUESTS,
            json!({
                "error": "seat_limit_reached",
                "sub": sub,
                "active_seats": active_seats,
                "max_seats": max_seats,
                "message": format!(
                    "Seat limit reached for '{sub}' ({active_seats}/{max_seats} active sessions)."
                )
            }),
        ),
        LicenseAuthError::Db(msg) => {
            tracing::error!("database error: {msg}");
            json_no_store(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "error": "internal_error" }),
            )
        }
    }
}

async fn handle_health(State(state): State<AppState>) -> Response {
    let now = now_unix_sec();
    let db = state.db.clone();
    match tokio::task::spawn_blocking(move || db.stats(now)).await {
        Ok(Ok(stats)) => json_no_store(
            StatusCode::OK,
            json!({
                "ok": true,
                "service": "crimson-server",
                "version": SERVER_VERSION,
                "keys": stats.keys,
                "active_seats": stats.active_seats,
                "time": now
            }),
        ),
        _ => json_no_store(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({ "ok": false, "service": "crimson-server" }),
        ),
    }
}

async fn handle_admin_ui() -> impl IntoResponse {
    (
        [(header::CACHE_CONTROL, "no-store")],
        Html(ADMIN_HTML),
    )
}

#[derive(Deserialize, Default)]
struct LeaseRequest {
    license_key: Option<String>,
    machine: Option<String>,
    session_id: Option<String>,
}

async fn handle_lease(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    handle_lease_or_heartbeat(state, headers, body, false).await
}

async fn handle_heartbeat(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    handle_lease_or_heartbeat(state, headers, body, true).await
}

async fn handle_lease_or_heartbeat(
    state: AppState,
    headers: HeaderMap,
    body: Bytes,
    is_heartbeat: bool,
) -> Response {
    let req: LeaseRequest = if body.is_empty() {
        LeaseRequest::default()
    } else {
        serde_json::from_slice(&body).unwrap_or_default()
    };

    let raw_key = extract_bearer(&headers).or_else(|| {
        req.license_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    });

    let Some(raw_key) = raw_key else {
        return json_no_store(
            StatusCode::UNAUTHORIZED,
            json!({
                "error": "missing_license_key",
                "key_length": 0,
                "message": "Missing license key (received key length: 0 chars). Pass Authorization: Bearer <CRIMSON_LICENSE_KEY>."
            }),
        );
    };

    let mut session_id = req
        .session_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(64).collect::<String>())
        .unwrap_or_default();

    if is_heartbeat && session_id.is_empty() {
        return json_no_store(
            StatusCode::BAD_REQUEST,
            json!({
                "error": "missing_session_id",
                "message": "POST /v1/heartbeat requires a session_id."
            }),
        );
    }
    if session_id.is_empty() {
        session_id = random_hex(16);
    }

    let machine = sanitize_machine(req.machine.as_deref());
    let now = now_unix_sec();
    let ttl = state.config.lease_ttl_sec;
    let grace = state.config.lease_grace_sec;
    let key_len = raw_key.len();
    let db = state.db.clone();
    let sid_clone = session_id.clone();
    let machine_clone = machine.clone();

    let res = tokio::task::spawn_blocking(move || {
        db.acquire_or_renew_seat(&raw_key, &sid_clone, &machine_clone, now, ttl, grace)
    })
    .await;

    let acq = match res {
        Ok(Ok(a)) => a,
        Ok(Err(e)) => return map_auth_error(e, key_len),
        Err(e) => {
            tracing::error!("spawn_blocking failed: {e}");
            return json_no_store(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "error": "internal_error" }),
            );
        }
    };

    let payload = LeasePayload {
        v: 1,
        sub: acq.sub,
        tier: acq.tier,
        iat: now,
        exp: acq.exp,
        grace: acq.grace,
        nonce: random_hex(32),
        machine,
        seats: acq.max_seats,
        sealed_key: random_hex(32),
    };

    let lease = match sign_lease(&payload, &state.signing_key) {
        Ok(l) => l,
        Err(e) => {
            tracing::error!("Ed25519 signing failed: {e}");
            return json_no_store(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "error": "signing_failed" }),
            );
        }
    };

    let effective_ttl = (acq.exp - now).max(1);
    let refresh_after_sec =
        ((effective_ttl as f64) * state.config.refresh_ratio).floor() as i64;
    let refresh_after_sec = refresh_after_sec.max(MIN_REFRESH_SEC);

    json_no_store(
        StatusCode::OK,
        json!({
            "lease": lease,
            "payload": payload,
            "session_id": acq.session_id,
            "refresh_after_sec": refresh_after_sec
        }),
    )
}

#[derive(Deserialize)]
struct DownloadQuery {
    os: Option<String>,
    arch: Option<String>,
    version: Option<String>,
    format: Option<String>,
}

fn validate_download_target(
    os: Option<&str>,
    arch: Option<&str>,
    version: Option<&str>,
    default_version: Option<&str>,
) -> Result<(String, String, Option<String>, String), String> {
    let os = os.map(str::trim).unwrap_or("").to_ascii_lowercase();
    if !matches!(os.as_str(), "linux" | "windows" | "macos") {
        return Err("os must be one of: linux, windows, macos".to_string());
    }
    let arch = arch.map(str::trim).unwrap_or("").to_ascii_lowercase();
    if !matches!(arch.as_str(), "x86_64" | "arm64") {
        return Err("arch must be one of: x86_64, arm64".to_string());
    }

    let raw_ver = version
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "latest")
        .or(default_version);

    let clean_ver = match raw_ver {
        Some(v) => {
            if v.len() > 64
                || v.contains("..")
                || !v
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
            {
                return Err("version contains disallowed characters".to_string());
            }
            Some(v.to_string())
        }
        None => None,
    };

    let ext = if os == "windows" { "zip" } else { "tar.gz" };
    let filename = match &clean_ver {
        Some(v) => format!("crimson-{v}-{os}-{arch}.{ext}"),
        None => format!("crimson-{os}-{arch}.{ext}"),
    };
    Ok((os, arch, clean_ver, filename))
}

async fn handle_download(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<DownloadQuery>,
) -> Response {
    let raw_key = extract_bearer(&headers).or_else(|| {
        headers
            .get("x-crimson-license-key")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    });

    let Some(raw_key) = raw_key else {
        return json_no_store(
            StatusCode::UNAUTHORIZED,
            json!({
                "error": "missing_license_key",
                "key_length": 0,
                "message": "Binary downloads require Authorization: Bearer <CRIMSON_LICENSE_KEY>."
            }),
        );
    };

    let now = now_unix_sec();
    let key_len = raw_key.len();
    let db = state.db.clone();
    let auth = tokio::task::spawn_blocking(move || db.verify_active_key(&raw_key, now)).await;
    match auth {
        Ok(Ok(_verified)) => {}
        Ok(Err(e)) => return map_auth_error(e, key_len),
        Err(_) => {
            return json_no_store(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "error": "internal_error" }),
            );
        }
    }

    let (os, arch, version, filename) = match validate_download_target(
        query.os.as_deref(),
        query.arch.as_deref(),
        query.version.as_deref(),
        state.config.default_version.as_deref(),
    ) {
        Ok(v) => v,
        Err(msg) => {
            return json_no_store(
                StatusCode::BAD_REQUEST,
                json!({ "error": "invalid_download_params", "message": msg }),
            );
        }
    };

    let format = query
        .format
        .as_deref()
        .map(str::trim)
        .unwrap_or("redirect")
        .to_ascii_lowercase();
    if !matches!(format.as_str(), "redirect" | "json") {
        return json_no_store(
            StatusCode::BAD_REQUEST,
            json!({ "error": "invalid_format", "message": "format must be redirect or json" }),
        );
    }

    // Mode 1: Cloudflare R2 pure-Rust SigV4 presigned URL (5-minute TTL).
    if let Some(r2) = &state.config.r2 {
        let url = presign_r2_get_url(r2, &filename, now);
        if format == "json" {
            return json_no_store(
                StatusCode::OK,
                json!({
                    "ok": true,
                    "url": url,
                    "expires_in": r2.presign_ttl_sec,
                    "filename": filename,
                    "os": os,
                    "arch": arch,
                    "version": version
                }),
            );
        }
        let Ok(loc) = HeaderValue::from_str(&url) else {
            return json_no_store(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "error": "invalid_presigned_url" }),
            );
        };
        let mut res = StatusCode::FOUND.into_response();
        res.headers_mut().insert(header::LOCATION, loc);
        res.headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        return res;
    }

    // Mode 2: Local CRIMSON_BINARIES_DIR streaming with canonical path-traversal defense.
    let Some(base_dir) = &state.config.binaries_dir else {
        return json_no_store(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({
                "error": "downloads_not_configured",
                "message": "Configure R2_* or CRIMSON_BINARIES_DIR to serve binary downloads."
            }),
        );
    };

    let canonical_base = match std::fs::canonicalize(base_dir) {
        Ok(p) => p,
        Err(_) => {
            return json_no_store(
                StatusCode::NOT_FOUND,
                json!({ "error": "binary_not_found", "filename": filename }),
            );
        }
    };
    let candidate = canonical_base.join(&filename);
    let canonical_target = match std::fs::canonicalize(&candidate) {
        Ok(p) => p,
        Err(_) => {
            return json_no_store(
                StatusCode::NOT_FOUND,
                json!({ "error": "binary_not_found", "filename": filename }),
            );
        }
    };
    if !canonical_target.starts_with(&canonical_base) || !canonical_target.is_file() {
        return json_no_store(
            StatusCode::FORBIDDEN,
            json!({ "error": "path_traversal_denied" }),
        );
    }

    let Ok(meta) = tokio::fs::metadata(&canonical_target).await else {
        return json_no_store(
            StatusCode::NOT_FOUND,
            json!({ "error": "binary_not_found", "filename": filename }),
        );
    };

    if format == "json" {
        return json_no_store(
            StatusCode::OK,
            json!({
                "ok": true,
                "mode": "local",
                "filename": filename,
                "size": meta.len(),
                "os": os,
                "arch": arch,
                "version": version
            }),
        );
    }

    let Ok(file) = tokio::fs::File::open(&canonical_target).await else {
        return json_no_store(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "error": "binary_read_failed" }),
        );
    };
    let stream = ReaderStream::with_capacity(file, 64 * 1024);
    let body = Body::from_stream(stream);
    let mut res = Response::new(body);
    *res.status_mut() = StatusCode::OK;
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    if let Ok(len_hdr) = HeaderValue::from_str(&meta.len().to_string()) {
        res.headers_mut().insert(header::CONTENT_LENGTH, len_hdr);
    }
    if let Ok(disp) = HeaderValue::from_str(&format!("attachment; filename=\"{filename}\"")) {
        res.headers_mut().insert(header::CONTENT_DISPOSITION, disp);
    }
    res.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    res
}

async fn handle_polar_webhook(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(secret) = state.config.polar_webhook_secret.as_deref() else {
        return json_no_store(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({ "error": "polar_webhook_not_configured" }),
        );
    };

    let webhook_id = headers
        .get("webhook-id")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let webhook_ts = headers
        .get("webhook-timestamp")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let webhook_sig = headers
        .get("webhook-signature")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    let now = now_unix_sec();
    if let Err(reason) = verify_polar_webhook_signature(
        secret,
        webhook_id,
        webhook_ts,
        webhook_sig,
        &body,
        now,
        WEBHOOK_MAX_SKEW_SEC,
    ) {
        return json_no_store(
            StatusCode::UNAUTHORIZED,
            json!({ "error": "invalid_webhook_signature", "message": reason }),
        );
    }

    let Ok(event): Result<Value, _> = serde_json::from_slice(&body) else {
        return json_no_store(
            StatusCode::BAD_REQUEST,
            json!({ "error": "invalid_json" }),
        );
    };
    let event_type = event.get("type").and_then(Value::as_str).unwrap_or("");
    let data = event.get("data").unwrap_or(&Value::Null);
    let external_id = data
        .get("id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    match event_type {
        "subscription.active" | "order.paid" => {
            let Some(ext_id) = external_id else {
                return json_no_store(
                    StatusCode::BAD_REQUEST,
                    json!({ "error": "missing_external_id" }),
                );
            };
            let sub = data
                .pointer("/customer/email")
                .or_else(|| data.pointer("/user/email"))
                .or_else(|| data.get("customer_id"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(&ext_id)
                .to_string();

            let tier = data
                .pointer("/product/metadata/tier")
                .or_else(|| data.pointer("/metadata/tier"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("pro")
                .to_ascii_lowercase();

            let max_seats = data
                .pointer("/product/metadata/max_seats")
                .or_else(|| data.pointer("/metadata/max_seats"))
                .and_then(|v| {
                    v.as_u64()
                        .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
                })
                .filter(|&n| n >= 1)
                .map(|n| n.min(10000) as u32)
                .unwrap_or(5);

            let db = state.db.clone();
            let ext_clone = ext_id.clone();
            let sub_clone = sub.clone();
            let tier_clone = tier.clone();
            let res = tokio::task::spawn_blocking(move || {
                db.upsert_external_license(&ext_clone, &sub_clone, &tier_clone, max_seats, None)
            })
            .await;

            match res {
                Ok(Ok((id, new_key, final_sub, created))) => json_no_store(
                    StatusCode::OK,
                    json!({
                        "ok": true,
                        "action": if created { "issued" } else { "reactivated" },
                        "id": id,
                        "sub": final_sub,
                        "external_id": ext_id,
                        "tier": tier,
                        "max_seats": max_seats,
                        "license_key": new_key
                    }),
                ),
                _ => json_no_store(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    json!({ "error": "webhook_processing_failed" }),
                ),
            }
        }
        "subscription.revoked" | "subscription.canceled" => {
            let Some(ext_id) = external_id else {
                return json_no_store(
                    StatusCode::BAD_REQUEST,
                    json!({ "error": "missing_external_id" }),
                );
            };
            let db = state.db.clone();
            let ext_clone = ext_id.clone();
            let res =
                tokio::task::spawn_blocking(move || db.revoke_by_external_id(&ext_clone)).await;
            match res {
                Ok(Ok(Some((id, sub)))) => json_no_store(
                    StatusCode::OK,
                    json!({
                        "ok": true,
                        "action": "revoked",
                        "id": id,
                        "sub": sub,
                        "external_id": ext_id
                    }),
                ),
                Ok(Ok(None)) => json_no_store(
                    StatusCode::OK,
                    json!({
                        "ok": true,
                        "action": "noop_not_found",
                        "external_id": ext_id
                    }),
                ),
                _ => json_no_store(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    json!({ "error": "webhook_processing_failed" }),
                ),
            }
        }
        _ => json_no_store(
            StatusCode::OK,
            json!({ "ok": true, "ignored": true, "event_type": event_type }),
        ),
    }
}

async fn handle_admin_list_keys(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Response {
    if !authorize_admin(&headers, &state.config.admin_token) {
        return json_no_store(StatusCode::UNAUTHORIZED, json!({ "error": "unauthorized" }));
    }
    let now = now_unix_sec();
    let db = state.db.clone();
    match tokio::task::spawn_blocking(move || db.list_keys(now)).await {
        Ok(Ok(keys)) => json_no_store(StatusCode::OK, json!({ "ok": true, "keys": keys })),
        _ => json_no_store(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "error": "internal_error" }),
        ),
    }
}

#[derive(Deserialize)]
struct AdminCreateKeyRequest {
    sub: String,
    tier: Option<String>,
    max_seats: Option<u32>,
    expires_at: Option<i64>,
    license_key: Option<String>,
    external_id: Option<String>,
}

async fn handle_admin_create_key(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !authorize_admin(&headers, &state.config.admin_token) {
        return json_no_store(StatusCode::UNAUTHORIZED, json!({ "error": "unauthorized" }));
    }
    let Ok(req): Result<AdminCreateKeyRequest, _> = serde_json::from_slice(&body) else {
        return json_no_store(
            StatusCode::BAD_REQUEST,
            json!({ "error": "invalid_json", "message": "Expected JSON object with `sub`" }),
        );
    };
    let sub = req.sub.trim().to_string();
    if sub.is_empty() {
        return json_no_store(
            StatusCode::BAD_REQUEST,
            json!({ "error": "invalid_sub", "message": "sub is required" }),
        );
    }
    let tier = req
        .tier
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("pro")
        .to_string();
    let max_seats = req.max_seats.unwrap_or(1).max(1);
    let expires_at = req.expires_at;
    let custom_key = req.license_key;
    let external_id = req.external_id;
    let db = state.db.clone();

    match tokio::task::spawn_blocking(move || {
        db.create_key(
            &sub,
            &tier,
            max_seats,
            expires_at,
            custom_key.as_deref(),
            external_id.as_deref(),
        )
    })
    .await
    {
        Ok(Ok(created)) => json_no_store(
            StatusCode::CREATED,
            json!({
                "ok": true,
                "id": created.id,
                "license_key": created.license_key,
                "key_hash": created.key_hash,
                "key_prefix": created.key_prefix,
                "sub": created.sub,
                "tier": created.tier,
                "max_seats": created.max_seats,
                "expires_at": created.expires_at,
                "revoked": created.revoked,
                "external_id": created.external_id,
                "created_at": created.created_at
            }),
        ),
        Ok(Err(e)) => json_no_store(
            StatusCode::CONFLICT,
            json!({ "error": "create_failed", "message": e }),
        ),
        Err(_) => json_no_store(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "error": "internal_error" }),
        ),
    }
}

async fn handle_admin_revoke_key(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    if !authorize_admin(&headers, &state.config.admin_token) {
        return json_no_store(StatusCode::UNAUTHORIZED, json!({ "error": "unauthorized" }));
    }
    if id.trim().is_empty() {
        return json_no_store(StatusCode::BAD_REQUEST, json!({ "error": "missing_id" }));
    }
    let db = state.db.clone();
    match tokio::task::spawn_blocking(move || db.revoke_key(&id)).await {
        Ok(Ok(Some((rev_id, sub, key_hash)))) => json_no_store(
            StatusCode::OK,
            json!({
                "ok": true,
                "revoked": true,
                "id": rev_id,
                "sub": sub,
                "key_hash": key_hash
            }),
        ),
        Ok(Ok(None)) => json_no_store(StatusCode::NOT_FOUND, json!({ "error": "not_found" })),
        _ => json_no_store(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "error": "internal_error" }),
        ),
    }
}

async fn handle_admin_list_seats(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Response {
    if !authorize_admin(&headers, &state.config.admin_token) {
        return json_no_store(StatusCode::UNAUTHORIZED, json!({ "error": "unauthorized" }));
    }
    let now = now_unix_sec();
    let db = state.db.clone();
    match tokio::task::spawn_blocking(move || db.list_active_seats(now)).await {
        Ok(Ok(seats)) => json_no_store(StatusCode::OK, json!({ "ok": true, "seats": seats })),
        _ => json_no_store(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "error": "internal_error" }),
        ),
    }
}
