use std::path::PathBuf;

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use crimson_server::config::{R2Config, ServerConfig};
use crimson_server::crypto::{
    generate_keypair, now_unix_sec, parse_ed25519_private_key, pubkey_hex_from_signing_key,
    sign_lease, sign_polar_webhook, verify_lease, LeasePayload,
};
use crimson_server::db::Database;
use crimson_server::r2::{format_amz_timestamps, presign_r2_get_url};
use crimson_server::routes::{build_router, AppState};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tempfile::TempDir;
use tower::ServiceExt;

const TEST_ADMIN_TOKEN: &str = "test-admin-secret-token-0123456789";
const TEST_POLAR_SECRET: &str = "whsec_dGVzdF9wb2xhcl93ZWJob29rX3NlY3JldF8xMjM0NTY=";

struct TestHarness {
    app: axum::Router,
    pubkey_hex: String,
    _tmp: TempDir,
    binaries_dir: PathBuf,
}

fn make_harness(with_r2: bool) -> TestHarness {
    let tmp = TempDir::new().expect("tempdir");
    let binaries_dir = tmp.path().join("binaries");
    std::fs::create_dir_all(&binaries_dir).expect("create binaries dir");

    let pair = generate_keypair().expect("keygen");
    let r2 = if with_r2 {
        Some(R2Config {
            account_id: "acct1234567890".to_string(),
            bucket: "crimson-releases".to_string(),
            access_key_id: "AKIAEXAMPLEKEYID".to_string(),
            secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_string(),
            key_prefix: "releases".to_string(),
            presign_ttl_sec: 300,
        })
    } else {
        None
    };

    let cfg = ServerConfig {
        bind_addr: "127.0.0.1:0".to_string(),
        db_path: tmp.path().join("crimson.db"),
        ed25519_private_key: pair.private_key_pkcs8_b64,
        admin_token: TEST_ADMIN_TOKEN.to_string(),
        lease_ttl_sec: 900,
        lease_grace_sec: 900,
        refresh_ratio: 0.66,
        binaries_dir: Some(binaries_dir.clone()),
        default_version: Some("158.0.8127.36".to_string()),
        r2,
        polar_webhook_secret: Some(TEST_POLAR_SECRET.to_string()),
    };

    let db = Database::open(&cfg.db_path).expect("open db");
    let state = AppState::new(cfg, db).expect("app state");
    let app = build_router(state);
    TestHarness {
        app,
        pubkey_hex: pair.pubkey_hex,
        _tmp: tmp,
        binaries_dir,
    }
}

async fn send_json(
    app: &axum::Router,
    method: Method,
    uri: &str,
    bearer: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(tok) = bearer {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {tok}"));
    }
    let req_body = match body {
        Some(v) => {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Body::from(serde_json::to_vec(&v).expect("json encode"))
        }
        None => Body::empty(),
    };
    let req = builder.body(req_body).expect("build request");
    let res = app.clone().oneshot(req).await.expect("oneshot");
    let status = res.status();
    let bytes = res
        .into_body()
        .collect()
        .await
        .expect("collect body")
        .to_bytes();
    let val = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, val)
}

async fn admin_create_key(
    app: &axum::Router,
    sub: &str,
    max_seats: u32,
    expires_at: Option<i64>,
) -> Value {
    let mut payload = json!({
        "sub": sub,
        "tier": "pro",
        "max_seats": max_seats,
    });
    if let Some(exp) = expires_at {
        payload["expires_at"] = json!(exp);
    }
    let (status, body) = send_json(
        app,
        Method::POST,
        "/v1/admin/keys",
        Some(TEST_ADMIN_TOKEN),
        Some(payload),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "create key failed: {body}");
    body
}

#[test]
fn keygen_pkcs8_and_hex_seed_roundtrip_and_0058_sign_verify() {
    let pair = generate_keypair().expect("keygen");
    assert_eq!(pair.pubkey_hex.len(), 64);
    assert!(pair.pubkey_hex.bytes().all(|b| b.is_ascii_hexdigit()));

    let key_from_pkcs8 =
        parse_ed25519_private_key(&pair.private_key_pkcs8_b64).expect("parse pkcs8");
    assert_eq!(pubkey_hex_from_signing_key(&key_from_pkcs8), pair.pubkey_hex);

    // Also accept raw 64-hex 32-byte seed.
    let seed_hex = hex::encode(key_from_pkcs8.to_bytes());
    assert_eq!(seed_hex.len(), 64);
    let key_from_hex = parse_ed25519_private_key(&seed_hex).expect("parse hex seed");
    assert_eq!(pubkey_hex_from_signing_key(&key_from_hex), pair.pubkey_hex);

    let now = now_unix_sec();
    let payload = LeasePayload {
        v: 1,
        sub: "alice@example.com".to_string(),
        tier: "pro".to_string(),
        iat: now,
        exp: now + 900,
        grace: 900,
        nonce: "a".repeat(64),
        machine: "0123456789abcdef".to_string(),
        seats: 3,
        sealed_key: "b".repeat(64),
    };
    let lease = sign_lease(&payload, &key_from_pkcs8).expect("sign");
    assert_eq!(lease.matches('.').count(), 1);
    assert!(!lease.contains('='));

    let verified = verify_lease(&lease, &pair.pubkey_hex).expect("verify");
    assert_eq!(verified, payload);

    // Tampered payload must fail signature verification.
    let (p_b64, s_b64) = lease.split_once('.').unwrap();
    let mut tampered = p_b64.as_bytes().to_vec();
    tampered[0] = if tampered[0] == b'e' { b'f' } else { b'e' };
    let bad_lease = format!("{}.{s_b64}", String::from_utf8(tampered).unwrap());
    assert!(verify_lease(&bad_lease, &pair.pubkey_hex).is_err());
}

#[tokio::test]
async fn health_admin_auth_and_key_lifecycle() {
    let h = make_harness(false);

    // Health endpoint works publicly.
    let (status, health) = send_json(&h.app, Method::GET, "/health", None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(health["ok"], true);
    assert_eq!(health["service"], "crimson-server");
    assert_eq!(health["keys"], 0);
    assert_eq!(health["active_seats"], 0);

    // Embedded Admin UI returns HTML.
    let req = Request::builder()
        .method(Method::GET)
        .uri("/admin")
        .body(Body::empty())
        .unwrap();
    let res = h.app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let html_bytes = res.into_body().collect().await.unwrap().to_bytes();
    let html = String::from_utf8(html_bytes.to_vec()).unwrap();
    assert!(html.contains("Crimson License Server"));

    // Admin API rejects missing or wrong token.
    let (st, _) = send_json(&h.app, Method::GET, "/v1/admin/keys", None, None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, _) = send_json(&h.app, Method::GET, "/v1/admin/keys", Some("wrong-token"), None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // Create, list, lease, check seats, revoke.
    let created = admin_create_key(&h.app, "bob@example.com", 2, None).await;
    let raw_key = created["license_key"].as_str().unwrap().to_string();
    let key_id = created["id"].as_str().unwrap().to_string();
    assert!(raw_key.starts_with("crim_live_"));

    let (st, keys_list) =
        send_json(&h.app, Method::GET, "/v1/admin/keys", Some(TEST_ADMIN_TOKEN), None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(keys_list["keys"].as_array().unwrap().len(), 1);
    // Plaintext key must never be stored/returned in list.
    assert!(!keys_list.to_string().contains(&raw_key));

    // Acquire lease and verify Ed25519 signature against pubkey_hex.
    let (st, lease_res) = send_json(
        &h.app,
        Method::POST,
        "/v1/lease",
        Some(&raw_key),
        Some(json!({ "machine": "deadbeef01234567" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "lease failed: {lease_res}");
    let lease_str = lease_res["lease"].as_str().unwrap();
    let session_id = lease_res["session_id"].as_str().unwrap().to_string();
    assert!(lease_res["refresh_after_sec"].as_i64().unwrap() >= 30);

    let verified = verify_lease(lease_str, &h.pubkey_hex).expect("verify server lease");
    assert_eq!(verified.v, 1);
    assert_eq!(verified.sub, "bob@example.com");
    assert_eq!(verified.tier, "pro");
    assert_eq!(verified.seats, 2);
    assert_eq!(verified.machine, "deadbeef01234567");
    assert_eq!(verified.nonce.len(), 64);
    assert_eq!(verified.sealed_key.len(), 64);

    // Heartbeat refreshes same seat without consuming an extra slot.
    let (st, hb_bad) =
        send_json(&h.app, Method::POST, "/v1/heartbeat", Some(&raw_key), Some(json!({}))).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(hb_bad["error"], "missing_session_id");

    let (st, hb_res) = send_json(
        &h.app,
        Method::POST,
        "/v1/heartbeat",
        Some(&raw_key),
        Some(json!({ "session_id": session_id, "machine": "deadbeef01234567" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let hb_verified = verify_lease(hb_res["lease"].as_str().unwrap(), &h.pubkey_hex).unwrap();
    assert_eq!(hb_verified.sub, "bob@example.com");
    assert_ne!(hb_verified.nonce, verified.nonce);

    // Admin seats shows exactly 1 active seat.
    let (st, seats_res) =
        send_json(&h.app, Method::GET, "/v1/admin/seats", Some(TEST_ADMIN_TOKEN), None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(seats_res["seats"].as_array().unwrap().len(), 1);

    // Invalid key returns 401 with key_length diagnostic without echoing the key.
    let bad_key = "crim_live_definitely_wrong_key_12345";
    let (st, bad_res) = send_json(&h.app, Method::POST, "/v1/lease", Some(bad_key), None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(bad_res["error"], "invalid_license_key");
    assert_eq!(bad_res["key_length"], bad_key.len());
    assert!(!bad_res.to_string().contains(bad_key));

    // Revoke key -> subsequent lease returns 403 license_revoked and seats cleared.
    let (st, rev_res) = send_json(
        &h.app,
        Method::DELETE,
        &format!("/v1/admin/keys/{key_id}"),
        Some(TEST_ADMIN_TOKEN),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(rev_res["revoked"], true);

    let (st, post_rev) = send_json(&h.app, Method::POST, "/v1/lease", Some(&raw_key), None).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(post_rev["error"], "license_revoked");
}

#[tokio::test]
async fn atomic_concurrent_seat_limit_enforcement() {
    let h = make_harness(false);
    let created = admin_create_key(&h.app, "flood@example.com", 3, None).await;
    let raw_key = created["license_key"].as_str().unwrap().to_string();

    // Launch 16 concurrent distinct sessions competing for 3 seats.
    let mut handles = Vec::new();
    for i in 0..16u32 {
        let app = h.app.clone();
        let key = raw_key.clone();
        handles.push(tokio::spawn(async move {
            let sid = format!("sess-{i:04}");
            send_json(
                &app,
                Method::POST,
                "/v1/lease",
                Some(&key),
                Some(json!({ "session_id": sid, "machine": format!("{i:016x}") })),
            )
            .await
        }));
    }

    let mut ok_count = 0usize;
    let mut limit_count = 0usize;
    for handle in handles {
        let (status, body) = handle.await.unwrap();
        match status {
            StatusCode::OK => ok_count += 1,
            StatusCode::TOO_MANY_REQUESTS => {
                assert_eq!(body["error"], "seat_limit_reached");
                assert_eq!(body["max_seats"], 3);
                limit_count += 1;
            }
            other => panic!("unexpected status {other}: {body}"),
        }
    }

    assert_eq!(ok_count, 3, "exactly 3 seats must be granted");
    assert_eq!(limit_count, 13, "remaining 13 must hit 429 seat_limit_reached");
}

#[tokio::test]
async fn gated_download_local_streaming_and_traversal_protection() {
    let h = make_harness(false);
    let created = admin_create_key(&h.app, "dl@example.com", 2, None).await;
    let raw_key = created["license_key"].as_str().unwrap().to_string();

    let payload_bytes = b"CRIMSON_ARCHIVE_BINARY_PAYLOAD_1234567890";
    let target = h.binaries_dir.join("crimson-158.0.8127.36-linux-x86_64.tar.gz");
    std::fs::write(&target, payload_bytes).unwrap();

    // Unauthenticated download -> 401.
    let (st, err) = send_json(
        &h.app,
        Method::GET,
        "/v1/download?os=linux&arch=x86_64",
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(err["error"], "missing_license_key");

    // Path traversal attempt in version -> 400.
    let (st, err) = send_json(
        &h.app,
        Method::GET,
        "/v1/download?os=linux&arch=x86_64&version=..%2F..%2Fetc%2Fpasswd",
        Some(&raw_key),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(err["error"], "invalid_download_params");

    // JSON metadata format -> 200.
    let (st, meta) = send_json(
        &h.app,
        Method::GET,
        "/v1/download?os=linux&arch=x86_64&format=json",
        Some(&raw_key),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(meta["mode"], "local");
    assert_eq!(meta["filename"], "crimson-158.0.8127.36-linux-x86_64.tar.gz");
    assert_eq!(meta["size"], payload_bytes.len());

    // Stream binary directly -> 200 with exact bytes.
    let req = Request::builder()
        .method(Method::GET)
        .uri("/v1/download?os=linux&arch=x86_64")
        .header(header::AUTHORIZATION, format!("Bearer {raw_key}"))
        .body(Body::empty())
        .unwrap();
    let res = h.app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = res.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&body[..], payload_bytes);
}

#[tokio::test]
async fn gated_download_r2_sigv4_presigned_url() {
    let h = make_harness(true);
    let created = admin_create_key(&h.app, "r2@example.com", 2, None).await;
    let raw_key = created["license_key"].as_str().unwrap().to_string();

    // JSON mode returns presigned R2 URL + expires_in=300.
    let (st, body) = send_json(
        &h.app,
        Method::GET,
        "/v1/download?os=windows&arch=x86_64&version=158.0.8127.36&format=json",
        Some(&raw_key),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "r2 download json failed: {body}");
    assert_eq!(body["expires_in"], 300);
    assert_eq!(body["filename"], "crimson-158.0.8127.36-windows-x86_64.zip");
    let url = body["url"].as_str().unwrap();
    assert!(url.starts_with(
        "https://acct1234567890.r2.cloudflarestorage.com/crimson-releases/releases/crimson-158.0.8127.36-windows-x86_64.zip?"
    ));
    assert!(url.contains("X-Amz-Algorithm=AWS4-HMAC-SHA256"));
    assert!(url.contains("X-Amz-Expires=300"));
    assert!(url.contains("X-Amz-SignedHeaders=host"));
    let sig = url.rsplit("X-Amz-Signature=").next().unwrap();
    assert_eq!(sig.len(), 64);
    assert!(sig.bytes().all(|b| b.is_ascii_hexdigit()));

    // Redirect mode returns 302 with Location header.
    let req = Request::builder()
        .method(Method::GET)
        .uri("/v1/download?os=macos&arch=arm64&format=redirect")
        .header(header::AUTHORIZATION, format!("Bearer {raw_key}"))
        .body(Body::empty())
        .unwrap();
    let res = h.app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::FOUND);
    let loc = res.headers().get(header::LOCATION).unwrap().to_str().unwrap();
    assert!(loc.contains("crimson-158.0.8127.36-macos-arm64.tar.gz"));

    // Deterministic timestamp + SigV4 check.
    let (ds, amz) = format_amz_timestamps(1_700_000_000);
    assert_eq!(ds, "20231114");
    assert_eq!(amz, "20231114T221320Z");
    let cfg = R2Config {
        account_id: "acct".to_string(),
        bucket: "bkt".to_string(),
        access_key_id: "AKID".to_string(),
        secret_access_key: "SECRET".to_string(),
        key_prefix: String::new(),
        presign_ttl_sec: 300,
    };
    let u1 = presign_r2_get_url(&cfg, "file.tar.gz", 1_700_000_000);
    let u2 = presign_r2_get_url(&cfg, "file.tar.gz", 1_700_000_000);
    assert_eq!(u1, u2);
    assert!(u1.contains("X-Amz-Date=20231114T221320Z"));
}

#[tokio::test]
async fn polar_webhook_hmac_verification_issue_idempotency_and_revoke() {
    let h = make_harness(false);
    let now = now_unix_sec();
    let ts_str = now.to_string();

    let active_event = json!({
        "type": "subscription.active",
        "data": {
            "id": "sub_polar_001",
            "customer": { "email": "buyer@example.com" },
            "product": { "metadata": { "tier": "enterprise", "max_seats": 10 } }
        }
    });
    let raw_body = serde_json::to_vec(&active_event).unwrap();

    // Bad signature -> 401.
    let req_bad = Request::builder()
        .method(Method::POST)
        .uri("/v1/webhooks/polar")
        .header("webhook-id", "msg_1")
        .header("webhook-timestamp", &ts_str)
        .header("webhook-signature", "v1,aW52YWxpZA==")
        .body(Body::from(raw_body.clone()))
        .unwrap();
    let res_bad = h.app.clone().oneshot(req_bad).await.unwrap();
    assert_eq!(res_bad.status(), StatusCode::UNAUTHORIZED);

    // Valid HMAC-SHA256 signature -> issues license key.
    let sig = sign_polar_webhook(TEST_POLAR_SECRET, "msg_1", &ts_str, &raw_body);
    let req_ok = Request::builder()
        .method(Method::POST)
        .uri("/v1/webhooks/polar")
        .header("webhook-id", "msg_1")
        .header("webhook-timestamp", &ts_str)
        .header("webhook-signature", &sig)
        .body(Body::from(raw_body.clone()))
        .unwrap();
    let res_ok = h.app.clone().oneshot(req_ok).await.unwrap();
    assert_eq!(res_ok.status(), StatusCode::OK);
    let issued: Value =
        serde_json::from_slice(&res_ok.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(issued["action"], "issued");
    assert_eq!(issued["tier"], "enterprise");
    assert_eq!(issued["max_seats"], 10);
    let polar_key = issued["license_key"].as_str().unwrap().to_string();

    // Replaying the exact same subscription.active is idempotent on external_id.
    let req_replay = Request::builder()
        .method(Method::POST)
        .uri("/v1/webhooks/polar")
        .header("webhook-id", "msg_1")
        .header("webhook-timestamp", &ts_str)
        .header("webhook-signature", &sig)
        .body(Body::from(raw_body))
        .unwrap();
    let res_replay = h.app.clone().oneshot(req_replay).await.unwrap();
    assert_eq!(res_replay.status(), StatusCode::OK);
    let replay: Value =
        serde_json::from_slice(&res_replay.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert_eq!(replay["action"], "reactivated");
    assert_eq!(replay["id"], issued["id"]);

    // Issued key works immediately for /v1/lease.
    let (st, lease_res) =
        send_json(&h.app, Method::POST, "/v1/lease", Some(&polar_key), None).await;
    assert_eq!(st, StatusCode::OK);
    let verified = verify_lease(lease_res["lease"].as_str().unwrap(), &h.pubkey_hex).unwrap();
    assert_eq!(verified.sub, "buyer@example.com");
    assert_eq!(verified.tier, "enterprise");
    assert_eq!(verified.seats, 10);

    // subscription.revoked revokes the key immediately.
    let revoke_event = json!({
        "type": "subscription.revoked",
        "data": { "id": "sub_polar_001" }
    });
    let rev_body = serde_json::to_vec(&revoke_event).unwrap();
    let rev_sig = sign_polar_webhook(TEST_POLAR_SECRET, "msg_2", &ts_str, &rev_body);
    let req_rev = Request::builder()
        .method(Method::POST)
        .uri("/v1/webhooks/polar")
        .header("webhook-id", "msg_2")
        .header("webhook-timestamp", &ts_str)
        .header("webhook-signature", &rev_sig)
        .body(Body::from(rev_body))
        .unwrap();
    let res_rev = h.app.clone().oneshot(req_rev).await.unwrap();
    assert_eq!(res_rev.status(), StatusCode::OK);

    let (st, post_rev) =
        send_json(&h.app, Method::POST, "/v1/lease", Some(&polar_key), None).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(post_rev["error"], "license_revoked");

    // Stale webhook timestamp (> 300s skew) must be rejected with 401.
    let stale_ts = (now - 600).to_string();
    let order_event = json!({
        "type": "order.paid",
        "data": { "id": "ord_polar_002", "user": { "email": "ord@example.com" } }
    });
    let ord_body = serde_json::to_vec(&order_event).unwrap();
    let stale_sig = sign_polar_webhook(TEST_POLAR_SECRET, "msg_3", &stale_ts, &ord_body);
    let req_stale = Request::builder()
        .method(Method::POST)
        .uri("/v1/webhooks/polar")
        .header("webhook-id", "msg_3")
        .header("webhook-timestamp", &stale_ts)
        .header("webhook-signature", &stale_sig)
        .body(Body::from(ord_body.clone()))
        .unwrap();
    assert_eq!(h.app.clone().oneshot(req_stale).await.unwrap().status(), StatusCode::UNAUTHORIZED);

    // Valid order.paid issues key, then subscription.canceled revokes it.
    let ok_sig = sign_polar_webhook(TEST_POLAR_SECRET, "msg_4", &ts_str, &ord_body);
    let req_ord = Request::builder()
        .method(Method::POST)
        .uri("/v1/webhooks/polar")
        .header("webhook-id", "msg_4")
        .header("webhook-timestamp", &ts_str)
        .header("webhook-signature", &ok_sig)
        .body(Body::from(ord_body))
        .unwrap();
    let res_ord = h.app.clone().oneshot(req_ord).await.unwrap();
    assert_eq!(res_ord.status(), StatusCode::OK);
    let ord_json: Value =
        serde_json::from_slice(&res_ord.into_body().collect().await.unwrap().to_bytes()).unwrap();
    let ord_key = ord_json["license_key"].as_str().unwrap().to_string();

    let cancel_event = json!({
        "type": "subscription.canceled",
        "data": { "id": "ord_polar_002" }
    });
    let cancel_body = serde_json::to_vec(&cancel_event).unwrap();
    let cancel_sig = sign_polar_webhook(TEST_POLAR_SECRET, "msg_5", &ts_str, &cancel_body);
    let req_cancel = Request::builder()
        .method(Method::POST)
        .uri("/v1/webhooks/polar")
        .header("webhook-id", "msg_5")
        .header("webhook-timestamp", &ts_str)
        .header("webhook-signature", &cancel_sig)
        .body(Body::from(cancel_body))
        .unwrap();
    assert_eq!(h.app.clone().oneshot(req_cancel).await.unwrap().status(), StatusCode::OK);
    let (st, _) = send_json(&h.app, Method::POST, "/v1/lease", Some(&ord_key), None).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn expired_license_rejected_for_lease_and_download() {
    let h = make_harness(true);
    let past = now_unix_sec() - 60;
    let created = admin_create_key(&h.app, "expired@example.com", 2, Some(past)).await;
    let raw_key = created["license_key"].as_str().unwrap().to_string();

    let (st, body) = send_json(&h.app, Method::POST, "/v1/lease", Some(&raw_key), None).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "license_expired");

    let (st, body) = send_json(
        &h.app,
        Method::GET,
        "/v1/download?os=linux&arch=x86_64&format=json",
        Some(&raw_key),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "license_expired");
}

#[test]
fn db_prunes_expired_seats_before_checking_limit() {
    let db = Database::open_in_memory().expect("in-memory db");
    let created = db
        .create_key("prune@example.com", "pro", 1, None, None, None)
        .expect("create key");
    let t0 = 1_800_000_000i64;
    db.acquire_or_renew_seat(&created.license_key, "sess-old", "aaaa", t0, 60, 0)
        .expect("first seat");

    // Still active at t0 + 30 -> second session hits seat limit.
    let err = db
        .acquire_or_renew_seat(&created.license_key, "sess-new", "bbbb", t0 + 30, 60, 0)
        .unwrap_err();
    assert!(matches!(err, crimson_server::db::LicenseAuthError::SeatLimit { .. }));

    // Past expiry at t0 + 61 -> old seat is atomically pruned and new seat succeeds.
    let acq = db
        .acquire_or_renew_seat(&created.license_key, "sess-new", "bbbb", t0 + 61, 60, 0)
        .expect("new seat after prune");
    assert_eq!(acq.session_id, "sess-new");
}

#[test]
fn cli_keygen_and_sign_dev_lease_roundtrip() {
    let bin = env!("CARGO_BIN_EXE_crimson-server");
    let out = std::process::Command::new(bin)
        .args(["keygen", "--json"])
        .output()
        .expect("run keygen");
    assert!(out.status.success(), "keygen failed: {:?}", out.stderr);
    let pair: Value = serde_json::from_slice(&out.stdout).expect("parse keygen json");
    let priv_b64 = pair["private_key_pkcs8_b64"].as_str().unwrap();
    let pub_hex = pair["pubkey_hex"].as_str().unwrap();
    assert_eq!(pub_hex.len(), 64);

    let out2 = std::process::Command::new(bin)
        .args([
            "sign-dev-lease",
            "--private-key",
            priv_b64,
            "--sub",
            "cli-test",
            "--tier",
            "enterprise",
            "--seats",
            "4",
            "--json",
        ])
        .output()
        .expect("run sign-dev-lease");
    assert!(out2.status.success(), "sign-dev-lease failed: {:?}", out2.stderr);
    let signed: Value = serde_json::from_slice(&out2.stdout).expect("parse lease json");
    assert_eq!(signed["pubkey_hex"].as_str().unwrap(), pub_hex);
    let verified = verify_lease(signed["lease"].as_str().unwrap(), pub_hex).expect("verify cli lease");
    assert_eq!(verified.sub, "cli-test");
    assert_eq!(verified.tier, "enterprise");
    assert_eq!(verified.seats, 4);
}
