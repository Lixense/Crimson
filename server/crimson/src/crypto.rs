use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
use base64::Engine;
use ed25519_dalek::pkcs8::{DecodePrivateKey, EncodePrivateKey};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

/// Exact Patch 0058 lease payload JSON contract shared across C++, Worker,
/// Python, TypeScript, and Rust.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct LeasePayload {
    pub v: u32,
    pub sub: String,
    pub tier: String,
    pub iat: i64,
    pub exp: i64,
    pub grace: i64,
    pub nonce: String,
    pub machine: String,
    pub seats: u32,
    pub sealed_key: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GeneratedKeypair {
    pub private_key_pkcs8_b64: String,
    pub pubkey_hex: String,
}

/// Generate a fresh Ed25519 keypair in PKCS#8 base64 + 64-hex raw public key
/// format (100% compatible with `server/license-worker/scripts/keygen.mjs`).
pub fn generate_keypair() -> Result<GeneratedKeypair, String> {
    let signing_key = SigningKey::generate(&mut OsRng);
    let pkcs8 = signing_key
        .to_pkcs8_der()
        .map_err(|e| format!("failed to encode PKCS#8 DER: {e}"))?;
    let private_key_pkcs8_b64 = B64_STD.encode(pkcs8.as_bytes());
    let pubkey_hex = hex::encode(signing_key.verifying_key().to_bytes());
    Ok(GeneratedKeypair {
        private_key_pkcs8_b64,
        pubkey_hex,
    })
}

/// Load an Ed25519 `SigningKey` from either:
/// 1. 64-char hex raw 32-byte seed, OR
/// 2. Base64-encoded PKCS#8 DER (matching `keygen.mjs` & Cloudflare Worker).
pub fn parse_ed25519_private_key(raw: &str) -> Result<SigningKey, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("ED25519_PRIVATE_KEY is empty".to_string());
    }
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        let bytes = hex::decode(trimmed).map_err(|e| format!("invalid hex seed: {e}"))?;
        let seed: [u8; 32] = bytes
            .try_into()
            .map_err(|_| "Ed25519 seed must be 32 bytes".to_string())?;
        return Ok(SigningKey::from_bytes(&seed));
    }

    // Accept standard base64 or base64url (with or without padding).
    let normalized = trimmed.replace('-', "+").replace('_', "/");
    let pad = (4 - (normalized.len() % 4)) % 4;
    let padded = format!("{normalized}{}", "=".repeat(pad));
    let der = B64_STD
        .decode(padded.as_bytes())
        .map_err(|e| format!("invalid base64 PKCS#8 ED25519_PRIVATE_KEY: {e}"))?;
    SigningKey::from_pkcs8_der(&der)
        .map_err(|e| format!("invalid PKCS#8 Ed25519 private key DER: {e}"))
}

pub fn pubkey_hex_from_signing_key(key: &SigningKey) -> String {
    hex::encode(key.verifying_key().to_bytes())
}

/// Sign a `LeasePayload` using Patch 0058 wire format:
/// `<b64url_nopad(payload_json_utf8)>.<b64url_nopad(64B_ed25519_sig)>`
/// signing the raw UTF-8 `payload_json_utf8` bytes.
pub fn sign_lease(payload: &LeasePayload, key: &SigningKey) -> Result<String, String> {
    let payload_bytes =
        serde_json::to_vec(payload).map_err(|e| format!("failed to serialize payload: {e}"))?;
    let sig: Signature = key.sign(&payload_bytes);
    let payload_b64 = B64_URL.encode(&payload_bytes);
    let sig_b64 = B64_URL.encode(sig.to_bytes());
    Ok(format!("{payload_b64}.{sig_b64}"))
}

/// Verify a Patch 0058 signed lease against a 64-char hex Ed25519 public key.
pub fn verify_lease(lease: &str, pubkey_hex: &str) -> Result<LeasePayload, String> {
    let trimmed = lease.trim();
    let mut parts = trimmed.split('.');
    let payload_b64 = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "missing lease payload part".to_string())?;
    let sig_b64 = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "missing lease signature part".to_string())?;
    if parts.next().is_some() {
        return Err("lease contains unexpected extra '.' separator".to_string());
    }

    let payload_bytes = B64_URL
        .decode(payload_b64.trim_end_matches('='))
        .map_err(|e| format!("invalid payload base64url: {e}"))?;
    let sig_bytes = B64_URL
        .decode(sig_b64.trim_end_matches('='))
        .map_err(|e| format!("invalid signature base64url: {e}"))?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| "signature must be 64 bytes".to_string())?;
    let signature = Signature::from_bytes(&sig_arr);

    let pk_bytes = hex::decode(pubkey_hex.trim())
        .map_err(|e| format!("invalid pubkey hex: {e}"))?;
    let pk_arr: [u8; 32] = pk_bytes
        .try_into()
        .map_err(|_| "pubkey must be 32 bytes".to_string())?;
    let verifying_key = VerifyingKey::from_bytes(&pk_arr)
        .map_err(|e| format!("invalid Ed25519 public key: {e}"))?;

    verifying_key
        .verify(&payload_bytes, &signature)
        .map_err(|_| "Ed25519 signature verification failed".to_string())?;

    serde_json::from_slice::<LeasePayload>(&payload_bytes)
        .map_err(|e| format!("invalid lease JSON payload: {e}"))
}

pub fn sha256_hex(input: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input);
    hex::encode(hasher.finalize())
}

pub fn random_hex(num_bytes: usize) -> String {
    let mut buf = vec![0u8; num_bytes];
    OsRng.fill_bytes(&mut buf);
    hex::encode(buf)
}

/// Constant-time string comparison using fixed-length SHA-256 digests + length
/// equality via `subtle::ConstantTimeEq`.
pub fn constant_time_str_eq(a: &str, b: &str) -> bool {
    let da = Sha256::digest(a.as_bytes());
    let db = Sha256::digest(b.as_bytes());
    let hash_eq = da.as_slice().ct_eq(db.as_slice());
    let len_eq = (a.len() as u64).ct_eq(&(b.len() as u64));
    bool::from(hash_eq & len_eq)
}

/// Verify Standard Webhooks / Polar HMAC-SHA256 webhook signature.
///
/// Format:
/// - `webhook-id`, `webhook-timestamp`, `webhook-signature`
/// - Signed content: `"{webhook_id}.{webhook_timestamp}.{raw_body}"`
/// - Secret: if prefixed with `whsec_`, base64-decode suffix; else raw UTF-8 bytes.
/// - `webhook-signature` contains space-separated `v1,<base64_sig>` entries.
pub fn verify_polar_webhook_signature(
    secret: &str,
    webhook_id: &str,
    webhook_timestamp: &str,
    webhook_signature: &str,
    raw_body: &[u8],
    now_sec: i64,
    max_skew_sec: i64,
) -> Result<(), String> {
    if webhook_id.trim().is_empty() {
        return Err("missing webhook-id header".to_string());
    }
    let ts: i64 = webhook_timestamp
        .trim()
        .parse()
        .map_err(|_| "invalid webhook-timestamp header".to_string())?;
    if (now_sec - ts).abs() > max_skew_sec {
        return Err("webhook timestamp outside allowed replay window".to_string());
    }

    let secret_bytes = decode_webhook_secret(secret);
    let mut mac = HmacSha256::new_from_slice(&secret_bytes)
        .map_err(|_| "failed to initialize webhook HMAC".to_string())?;
    mac.update(webhook_id.trim().as_bytes());
    mac.update(b".");
    mac.update(webhook_timestamp.trim().as_bytes());
    mac.update(b".");
    mac.update(raw_body);
    let expected = mac.finalize().into_bytes();

    for token in webhook_signature.split_whitespace() {
        if let Some(sig_b64) = token.strip_prefix("v1,") {
            if let Ok(candidate) = B64_STD.decode(sig_b64.trim()) {
                if candidate.len() == expected.len()
                    && bool::from(candidate.as_slice().ct_eq(expected.as_slice()))
                {
                    return Ok(());
                }
            }
        }
    }
    Err("webhook signature verification failed".to_string())
}

/// Compute a Standard Webhooks / Polar `v1,<base64>` signature (useful for tests).
pub fn sign_polar_webhook(
    secret: &str,
    webhook_id: &str,
    webhook_timestamp: &str,
    raw_body: &[u8],
) -> String {
    let secret_bytes = decode_webhook_secret(secret);
    let mut mac = HmacSha256::new_from_slice(&secret_bytes).expect("HMAC key");
    mac.update(webhook_id.as_bytes());
    mac.update(b".");
    mac.update(webhook_timestamp.as_bytes());
    mac.update(b".");
    mac.update(raw_body);
    let digest = mac.finalize().into_bytes();
    format!("v1,{}", B64_STD.encode(digest))
}

fn decode_webhook_secret(secret: &str) -> Vec<u8> {
    let trimmed = secret.trim();
    if let Some(rest) = trimmed.strip_prefix("whsec_") {
        if let Ok(decoded) = B64_STD.decode(rest) {
            return decoded;
        }
    }
    trimmed.as_bytes().to_vec()
}

pub fn now_unix_sec() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}
