use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

use crate::config::R2Config;

type HmacSha256 = Hmac<Sha256>;

/// Generate a pure-Rust AWS SigV4 presigned GET URL for Cloudflare R2
/// (zero AWS SDK dependency).
pub fn presign_r2_get_url(cfg: &R2Config, object_key: &str, now_unix_sec: i64) -> String {
    let host = format!("{}.r2.cloudflarestorage.com", cfg.account_id);
    let clean_key = object_key.trim_start_matches('/');
    let full_key = if cfg.key_prefix.is_empty() {
        clean_key.to_string()
    } else {
        format!("{}/{}", cfg.key_prefix, clean_key)
    };
    let canonical_uri = format!(
        "/{}/{}",
        aws_uri_encode(&cfg.bucket, true),
        aws_uri_encode(&full_key, false)
    );

    let (date_stamp, amz_date) = format_amz_timestamps(now_unix_sec);
    let region = "auto";
    let service = "s3";
    let credential_scope = format!("{date_stamp}/{region}/{service}/aws4_request");
    let credential = format!("{}/{credential_scope}", cfg.access_key_id);
    let expires_str = cfg.presign_ttl_sec.to_string();

    // Canonical query string parameters sorted lexicographically by key.
    let canonical_querystring = format!(
        "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential={}&X-Amz-Date={}&X-Amz-Expires={}&X-Amz-SignedHeaders=host",
        aws_uri_encode(&credential, true),
        amz_date,
        expires_str
    );

    let canonical_headers = format!("host:{host}\n");
    let signed_headers = "host";
    let payload_hash = "UNSIGNED-PAYLOAD";

    let canonical_request = format!(
        "GET\n{canonical_uri}\n{canonical_querystring}\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
    );
    let canonical_request_hash = hex::encode(Sha256::digest(canonical_request.as_bytes()));

    let string_to_sign =
        format!("AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{canonical_request_hash}");

    let k_date = hmac_sha256(
        format!("AWS4{}", cfg.secret_access_key).as_bytes(),
        date_stamp.as_bytes(),
    );
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    format!(
        "https://{host}{canonical_uri}?{canonical_querystring}&X-Amz-Signature={signature}"
    )
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

/// AWS SigV4 RFC 3986 percent-encoding. When `encode_slash` is false, `/` is
/// preserved (for S3 object key paths).
fn aws_uri_encode(input: &str, encode_slash: bool) -> String {
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        let unreserved = b.is_ascii_alphanumeric()
            || b == b'-'
            || b == b'_'
            || b == b'.'
            || b == b'~'
            || (!encode_slash && b == b'/');
        if unreserved {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Pure-Rust UTC date formatting (`YYYYMMDD`, `YYYYMMDDTHHMMSSZ`) from Unix
/// seconds using Howard Hinnant's civil-from-days algorithm.
pub fn format_amz_timestamps(unix_sec: i64) -> (String, String) {
    let secs = unix_sec.max(0);
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if month <= 2 { 1 } else { 0 };

    let date_stamp = format!("{year:04}{month:02}{day:02}");
    let amz_date = format!("{date_stamp}T{hour:02}{minute:02}{second:02}Z");
    (date_stamp, amz_date)
}
