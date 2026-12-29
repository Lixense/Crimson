"""Ed25519 network license lease client, local verification, background lease
refresher, and AES-256-GCM config sealing for CrimsonBrowser (patch 0058).

Exact wire contract shared byte-for-byte with C++ ``crimson_license.cc`` /
``crimson_config.cc``, Cloudflare Worker ``server/license-worker``, and
TypeScript ``typescript/src/licensing.ts``:

- Lease string: ``<b64url_nopad(payload_json_utf8)>.<b64url_nopad(64B_ed25519_sig)>``
  where Ed25519 signs the raw UTF-8 JSON bytes of ``payload``.
- Config sealing (``CRIMSON_CONFIG_SEALED_1..N``, 1-indexed):
  - ``key (32B) = SHA256("crimson-seal-v1|" + sealed_key_hex + "|" + nonce_hex)``
  - ``iv  (12B) = SHA256("crimson-iv-v1|" + nonce_hex + "|" + str(chunk_idx))[:12]``
  - value = ``b64url_nopad(AES-256-GCM(key, iv, chunk_utf8, aad=b"") || tag_16B)``
"""

from __future__ import annotations

import atexit
import base64
from contextlib import contextmanager
from dataclasses import dataclass
from functools import wraps
import hashlib
import hmac
import json
import os
from pathlib import Path
import platform
import re
import secrets
import socket
import sys
import tempfile
import threading
import time
import uuid
from typing import IO, Any, Callable, Dict, Iterator, Mapping, Optional, Tuple, Union
from urllib.parse import urlsplit

import orjson
import requests

from .pkgman import INSTALL_DIR, OS_NAME

_HEX64_RE = re.compile(r'^[0-9a-f]{64}$')
_SEALED_ENV_RE = re.compile(r'^CRIMSON_CONFIG_SEALED_(\d+)$')
MAX_CLOCK_SKEW_SEC = 300
ACTIVATED_LICENSE_FILENAME = 'license.json'
ACTIVATED_LEASE_FILENAME = 'activated.lease'
DEFAULT_LICENSE_URL = 'https://license.crimsonbrowser.com'
_RUNTIME_ENV = re.compile(
    r'^(?:PATH|PATHEXT|HOME|USER|LOGNAME|USERPROFILE|USERNAME|HOMEDRIVE|HOMEPATH|APPDATA|LOCALAPPDATA|'
    r'PROGRAMDATA|PROGRAMFILES(?:\(X86\))?|PROGRAMW6432|COMMONPROGRAMFILES(?:\(X86\))?|SYSTEMROOT|'
    r'SYSTEMDRIVE|WINDIR|COMSPEC|TMP|TEMP|TMPDIR|LANG|LANGUAGE|LC_\w+|TZ|DISPLAY|XAUTHORITY|WAYLAND_DISPLAY|'
    r'XDG_(?:RUNTIME_DIR|CONFIG_HOME|CACHE_HOME|DATA_HOME|DATA_DIRS|SESSION_TYPE|CURRENT_DESKTOP)|'
    r'DBUS_SESSION_BUS_ADDRESS|GDK_BACKEND|FONTCONFIG_(?:FILE|PATH)|LD_LIBRARY_PATH|DYLD_LIBRARY_PATH|'
    r'LIBGL_DRIVERS_PATH|LIBGL_ALWAYS_SOFTWARE|VK_ICD_FILENAMES|DRI_PRIME|NO_AT_BRIDGE)$', re.I,
)
_NATIVE_ENV = re.compile(r'^CRIMSON_(?:LEASE|LEASE_FILE|DEVICE_ID|UCRT_MATH|AUTO_WIDEVINE)$')
_CONFIG_ENV = re.compile(r'^CRIMSON_CONFIG(?:_(?:SEALED_)?[1-9]\d*)?$')
_CREDENTIAL_ENV = re.compile(
    r'(?:^|_)(?:SECRET|KEY|PASSWORD|PASSWD|TOKEN|CREDENTIALS?|AUTHORIZATION|COOKIE|CONNECTION_STRING|'
    r'PRIVATE_KEY|DATABASE_URL|SSH_AUTH_SOCK|VAULT_ADDR)(?:_|$)', re.I,
)


def browser_environment(source: Mapping[str, Any], *, inherited: bool = False,
                        keep_config: bool = False) -> Dict[str, Any]:
    """Keep launcher credentials private when preparing a child environment."""
    return {
        name: value for name, value in source.items()
        if ((_NATIVE_ENV.fullmatch(name) or (keep_config and _CONFIG_ENV.fullmatch(name)))
            if name.upper().startswith('CRIMSON_')
            else (_RUNTIME_ENV.fullmatch(name) or (not inherited and not _CREDENTIAL_ENV.search(name))))
    }


def browser_launch_options(options: Mapping[str, Any]) -> Dict[str, Any]:
    """Copy caller options before crossing the process boundary."""
    source = options.get('env')
    if source is None:
        source = os.environ
    return {**options, 'env': browser_environment(source, inherited=source is os.environ, keep_config=True)}


DEVICE_SEED_FILENAME = 'device.seed'
TERMINAL_LEASE_ERROR_CODES = frozenset({
    'license_revoked',
    'license_expired',
    'license_suspended',
    'invalid_license_key',
    'client_version_unsupported',
    'client_version_blocked',
    'client_version_required',
    'device_limit_reached',
    'session_device_mismatch',
})


class LicenseError(RuntimeError):
    """Raised when license acquisition, verification, or config sealing fails."""

    def __init__(
        self,
        message: str,
        *,
        code: Optional[str] = None,
        status_code: Optional[int] = None,
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        self.code = code
        self.status_code = status_code
        self.details = dict(details or {})
        super().__init__(message)


class SeatLimitError(LicenseError):
    """Raised when the license server rejects a lease due to max concurrent seats."""


# A temporary limit is not a reason to terminate an existing lease refresher.
_LEASE_REJECTIONS = TERMINAL_LEASE_ERROR_CODES | {
    'seat_limit_reached', 'seat_churn_limit_reached', 'rate_limited',
    'account_inactive', 'account_suspended', 'account_terminated',
    'subscription_unavailable', 'subscription_expired', 'subscription_canceled_ended',
    'subscription_ended', 'past_due_grace_exceeded', 'trial_expired',
    'license_unavailable', 'license_service_unavailable', 'maintenance_mode',
    'device_id_required', 'missing_license_key', 'missing_session_id', 'session_not_found', 'invalid_json',
}


def _lease_rejection(status: int, data: Dict[str, Any], key_length: int) -> LicenseError:
    code = data.get('error')
    if not isinstance(code, str) or code not in _LEASE_REJECTIONS:
        code = 'rate_limited' if status == 429 else f'http_{status}'
    details: Dict[str, Any] = {'error': code}
    # Responses may include a customer identifier, free-form text or a provider error page.
    for field in ('retry_after_sec', 'active_seats', 'max_seats', 'device_count', 'max_devices'):
        value = data.get(field)
        if type(value) is int and 0 <= value <= 2**31 - 1:
            details[field] = value
    message = {
        'seat_limit_reached': 'All browser slots are in use. Close an unused browser.',
        'seat_churn_limit_reached': 'New session limit reached. Wait for the start window to reset.',
        'rate_limited': 'License requests are temporarily rate limited.',
        'device_limit_reached': 'Device activation limit reached. Release an unused device in the dashboard.',
    }.get(code, f'License server rejected the request ({code}, HTTP {status}).')
    if 'retry_after_sec' in details:
        message += f" Retry after {details['retry_after_sec']} seconds."
    if status == 401:
        message += f' (sent key length: {key_length} chars)'
    error = SeatLimitError if code == 'seat_limit_reached' else LicenseError
    return error(message, code=code, status_code=status, details=details)


@dataclass(frozen=True)
class LeaseResult:
    """Response from ``POST /v1/lease`` or ``POST /v1/heartbeat``."""

    lease: str
    payload: Dict[str, Any]
    session_id: str
    refresh_after_sec: Union[int, float]

    @property
    def sealed_key(self) -> str:
        return str(self.payload.get('sealed_key') or '')

    @property
    def nonce(self) -> str:
        return str(self.payload.get('nonce') or '')

    @property
    def exp(self) -> int:
        return int(self.payload.get('exp') or 0)

    @property
    def grace(self) -> int:
        return int(self.payload.get('grace') or 0)

    @property
    def tier(self) -> str:
        return str(self.payload.get('tier') or '')

    @property
    def sub(self) -> str:
        return str(self.payload.get('sub') or '')


# ---- Base64url helpers -----------------------------------------------------


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')


def b64url_decode(text: str) -> bytes:
    if not isinstance(text, str) or not text:
        raise LicenseError('Empty base64url segment in lease or sealed config')
    pad = '=' * ((4 - (len(text) % 4)) % 4)
    try:
        return base64.urlsafe_b64decode((text + pad).encode('ascii'))
    except Exception as exc:
        raise LicenseError(f'Invalid base64url encoding: {exc}') from exc


# ---- Pure-Python RFC 8032 Ed25519 (zero external deps) ---------------------

_ED_P = (1 << 255) - 19
_ED_L = (1 << 252) + 27742317777372353535851937790883648493
_ED_D = (-121665 * pow(121666, _ED_P - 2, _ED_P)) % _ED_P
_ED_I = pow(2, (_ED_P - 1) // 4, _ED_P)
_ED_BY = (4 * pow(5, _ED_P - 2, _ED_P)) % _ED_P


def _ed_xrecover(y: int) -> Optional[int]:
    xx = (y * y - 1) * pow(_ED_D * y * y + 1, _ED_P - 2, _ED_P) % _ED_P
    x = pow(xx, (_ED_P + 3) // 8, _ED_P)
    if (x * x - xx) % _ED_P != 0:
        x = (x * _ED_I) % _ED_P
    if (x * x - xx) % _ED_P != 0:
        return None
    if x % 2 != 0:
        x = _ED_P - x
    return x


_ED_BX = _ed_xrecover(_ED_BY)
assert _ED_BX is not None
_ED_B = (_ED_BX, _ED_BY, 1, (_ED_BX * _ED_BY) % _ED_P)
_ED_ZERO = (0, 1, 1, 0)


def _ed_add(
    p1: Tuple[int, int, int, int],
    p2: Tuple[int, int, int, int],
) -> Tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _ED_P
    b = ((y1 + x1) * (y2 + x2)) % _ED_P
    c = (2 * t1 * t2 * _ED_D) % _ED_P
    d = (2 * z1 * z2) % _ED_P
    e = (b - a) % _ED_P
    f = (d - c) % _ED_P
    g = (d + c) % _ED_P
    h = (b + a) % _ED_P
    return ((e * f) % _ED_P, (g * h) % _ED_P, (f * g) % _ED_P, (e * h) % _ED_P)


def _ed_scalarmult(point: Tuple[int, int, int, int], scalar: int) -> Tuple[int, int, int, int]:
    result = _ED_ZERO
    addend = point
    k = scalar
    while k > 0:
        if k & 1:
            result = _ed_add(result, addend)
        addend = _ed_add(addend, addend)
        k >>= 1
    return result


def _ed_encode_point(point: Tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = point
    zinv = pow(z, _ED_P - 2, _ED_P)
    ax = (x * zinv) % _ED_P
    ay = (y * zinv) % _ED_P
    encoded = ay | ((ax & 1) << 255)
    return encoded.to_bytes(32, 'little')


def _ed_decode_point(raw: bytes) -> Optional[Tuple[int, int, int, int]]:
    if len(raw) != 32:
        return None
    val = int.from_bytes(raw, 'little')
    sign_bit = val >> 255
    y = val & ((1 << 255) - 1)
    if y >= _ED_P:
        return None
    x = _ed_xrecover(y)
    if x is None:
        return None
    if x == 0 and sign_bit == 1:
        return None
    if (x & 1) != sign_bit:
        x = _ED_P - x
    return (x, y, 1, (x * y) % _ED_P)


def ed25519_public_from_seed(seed: bytes) -> bytes:
    """Derive 32-byte raw Ed25519 public key from a 32-byte seed (RFC 8032)."""
    if len(seed) != 32:
        raise ValueError('Ed25519 seed must be exactly 32 bytes')
    h = bytearray(hashlib.sha512(seed).digest())
    h[0] &= 248
    h[31] &= 127
    h[31] |= 64
    a = int.from_bytes(h[:32], 'little')
    return _ed_encode_point(_ed_scalarmult(_ED_B, a))


def ed25519_generate_keypair() -> Tuple[bytes, bytes]:
    """Return ``(seed_32b, pubkey_32b)`` for a fresh Ed25519 keypair."""
    seed = secrets.token_bytes(32)
    return seed, ed25519_public_from_seed(seed)


def ed25519_sign(seed: bytes, message: bytes) -> bytes:
    """Sign ``message`` with a 32-byte Ed25519 seed, returning a 64-byte signature."""
    if len(seed) != 32:
        raise ValueError('Ed25519 seed must be exactly 32 bytes')
    h = hashlib.sha512(seed).digest()
    s_bytes = bytearray(h[:32])
    s_bytes[0] &= 248
    s_bytes[31] &= 127
    s_bytes[31] |= 64
    a = int.from_bytes(s_bytes, 'little')
    prefix = h[32:]
    pub = _ed_encode_point(_ed_scalarmult(_ED_B, a))
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), 'little') % _ED_L
    r_enc = _ed_encode_point(_ed_scalarmult(_ED_B, r))
    k = int.from_bytes(hashlib.sha512(r_enc + pub + message).digest(), 'little') % _ED_L
    s = (r + k * a) % _ED_L
    return r_enc + s.to_bytes(32, 'little')


def ed25519_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Verify a 64-byte RFC 8032 Ed25519 signature using a 32-byte public key."""
    if len(public_key) != 32 or len(signature) != 64:
        return False
    a_pt = _ed_decode_point(public_key)
    r_pt = _ed_decode_point(signature[:32])
    if a_pt is None or r_pt is None:
        return False
    s_val = int.from_bytes(signature[32:], 'little')
    if s_val >= _ED_L:
        return False
    k = int.from_bytes(hashlib.sha512(signature[:32] + public_key + message).digest(), 'little') % _ED_L
    lhs = _ed_encode_point(_ed_scalarmult(_ED_B, s_val))
    rhs = _ed_encode_point(_ed_add(r_pt, _ed_scalarmult(a_pt, k)))
    return hmac.compare_digest(lhs, rhs)


# ---- Pure-Python NIST SP 800-38D AES-256-GCM (optional cryptography fast-path)

_AES_SBOX = (
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
)
_AES_RCON = (0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40)


def _xtime(a: int) -> int:
    return ((a << 1) ^ 0x1B) & 0xFF if (a & 0x80) else (a << 1)


def _aes256_expand_key(key: bytes) -> list[list[int]]:
    nk = 8
    nr = 14
    words = [list(key[i : i + 4]) for i in range(0, 32, 4)]
    for i in range(nk, 4 * (nr + 1)):
        temp = list(words[i - 1])
        if i % nk == 0:
            temp = [_AES_SBOX[temp[1]] ^ _AES_RCON[i // nk], _AES_SBOX[temp[2]], _AES_SBOX[temp[3]], _AES_SBOX[temp[0]]]
        elif i % nk == 4:
            temp = [_AES_SBOX[b] for b in temp]
        prev = words[i - nk]
        words.append([prev[j] ^ temp[j] for j in range(4)])
    return [words[r * 4] + words[r * 4 + 1] + words[r * 4 + 2] + words[r * 4 + 3] for r in range(nr + 1)]


def _aes256_encrypt_block(round_keys: list[list[int]], block: bytes) -> bytes:
    rk0 = round_keys[0]
    s = [block[i] ^ rk0[i] for i in range(16)]
    sbox = _AES_SBOX
    for rnd in range(1, 14):
        # SubBytes + ShiftRows
        t = [
            sbox[s[0]], sbox[s[5]], sbox[s[10]], sbox[s[15]],
            sbox[s[4]], sbox[s[9]], sbox[s[14]], sbox[s[3]],
            sbox[s[8]], sbox[s[13]], sbox[s[2]], sbox[s[7]],
            sbox[s[12]], sbox[s[1]], sbox[s[6]], sbox[s[11]],
        ]
        rk = round_keys[rnd]
        # MixColumns + AddRoundKey
        out = [0] * 16
        for c in range(0, 16, 4):
            a0, a1, a2, a3 = t[c], t[c + 1], t[c + 2], t[c + 3]
            xor_all = a0 ^ a1 ^ a2 ^ a3
            out[c] = a0 ^ xor_all ^ _xtime(a0 ^ a1) ^ rk[c]
            out[c + 1] = a1 ^ xor_all ^ _xtime(a1 ^ a2) ^ rk[c + 1]
            out[c + 2] = a2 ^ xor_all ^ _xtime(a2 ^ a3) ^ rk[c + 2]
            out[c + 3] = a3 ^ xor_all ^ _xtime(a3 ^ a0) ^ rk[c + 3]
        s = out
    rk_last = round_keys[14]
    return bytes(
        [
            sbox[s[0]] ^ rk_last[0], sbox[s[5]] ^ rk_last[1], sbox[s[10]] ^ rk_last[2], sbox[s[15]] ^ rk_last[3],
            sbox[s[4]] ^ rk_last[4], sbox[s[9]] ^ rk_last[5], sbox[s[14]] ^ rk_last[6], sbox[s[3]] ^ rk_last[7],
            sbox[s[8]] ^ rk_last[8], sbox[s[13]] ^ rk_last[9], sbox[s[2]] ^ rk_last[10], sbox[s[7]] ^ rk_last[11],
            sbox[s[12]] ^ rk_last[12], sbox[s[1]] ^ rk_last[13], sbox[s[6]] ^ rk_last[14], sbox[s[11]] ^ rk_last[15],
        ]
    )


def _gf128_mul(x: int, y: int) -> int:
    z = 0
    v = y
    for i in range(127, -1, -1):
        if (x >> i) & 1:
            z ^= v
        if v & 1:
            v = (v >> 1) ^ 0xE1000000000000000000000000000000
        else:
            v >>= 1
    return z


def _ghash(h_int: int, aad: bytes, ciphertext: bytes) -> bytes:
    y = 0
    for data in (aad, ciphertext):
        for off in range(0, len(data), 16):
            blk = data[off : off + 16]
            if len(blk) < 16:
                blk = blk + b'\x00' * (16 - len(blk))
            y = _gf128_mul(y ^ int.from_bytes(blk, 'big'), h_int)
    lengths = (len(aad) * 8).to_bytes(8, 'big') + (len(ciphertext) * 8).to_bytes(8, 'big')
    y = _gf128_mul(y ^ int.from_bytes(lengths, 'big'), h_int)
    return y.to_bytes(16, 'big')


def _gctr(round_keys: list[list[int]], icb: bytes, data: bytes) -> bytes:
    if not data:
        return b''
    prefix = icb[:12]
    counter = int.from_bytes(icb[12:], 'big')
    out = bytearray()
    for off in range(0, len(data), 16):
        ks = _aes256_encrypt_block(round_keys, prefix + counter.to_bytes(4, 'big'))
        chunk = data[off : off + 16]
        out.extend(chunk[i] ^ ks[i] for i in range(len(chunk)))
        counter = (counter + 1) & 0xFFFFFFFF
    return bytes(out)


def _aes256_gcm_encrypt(key: bytes, iv: bytes, plaintext: bytes, aad: bytes = b'') -> bytes:
    """Encrypt with AES-256-GCM, returning ``ciphertext || 16B_tag``."""
    if len(key) != 32 or len(iv) != 12:
        raise LicenseError('AES-256-GCM requires a 32-byte key and 12-byte IV')
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        return AESGCM(key).encrypt(iv, plaintext, aad or None)
    except ImportError:
        pass
    rk = _aes256_expand_key(key)
    h_int = int.from_bytes(_aes256_encrypt_block(rk, b'\x00' * 16), 'big')
    j0 = iv + b'\x00\x00\x00\x01'
    icb = iv + b'\x00\x00\x00\x02'
    ciphertext = _gctr(rk, icb, plaintext)
    s = _ghash(h_int, aad, ciphertext)
    tag = _gctr(rk, j0, s)
    return ciphertext + tag


def _aes256_gcm_decrypt(key: bytes, iv: bytes, ciphertext_and_tag: bytes, aad: bytes = b'') -> bytes:
    """Decrypt ``ciphertext || 16B_tag`` with AES-256-GCM; raises LicenseError on auth failure."""
    if len(key) != 32 or len(iv) != 12:
        raise LicenseError('AES-256-GCM requires a 32-byte key and 12-byte IV')
    if len(ciphertext_and_tag) < 16:
        raise LicenseError('Sealed config chunk is shorter than 16-byte GCM authentication tag')
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        try:
            return AESGCM(key).decrypt(iv, ciphertext_and_tag, aad or None)
        except Exception as exc:
            raise LicenseError(
                'Sealed config authentication tag verification failed',
                code='invalid_auth_tag',
            ) from exc
    except ImportError:
        pass
    rk = _aes256_expand_key(key)
    h_int = int.from_bytes(_aes256_encrypt_block(rk, b'\x00' * 16), 'big')
    j0 = iv + b'\x00\x00\x00\x01'
    icb = iv + b'\x00\x00\x00\x02'
    ciphertext = ciphertext_and_tag[:-16]
    tag = ciphertext_and_tag[-16:]
    expected_tag = _gctr(rk, j0, _ghash(h_int, aad, ciphertext))
    if not hmac.compare_digest(expected_tag, tag):
        raise LicenseError(
            'Sealed config authentication tag verification failed',
            code='invalid_auth_tag',
        )
    return _gctr(rk, icb, ciphertext)


# ---- Wire Contract: Lease Verification & Config Sealing --------------------


def _canonical_os_family() -> str:
    sys_name = platform.system().lower()
    if sys_name.startswith('win'):
        return 'win32'
    if sys_name == 'darwin':
        return 'darwin'
    return 'linux'


def _canonical_arch() -> str:
    m = platform.machine().lower()
    if m in ('amd64', 'x86_64', 'x64'):
        return 'x86_64'
    if m in ('arm64', 'aarch64'):
        return 'arm64'
    if m in ('i386', 'i686', 'x86'):
        return 'x86'
    return m or 'unknown'


def _read_or_create_device_seed() -> str:
    seed_path = Path.home() / '.crimson' / DEVICE_SEED_FILENAME
    try:
        if seed_path.is_file():
            existing = seed_path.read_text(encoding='utf-8').strip().lower()
            if re.fullmatch(r'[0-9a-f]{32,64}', existing):
                return existing
    except OSError:
        pass
    seed = secrets.token_hex(16)
    try:
        seed_path.parent.mkdir(parents=True, exist_ok=True)
        seed_path.write_text(seed + '\n', encoding='utf-8')
        if os.name == 'posix':
            os.chmod(seed_path, 0o600)
    except OSError:
        pass
    return seed


def get_stable_host_id() -> str:
    """Return a stable, network-independent, OS-minor-version-independent host ID."""
    os_fam = _canonical_os_family()
    if os_fam == 'linux':
        for candidate in ('/etc/machine-id', '/var/lib/dbus/machine-id'):
            try:
                val = Path(candidate).read_text(encoding='utf-8').strip().lower()
                if len(val) >= 16:
                    return val
            except OSError:
                continue
    elif os_fam == 'darwin':
        try:
            import subprocess
            out = subprocess.check_output(
                ['ioreg', '-rd1', '-c', 'IOPlatformExpertDevice'],
                text=True,
                timeout=3,
                stderr=subprocess.DEVNULL,
            )
            m = re.search(r'"IOPlatformUUID"\s*=\s*"([^"]+)"', out)
            if m and len(m.group(1).strip()) >= 16:
                return m.group(1).strip().lower()
        except Exception:
            pass
    elif os_fam == 'win32':
        try:
            import winreg  # type: ignore[import-not-found]
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r'SOFTWARE\Microsoft\Cryptography') as key:
                val, _ = winreg.QueryValueEx(key, 'MachineGuid')
                if isinstance(val, str) and len(val.strip()) >= 16:
                    return val.strip().lower()
        except Exception:
            pass
    return _read_or_create_device_seed()


def compute_device_id(license_key: str, *, host_id: Optional[str] = None) -> str:
    """Return a privacy-preserving 32-hex HMAC-SHA256 device binding salted by key prefix."""
    prefix = (license_key or '').strip()[:14] or 'crimson-anon'
    hid = (host_id if host_id is not None else get_stable_host_id()).strip().lower()
    msg = f'crimson-device-v2|{_canonical_os_family()}|{_canonical_arch()}|{hid}'
    return hmac.new(prefix.encode('utf-8'), msg.encode('utf-8'), hashlib.sha256).hexdigest()[:32]


def read_license_key_fallback() -> str:
    """Read license key from ``~/.crimson/license.key`` or ``./license.key`` if present."""
    for path in (Path.home() / '.crimson' / 'license.key', Path('license.key')):
        try:
            if path.is_file():
                val = path.read_text(encoding='utf-8').strip()
                if val:
                    return val
        except OSError:
            continue
    return ''


def machine_fingerprint() -> str:
    """Return a stable 16-char lowercase hex SHA-256 machine fingerprint prefix."""
    raw = f'crimson-machine-v2|{_canonical_os_family()}|{_canonical_arch()}|{get_stable_host_id()}'
    return hashlib.sha256(raw.encode('utf-8')).hexdigest()[:16]


def parse_lease(lease: str) -> Tuple[Dict[str, Any], bytes, bytes]:
    """Parse ``<b64url(payload)>.<b64url(sig)>`` into ``(payload_dict, payload_bytes, sig_bytes)``."""
    if not isinstance(lease, str) or lease.count('.') != 1:
        raise LicenseError(
            f'Malformed lease format (received length: {len(lease) if isinstance(lease, str) else 0} chars; '
            'expected "<payload>.<signature>").'
        )
    payload_b64, sig_b64 = lease.strip().split('.', 1)
    payload_bytes = b64url_decode(payload_b64)
    sig_bytes = b64url_decode(sig_b64)
    if len(sig_bytes) != 64:
        raise LicenseError(f'Invalid Ed25519 signature length: expected 64 bytes, got {len(sig_bytes)}')
    try:
        payload = json.loads(payload_bytes.decode('utf-8'))
    except Exception as exc:
        raise LicenseError(f'Lease payload is not valid UTF-8 JSON: {exc}') from exc
    if not isinstance(payload, dict):
        raise LicenseError('Lease payload must be a JSON object')
    # The browser counts the offline grace period toward its lifetime ceiling.
    iat, exp, grace = payload.get('iat'), payload.get('exp'), payload.get('grace', 0)
    if all(type(value) in (int, float) for value in (iat, exp, grace)):
        offline = payload.get('offline_enterprise') is True or payload.get('tier') == 'offline_enterprise'
        if exp - iat + grace > (2_592_000 if offline else 86_400):
            raise LicenseError(
                'Lease duration including grace exceeds the browser limit. Request a fresh lease.',
                code='lease_duration_exceeded',
            )
    return payload, payload_bytes, sig_bytes


def verify_lease_locally(
    lease: str,
    pubkey_hex: str,
    *,
    now: Optional[float] = None,
    allow_grace: bool = True,
    expected_machine: Optional[str] = None,
) -> Dict[str, Any]:
    """Verify a signed Crimson lease against a 64-char hex Ed25519 public key."""
    pub_clean = (pubkey_hex or '').strip().lower()
    if not _HEX64_RE.fullmatch(pub_clean):
        raise LicenseError(
            f'Invalid Ed25519 public key hex (length={len(pub_clean)}; expected 64 lowercase hex chars)'
        )
    pubkey_bytes = bytes.fromhex(pub_clean)
    payload, payload_bytes, sig_bytes = parse_lease(lease)

    if not ed25519_verify(pubkey_bytes, payload_bytes, sig_bytes):
        raise LicenseError('Lease Ed25519 signature verification failed', code='invalid_signature')

    if payload.get('v') != 1:
        raise LicenseError(f"Unsupported lease version: {payload.get('v')!r}", code='unsupported_version')

    sub = payload.get('sub')
    tier = payload.get('tier')
    if not isinstance(sub, str) or not sub.strip() or not isinstance(tier, str) or not tier.strip():
        raise LicenseError('Lease missing required non-empty sub/tier fields', code='invalid_fields')

    iat = payload.get('iat')
    exp = payload.get('exp')
    grace = payload.get('grace', 0)
    seats = payload.get('seats', 1)
    if (
        isinstance(iat, bool)
        or isinstance(exp, bool)
        or isinstance(grace, bool)
        or isinstance(seats, bool)
        or not isinstance(iat, (int, float))
        or not isinstance(exp, (int, float))
        or not isinstance(grace, (int, float))
        or not isinstance(seats, (int, float))
        or iat <= 0
        or exp <= iat
        or grace < 0
        or int(seats) != seats
        or int(seats) < 1
    ):
        raise LicenseError('Lease has invalid iat/exp/grace/seats fields', code='invalid_timestamps')

    current = time.time() if now is None else float(now)
    if iat > current + MAX_CLOCK_SKEW_SEC:
        raise LicenseError(
            f'System clock precedes lease issuance (iat={int(iat)}, now={int(current)}; '
            f'skew exceeds {MAX_CLOCK_SKEW_SEC}s). Sync your system clock via NTP.',
            code='clock_skew',
        )
    deadline = exp + (grace if allow_grace else 0)
    if current > deadline:
        elapsed = int(round(current - deadline))
        raise LicenseError(
            f"Lease expired {elapsed}s ago (exp={int(exp)}, grace={int(grace)}s, now={int(current)}). "
            "Run `crimson license activate <key_or_lease_path>` or refresh via license server.",
            code='lease_expired',
        )

    nonce = str(payload.get('nonce') or '').lower()
    sealed_key = str(payload.get('sealed_key') or '').lower()
    if not _HEX64_RE.fullmatch(nonce) or not _HEX64_RE.fullmatch(sealed_key):
        raise LicenseError('Lease missing valid 64-hex nonce or sealed_key', code='invalid_crypto_fields')

    lease_machine = str(payload.get('machine') or '').lower()
    if expected_machine and lease_machine and lease_machine != expected_machine.lower()[:16]:
        raise LicenseError(
            f"Lease machine binding mismatch: lease={lease_machine!r}, host={expected_machine!r}",
            code='machine_mismatch',
        )

    return payload


def derive_seal_key(sealed_key_hex: str, nonce_hex: str) -> bytes:
    """Derive 32-byte AES-256-GCM key matching ``crimson_config.cc``."""
    sk = sealed_key_hex.strip().lower()
    nn = nonce_hex.strip().lower()
    if not _HEX64_RE.fullmatch(sk) or not _HEX64_RE.fullmatch(nn):
        raise LicenseError('sealed_key and nonce must each be 64 lowercase hex characters')
    return hashlib.sha256(f'crimson-seal-v1|{sk}|{nn}'.encode('ascii')).digest()


def derive_seal_iv(nonce_hex: str, chunk_index: int) -> bytes:
    """Derive 12-byte AES-256-GCM IV for 1-indexed chunk ``chunk_index``."""
    nn = nonce_hex.strip().lower()
    if not _HEX64_RE.fullmatch(nn):
        raise LicenseError('nonce must be 64 lowercase hex characters')
    if isinstance(chunk_index, bool) or not isinstance(chunk_index, int) or chunk_index < 1:
        raise LicenseError(f'chunk_index must be an integer >= 1, got {chunk_index!r}')
    return hashlib.sha256(f'crimson-iv-v1|{nn}|{chunk_index}'.encode('ascii')).digest()[:12]


def seal_config_chunks(
    config_map: Dict[str, Any],
    *,
    sealed_key: str,
    nonce: str,
    chunk_size: Optional[int] = None,
) -> Dict[str, str]:
    """Serialize ``config_map`` into AES-256-GCM ``CRIMSON_CONFIG_SEALED_1..N`` env vars."""
    key = derive_seal_key(sealed_key, nonce)
    config_bytes = orjson.dumps(config_map)
    if chunk_size is None:
        # Leave headroom for base64url expansion + 16-byte tag within Windows env limit.
        chunk_size = 1400 if OS_NAME == 'win' else 24000
    if chunk_size < 1:
        raise ValueError(f'chunk_size must be >= 1, got {chunk_size!r}')

    chunks: Dict[str, str] = {}
    if not config_bytes:
        iv = derive_seal_iv(nonce, 1)
        chunks['CRIMSON_CONFIG_SEALED_1'] = b64url_encode(_aes256_gcm_encrypt(key, iv, b'', b''))
        return chunks

    idx = 1
    for off in range(0, len(config_bytes), chunk_size):
        plain_chunk = config_bytes[off : off + chunk_size]
        iv = derive_seal_iv(nonce, idx)
        sealed = _aes256_gcm_encrypt(key, iv, plain_chunk, b'')
        chunks[f'CRIMSON_CONFIG_SEALED_{idx}'] = b64url_encode(sealed)
        idx += 1
    return chunks


def unseal_config_chunks(
    env_vars: Dict[str, Any],
    *,
    sealed_key: str,
    nonce: str,
) -> Dict[str, Any]:
    """Decrypt ``CRIMSON_CONFIG_SEALED_1..N`` env vars back into the config dict."""
    key = derive_seal_key(sealed_key, nonce)
    indexed: list[Tuple[int, str]] = []
    for k, v in env_vars.items():
        match = _SEALED_ENV_RE.fullmatch(str(k))
        if match and isinstance(v, str):
            indexed.append((int(match.group(1)), v))
    if not indexed:
        raise LicenseError('No CRIMSON_CONFIG_SEALED_* entries found in environment')
    indexed.sort(key=lambda pair: pair[0])

    expected_idx = 1
    parts: list[bytes] = []
    for idx, b64_val in indexed:
        if idx != expected_idx:
            raise LicenseError(f'Missing sealed config chunk {expected_idx} (found {idx})')
        iv = derive_seal_iv(nonce, idx)
        ct_and_tag = b64url_decode(b64_val)
        parts.append(_aes256_gcm_decrypt(key, iv, ct_and_tag, b''))
        expected_idx += 1

    try:
        parsed = orjson.loads(b''.join(parts))
    except Exception as exc:
        raise LicenseError(f'Unsealed config is not valid JSON: {exc}') from exc
    if not isinstance(parsed, dict):
        raise LicenseError('Unsealed config must be a JSON object')
    return parsed


def write_lease_file_atomic(lease_file: Union[str, Path], lease: str) -> Path:
    """Atomically write ``lease`` to ``lease_file`` so Chromium never reads a partial file."""
    target = Path(lease_file)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f'.{target.name}.', suffix='.tmp', dir=str(target.parent))
    try:
        if os.name == 'posix':
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                pass
        with os.fdopen(fd, 'w', encoding='utf-8', newline='\n') as fh:
            fh.write(lease.strip())
            fh.write('\n')
            fh.flush()
            os.fsync(fh.fileno())
        for attempt in range(8):
            try:
                os.replace(tmp_name, target)
                break
            except PermissionError:
                if os.name != 'nt' or attempt == 7:
                    raise
                time.sleep(0.01 * (attempt + 1))
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return target


_TEMP_LEASE_FILES_LOCK = threading.Lock()
_TEMP_LEASE_FILES: set[str] = set()
_TEMP_LEASE_ATEXIT_REGISTERED = False


def _cleanup_temp_lease_files() -> None:
    with _TEMP_LEASE_FILES_LOCK:
        paths = list(_TEMP_LEASE_FILES)
        _TEMP_LEASE_FILES.clear()
    for p in paths:
        try:
            os.unlink(p)
        except OSError:
            pass


def create_temp_lease_file(lease: str) -> Path:
    """Create a private temporary lease file (``0o600`` on POSIX), write ``lease``
    atomically, and register it for ``atexit`` cleanup."""
    global _TEMP_LEASE_ATEXIT_REGISTERED
    fd, tmp_path = tempfile.mkstemp(prefix='crimson-lease-', suffix='.lease')
    try:
        if os.name == 'posix':
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                pass
        with os.fdopen(fd, 'w', encoding='utf-8', newline='\n') as fh:
            fh.write(lease.strip())
            fh.write('\n')
            fh.flush()
            os.fsync(fh.fileno())
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
    resolved = str(Path(tmp_path).resolve())
    with _TEMP_LEASE_FILES_LOCK:
        _TEMP_LEASE_FILES.add(resolved)
        if not _TEMP_LEASE_ATEXIT_REGISTERED:
            atexit.register(_cleanup_temp_lease_files)
            _TEMP_LEASE_ATEXIT_REGISTERED = True
    return Path(tmp_path)


def remove_temp_lease_file(lease_file: Union[str, Path]) -> None:
    """Delete a temporary lease file created by :func:`create_temp_lease_file`."""
    target = Path(lease_file)
    resolved = str(target.resolve())
    with _TEMP_LEASE_FILES_LOCK:
        _TEMP_LEASE_FILES.discard(resolved)
    try:
        target.unlink()
    except OSError:
        pass


# ---- HTTP LicenseClient & Background LeaseRefresher ------------------------


def _license_http_post(url: str, **kwargs: Any) -> Any:
    # Account credentials stay on the selected endpoint and use the SDK CA bundle.
    return requests.post(url, allow_redirects=False, verify=requests.certs.where(), **kwargs)


class LicenseClient:
    """Client for the CrimsonBrowser Cloudflare Worker license server."""

    def __init__(
        self,
        *,
        license_key: Optional[str] = None,
        license_url: Optional[str] = None,
        pubkey_hex: Optional[str] = None,
        timeout: float = 15.0,
        http_post: Optional[Callable[..., Any]] = None,
    ) -> None:
        raw_key = license_key if license_key is not None else os.environ.get('CRIMSON_LICENSE_KEY', '')
        self.license_key = raw_key.strip() or read_license_key_fallback()
        raw_url = (license_url if license_url is not None else os.environ.get('CRIMSON_LICENSE_URL', '')).strip()
        if not raw_url and self.license_key:
            raw_url = DEFAULT_LICENSE_URL
        if raw_url:
            try:
                endpoint = urlsplit(raw_url)
                port = endpoint.port
                local = endpoint.scheme == 'http' and endpoint.hostname in ('127.0.0.1', '::1', 'localhost')
                if (not endpoint.hostname or (not local and endpoint.scheme != 'https')
                        or endpoint.username is not None or endpoint.password is not None
                        or '?' in raw_url or '#' in raw_url or '\\' in raw_url
                        or any(ord(char) < 33 for char in raw_url) or port == 0):
                    raise ValueError('Invalid issuer address')
            except ValueError:
                raise LicenseError('Use HTTPS or a loopback test issuer without credentials, query or fragment.') from None
        self.license_url = raw_url.rstrip('/')
        self.pubkey_hex = (
            pubkey_hex if pubkey_hex is not None else os.environ.get('CRIMSON_LICENSE_PUBKEY', '')
        ).strip().lower() or None
        self.timeout = float(timeout)
        self._http_post = http_post or _license_http_post

    def _post_json(self, path: str, body: Dict[str, Any]) -> Dict[str, Any]:
        if not self.license_url:
            raise LicenseError('Missing license server URL (set CRIMSON_LICENSE_URL or pass license_url=)')
        if not self.license_key:
            raise LicenseError(
                'Missing license key (received key length: 0 chars). Set CRIMSON_LICENSE_KEY or pass license_key=.',
                code='missing_license_key',
            )
        url = f'{self.license_url}{path}'
        try:
            resp = self._http_post(
                url,
                json=body,
                headers={
                    'Authorization': f'Bearer {self.license_key}',
                    'Content-Type': 'application/json',
                    'Accept': 'application/json',
                },
                timeout=self.timeout,
            )
        except Exception as exc:
            raise LicenseError('License server request failed.', code='network_error') from exc

        status = int(getattr(resp, 'status_code', 0))
        try:
            data = resp.json()
        except Exception:
            data = {}
        if not isinstance(data, dict):
            data = {}
        if not 200 <= status < 300 or data.get('error') == 'seat_limit_reached':
            raise _lease_rejection(status, data, len(self.license_key))
        return data

    def _build_result(self, data: Dict[str, Any], fallback_session_id: str) -> LeaseResult:
        lease = data.get('lease')
        if not isinstance(lease, str) or not lease:
            raise LicenseError('License server response missing signed lease string')
        if self.pubkey_hex:
            payload = verify_lease_locally(lease, self.pubkey_hex)
        else:
            payload, _, _ = parse_lease(lease)
        session_id = str(data.get('session_id') or fallback_session_id or '')
        raw_refresh = data.get('refresh_after_sec')
        if isinstance(raw_refresh, (int, float)) and not isinstance(raw_refresh, bool) and raw_refresh > 0:
            refresh_after: Union[int, float] = int(raw_refresh) if float(raw_refresh).is_integer() else float(raw_refresh)
        else:
            refresh_after = max(30, int((payload['exp'] - payload['iat']) * 0.66))
        return LeaseResult(
            lease=lease,
            payload=payload,
            session_id=session_id,
            refresh_after_sec=refresh_after,
        )

    def _client_version(self) -> str:
        try:
            from .pkgman import installed_verstr
            return str(installed_verstr() or '0.2.0')
        except Exception:
            return '0.2.0'

    def acquire_lease(
        self,
        *,
        session_id: Optional[str] = None,
        machine: Optional[str] = None,
        device_id: Optional[str] = None,
        client_version: Optional[str] = None,
    ) -> LeaseResult:
        """Acquire a signed Ed25519 lease from ``POST /v1/lease``."""
        sid = session_id or secrets.token_hex(16)
        mach = machine if machine is not None else machine_fingerprint()
        dev_id = device_id if device_id is not None else compute_device_id(self.license_key)
        cver = client_version if client_version is not None else self._client_version()
        data = self._post_json(
            '/v1/lease',
            {
                'session_id': sid,
                'machine': mach,
                'device_id': dev_id,
                'os': _canonical_os_family(),
                'arch': _canonical_arch(),
                'client_version': cver,
            },
        )
        return self._build_result(data, sid)

    def heartbeat(
        self,
        session_id: str,
        *,
        machine: Optional[str] = None,
        device_id: Optional[str] = None,
        client_version: Optional[str] = None,
    ) -> LeaseResult:
        """Refresh an active lease via ``POST /v1/heartbeat``."""
        mach = machine if machine is not None else machine_fingerprint()
        dev_id = device_id if device_id is not None else compute_device_id(self.license_key)
        cver = client_version if client_version is not None else self._client_version()
        data = self._post_json(
            '/v1/heartbeat',
            {
                'session_id': session_id,
                'machine': mach,
                'device_id': dev_id,
                'os': _canonical_os_family(),
                'arch': _canonical_arch(),
                'client_version': cver,
            },
        )
        return self._build_result(data, session_id)

    def release_lease(
        self,
        session_id: str,
        *,
        timeout: Optional[float] = None,
    ) -> bool:
        """Best-effort seat release via ``POST /v1/release``; never raises."""
        if not session_id or not self.license_url or not self.license_key:
            return False
        url = f'{self.license_url}/v1/release'
        try:
            resp = self._http_post(
                url,
                json={'session_id': session_id},
                headers={
                    'Authorization': f'Bearer {self.license_key}',
                    'Content-Type': 'application/json',
                    'Accept': 'application/json',
                },
                timeout=min(self.timeout, 3.0) if timeout is None else float(timeout),
            )
            status = int(getattr(resp, 'status_code', 0))
            return 200 <= status < 300
        except Exception:
            return False


def acquire_lease(
    *,
    license_key: Optional[str] = None,
    license_url: Optional[str] = None,
    pubkey_hex: Optional[str] = None,
    session_id: Optional[str] = None,
    machine: Optional[str] = None,
    timeout: float = 15.0,
    http_post: Optional[Callable[..., Any]] = None,
) -> LeaseResult:
    """Convenience function acquiring a single signed lease via :class:`LicenseClient`."""
    client = LicenseClient(
        license_key=license_key,
        license_url=license_url,
        pubkey_hex=pubkey_hex,
        timeout=timeout,
        http_post=http_post,
    )
    return client.acquire_lease(session_id=session_id, machine=machine)


class LeaseRefresher:
    """Background daemon thread keeping ``CRIMSON_LEASE_FILE`` fresh via heartbeats.

    On transient network/server errors, backs off exponentially through the
    lease's grace window without ever blocking browser UI threads.
    """

    def __init__(
        self,
        client: LicenseClient,
        lease_file: Union[str, Path],
        *,
        initial_lease: Optional[LeaseResult] = None,
        machine: Optional[str] = None,
        initial_backoff_sec: float = 5.0,
        max_backoff_sec: float = 120.0,
        on_error: Optional[Callable[[Exception], None]] = None,
    ) -> None:
        self.client = client
        self.lease_file = Path(lease_file)
        self.machine = machine if machine is not None else machine_fingerprint()
        self.initial_backoff_sec = float(initial_backoff_sec)
        self.max_backoff_sec = float(max_backoff_sec)
        self._on_error = on_error
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._lock = threading.Lock()
        self._current: Optional[LeaseResult] = initial_lease
        self._refresh_count = 0
        self._error_count = 0
        if initial_lease is not None:
            write_lease_file_atomic(self.lease_file, initial_lease.lease)

    @property
    def current(self) -> Optional[LeaseResult]:
        with self._lock:
            return self._current

    @property
    def refresh_count(self) -> int:
        with self._lock:
            return self._refresh_count

    @property
    def error_count(self) -> int:
        with self._lock:
            return self._error_count

    def refresh_once(self) -> LeaseResult:
        with self._lock:
            cur = self._current
        if cur is None:
            result = self.client.acquire_lease(machine=self.machine)
        else:
            result = self.client.heartbeat(cur.session_id, machine=self.machine)
        if self._stop_event.is_set():
            return result
        write_lease_file_atomic(self.lease_file, result.lease)
        with self._lock:
            if self._stop_event.is_set():
                return result
            self._current = result
            self._refresh_count += 1
        return result

    def start(self) -> 'LeaseRefresher':
        if self._thread is not None and self._thread.is_alive():
            return self
        self._stop_event.clear()
        if self._current is None:
            self.refresh_once()
        self._thread = threading.Thread(
            target=self._run_loop,
            name='crimson-lease-refresher',
            daemon=True,
        )
        self._thread.start()
        return self

    def _run_loop(self) -> None:
        backoff = self.initial_backoff_sec
        while not self._stop_event.is_set():
            with self._lock:
                wait_sec = float(self._current.refresh_after_sec) if self._current else self.initial_backoff_sec
            if self._stop_event.wait(timeout=max(0.01, wait_sec)):
                return
            while not self._stop_event.is_set():
                try:
                    self.refresh_once()
                    backoff = self.initial_backoff_sec
                    break
                except Exception as exc:
                    with self._lock:
                        self._error_count += 1
                    if self._on_error is not None:
                        try:
                            self._on_error(exc)
                        except Exception:
                            pass
                    if isinstance(exc, LicenseError) and (
                        exc.code in TERMINAL_LEASE_ERROR_CODES
                        or exc.status_code in (401, 403, 426)
                    ):
                        self._stop_event.set()
                        return
                    if self._stop_event.wait(timeout=backoff):
                        return
                    backoff = min(backoff * 2.0, self.max_backoff_sec)

    def stop(self, timeout: float = 2.0) -> None:
        self._stop_event.set()
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=timeout)
        self._thread = None

    def __enter__(self) -> 'LeaseRefresher':
        return self.start()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()


@dataclass(frozen=True)
class LeaseHeartbeatPlan:
    """Pure launch-time metadata describing how a launched browser should run
    its automatic background :class:`LeaseRefresher`."""

    license_key: str
    license_url: str
    lease_result: LeaseResult
    lease_file: Path
    owns_lease_file: bool
    pubkey_hex: Optional[str] = None
    machine: Optional[str] = None


_HEARTBEAT_PLANS_LOCK = threading.Lock()
_HEARTBEAT_PLANS: Dict[Tuple[str, str], LeaseHeartbeatPlan] = {}
_MAX_HEARTBEAT_PLANS = 256


def _plan_key(lease_file: Union[str, Path], lease: str) -> Tuple[str, str]:
    return (str(Path(lease_file).resolve()), lease.strip())


def register_lease_heartbeat_plan(plan: LeaseHeartbeatPlan) -> None:
    """Store a pending heartbeat plan keyed by ``(lease_file, lease)`` so
    ``launch_options()`` stays pure without adding enumerable keys."""
    key = _plan_key(plan.lease_file, plan.lease_result.lease)
    with _HEARTBEAT_PLANS_LOCK:
        if len(_HEARTBEAT_PLANS) >= _MAX_HEARTBEAT_PLANS:
            oldest = next(iter(_HEARTBEAT_PLANS))
            _HEARTBEAT_PLANS.pop(oldest, None)
        _HEARTBEAT_PLANS[key] = plan


def take_lease_heartbeat_plan(from_options: Optional[Dict[str, Any]]) -> Optional[LeaseHeartbeatPlan]:
    """Pop and return the pending :class:`LeaseHeartbeatPlan` associated with
    ``from_options``, if any."""
    if not isinstance(from_options, dict):
        return None
    env = from_options.get('env')
    if not isinstance(env, dict):
        return None
    lease_file = env.get('CRIMSON_LEASE_FILE')
    lease = env.get('CRIMSON_LEASE')
    if not lease_file or not lease:
        return None
    key = _plan_key(str(lease_file), str(lease))
    with _HEARTBEAT_PLANS_LOCK:
        return _HEARTBEAT_PLANS.pop(key, None)


def discard_lease_heartbeat_plan(plan: Optional[LeaseHeartbeatPlan]) -> None:
    """Clean up an unstarted heartbeat plan (e.g. if browser spawn fails)."""
    if plan is None:
        return
    try:
        LicenseClient(license_key=plan.license_key, license_url=plan.license_url).release_lease(
            plan.lease_result.session_id
        )
    finally:
        if plan.owns_lease_file:
            remove_temp_lease_file(plan.lease_file)


def start_lease_heartbeat(plan: LeaseHeartbeatPlan) -> Tuple[LeaseRefresher, Callable[[], None]]:
    """Start a :class:`LeaseRefresher` for ``plan`` and return ``(refresher, cleanup)``.

    ``cleanup()`` is idempotent: it stops the refresher thread and deletes the
    temporary lease file iff ``plan.owns_lease_file`` is True.
    """
    client = LicenseClient(
        license_key=plan.license_key,
        license_url=plan.license_url,
        pubkey_hex=plan.pubkey_hex,
    )
    refresher = LeaseRefresher(
        client,
        plan.lease_file,
        initial_lease=plan.lease_result,
        machine=plan.machine,
    )
    cleaned = False
    cleanup_lock = threading.Lock()

    def cleanup() -> None:
        nonlocal cleaned
        with cleanup_lock:
            if cleaned:
                return
            cleaned = True
        try:
            refresher.stop()
            cur = refresher.current or plan.lease_result
            if cur is not None and cur.session_id:
                client.release_lease(cur.session_id)
        finally:
            if plan.owns_lease_file:
                remove_temp_lease_file(plan.lease_file)

    try:
        refresher.start()
    except BaseException:
        cleanup()
        raise
    return refresher, cleanup


def _register_disconnect_hook(target: Any, cleanup: Callable[[], None]) -> None:
    on = getattr(target, 'on', None)
    if not callable(on):
        return
    event = 'disconnected' if hasattr(target, 'contexts') else 'close'
    try:
        on(event, lambda *_: cleanup())
    except Exception:
        pass


def stop_lease_heartbeat(target: Any) -> None:
    """Run any attached lease heartbeat cleanup on ``target``, if present."""
    cleanup = getattr(target, '_crimson_lease_cleanup', None)
    if callable(cleanup):
        cleanup()


def sync_attach_lease_heartbeat(
    target: Any,
    plan: Optional[LeaseHeartbeatPlan],
    *,
    close_method: str = 'close',
) -> Any:
    """Start a background :class:`LeaseRefresher` and bind its teardown to
    ``target.<close_method>()`` and disconnect/close events."""
    if plan is None:
        return target
    refresher, cleanup = start_lease_heartbeat(plan)
    try:
        setattr(target, '_crimson_lease_refresher', refresher)
        setattr(target, '_crimson_lease_cleanup', cleanup)
    except Exception:
        pass

    original_close = getattr(target, close_method, None)
    if callable(original_close):
        @wraps(original_close)
        def wrapped_close(*args: Any, **kwargs: Any) -> Any:
            try:
                return original_close(*args, **kwargs)
            finally:
                cleanup()

        try:
            setattr(target, close_method, wrapped_close)
        except Exception:
            pass

    _register_disconnect_hook(target, cleanup)
    return target


def async_attach_lease_heartbeat(
    target: Any,
    plan: Optional[LeaseHeartbeatPlan],
    *,
    close_method: str = 'close',
) -> Any:
    """Async counterpart of :func:`sync_attach_lease_heartbeat`."""
    if plan is None:
        return target
    refresher, cleanup = start_lease_heartbeat(plan)
    try:
        setattr(target, '_crimson_lease_refresher', refresher)
        setattr(target, '_crimson_lease_cleanup', cleanup)
    except Exception:
        pass

    original_close = getattr(target, close_method, None)
    if callable(original_close):
        @wraps(original_close)
        async def wrapped_close(*args: Any, **kwargs: Any) -> Any:
            try:
                return await original_close(*args, **kwargs)
            finally:
                cleanup()

        try:
            setattr(target, close_method, wrapped_close)
        except Exception:
            pass

    _register_disconnect_hook(target, cleanup)
    return target


def format_duration_countdown(seconds: float) -> str:
    """Format a duration in seconds into a concise human countdown (e.g. ``'2d 4h 12m'``)."""
    total = max(0, int(round(seconds)))
    days, rem = divmod(total, 86400)
    hours, rem = divmod(rem, 3600)
    minutes, secs = divmod(rem, 60)
    if days > 0:
        return f'{days}d {hours}h {minutes}m'
    if hours > 0:
        return f'{hours}h {minutes}m {secs}s'
    if minutes > 0:
        return f'{minutes}m {secs}s'
    return f'{secs}s'


@contextmanager
def _private_atomic_output(path: Path, *, binary: bool = False) -> Iterator[IO[Any]]:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f'.{path.name}.', suffix='.tmp', dir=str(path.parent))
    try:
        if os.name == 'posix':
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                pass
        with os.fdopen(fd, 'wb' if binary else 'w', encoding=None if binary else 'utf-8',
                       newline=None if binary else '\n') as fh:
            yield fh
            fh.flush()
            os.fsync(fh.fileno())
        for attempt in range(8):
            try:
                os.replace(tmp_name, path)
                break
            except PermissionError:
                if os.name != 'nt' or attempt == 7:
                    raise
                time.sleep(0.01 * (attempt + 1))
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _write_private_json_atomic(path: Path, payload: Mapping[str, Any]) -> Path:
    with _private_atomic_output(path) as fh:
        json.dump(dict(payload), fh, indent=2, sort_keys=True)
        fh.write('\n')
    return path


def load_activated_license(*, install_dir: Optional[Union[str, Path]] = None) -> Optional[Dict[str, Any]]:
    """Load persisted customer activation config from ``<install_dir>/license.json`` if present."""
    root = Path(install_dir) if install_dir is not None else INSTALL_DIR
    cfg_path = root / ACTIVATED_LICENSE_FILENAME
    if not cfg_path.is_file():
        return None
    try:
        data = json.loads(cfg_path.read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _interactive() -> bool:
    return bool(sys.stdin and sys.stderr and sys.stdin.isatty() and sys.stderr.isatty()
                and not os.getenv('CI') and not os.getenv('CRIMSON_NONINTERACTIVE'))


def _terminal_input(message: str, *, secret: bool = False) -> str:
    if secret:
        import getpass
        import warnings
        with warnings.catch_warnings():
            warnings.simplefilter('error', getpass.GetPassWarning)
            return getpass.getpass(message).strip()
    print(message, file=sys.stderr, end='', flush=True)
    return input().strip()


def _trial_api(path: str, body: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    try:
        response = requests.request('GET' if body is None else 'POST', DEFAULT_LICENSE_URL + path,
                                    json=body, timeout=15, allow_redirects=False)
        if response.status_code in (200, 201):
            return response.json()
    except (requests.RequestException, ValueError):
        pass
    raise LicenseError('Trial signup unavailable. Use https://www.crimsonbrowser.com/?trial=1')


def terminal_login(*, first_launch: bool = False) -> None:
    """The hosted form handles human verification. Automation never blocks on input."""
    if not _interactive():
        if first_launch:
            return
        raise LicenseError('Login requires a terminal. Set CRIMSON_LICENSE_KEY for automation.')
    if first_launch and (load_activated_license() or read_license_key_fallback()):
        return
    key = _terminal_input('Paste a Crimson key (hidden), or press Enter for a free trial: ', secret=True)
    if not key:
        plans = _trial_api('/v1/plans')
        trial = plans.get('trial') if isinstance(plans, dict) else None
        if not isinstance(trial, dict) or trial.get('enabled') is not True:
            raise LicenseError('Trial signup is currently closed.')
        revision = trial.get('policy_version')
        # Only older catalogs omit the generic flag. Null or malformed flags require the browser.
        required = plans.get('browser_verification_required', plans.get('novelcaptcha_enabled'))
        if (required is not False or plans.get('browser_verification_provider') is not None
                or not isinstance(revision, str) or not revision.strip()):
            print('Sign up and verify your email at https://www.crimsonbrowser.com/?trial=1', file=sys.stderr)
        else:
            email = _terminal_input('Trial email: ')
            if not re.fullmatch(r'[^@\s]+@[^@\s]+\.[^@\s]+', email):
                raise LicenseError('Enter a valid email address.')
            print('Terms https://www.crimsonbrowser.com/legal/terms\n'
                  'Refund policy https://www.crimsonbrowser.com/legal/refunds\n'
                  'Privacy policy https://www.crimsonbrowser.com/legal/privacy', file=sys.stderr)
            if _terminal_input('Accept all three policies and request a trial? Type yes: ').lower() != 'yes':
                raise LicenseError('Signup cancelled. No email was sent.')
            result = _trial_api('/v1/trial', {'email': email, 'accepted_policies': revision})
            if not result.get('email_sent'):
                raise LicenseError('Trial email delivery was not confirmed.')
            print('Open the verification message and copy your key.', file=sys.stderr)
        key = _terminal_input('Paste the verified key (hidden): ', secret=True)
    if not re.fullmatch(r'crim_(?:trial|live)_[a-f0-9]{48}', key):
        raise LicenseError('Expected a Crimson trial or paid key.')
    activate_license(key, license_url=DEFAULT_LICENSE_URL)
    print('Crimson key verified and saved. The verification slot was released.', file=sys.stderr)


def _looks_like_lease_token(value: str) -> bool:
    stripped = value.strip()
    if stripped.count('.') != 1:
        return False
    left, right = stripped.split('.', 1)
    return len(left) >= 16 and len(right) >= 64


def activate_license(
    key_or_lease_path: Union[str, Path],
    *,
    license_url: Optional[str] = None,
    pubkey_hex: Optional[str] = None,
    install_dir: Optional[Union[str, Path]] = None,
    env: Optional[Mapping[str, Any]] = None,
    http_post: Optional[Callable[..., Any]] = None,
) -> Dict[str, Any]:
    """Activate a Crimson license key, ``.lease`` file path, or inline lease string.

    Persists the activated configuration atomically inside ``<install_dir>/license.json``
    (and ``<install_dir>/activated.lease`` when a signed lease is supplied)
    with ``0o600`` permissions on POSIX, and returns redacted :func:`license_status`.
    """
    raw_input = str(key_or_lease_path or '').strip()
    if not raw_input:
        raise LicenseError(
            'Provide a license key (`crim_live_...`) or path to a signed `.lease` file.',
            code='missing_activation_input',
        )

    effective_env = os.environ if env is None else env
    root = Path(install_dir) if install_dir is not None else INSTALL_DIR
    root.mkdir(parents=True, exist_ok=True)
    effective_pub = (
        pubkey_hex if pubkey_hex is not None else str(effective_env.get('CRIMSON_LICENSE_PUBKEY') or '')
    ).strip().lower() or None
    effective_url = (
        license_url if license_url is not None else str(effective_env.get('CRIMSON_LICENSE_URL') or '')
    ).strip().rstrip('/') or None

    candidate_path = Path(raw_input).expanduser()
    lease_token: Optional[str] = None
    try:
        is_existing_file = candidate_path.is_file()
    except OSError:
        is_existing_file = False

    if is_existing_file:
        try:
            file_text = candidate_path.read_text(encoding='utf-8').strip()
        except OSError as exc:
            raise LicenseError(f'Could not read lease file {candidate_path}: {exc}') from exc
        if not file_text:
            raise LicenseError(f'Lease file is empty: {candidate_path}', code='empty_lease_file')
        lease_token = file_text
    elif _looks_like_lease_token(raw_input):
        lease_token = raw_input

    activated_lease_path = root / ACTIVATED_LEASE_FILENAME
    cfg_path = root / ACTIVATED_LICENSE_FILENAME

    if lease_token is not None:
        if effective_pub:
            verify_lease_locally(lease_token, effective_pub)
        else:
            parse_lease(lease_token)
        write_lease_file_atomic(activated_lease_path, lease_token)
        record: Dict[str, Any] = {
            'schema_version': 1,
            'mode': 'lease_file',
            'lease_file': str(activated_lease_path),
            'activated_at': int(time.time()),
        }
        if effective_pub:
            record['pubkey_hex'] = effective_pub
        _write_private_json_atomic(cfg_path, record)
        return license_status(
            env={
                **dict(effective_env),
                'CRIMSON_LEASE': '',
                'CRIMSON_LEASE_FILE': str(activated_lease_path),
            },
            install_dir=root,
            pubkey_hex=effective_pub,
        )

    # Otherwise treat input as a license key.
    if raw_input.endswith('.lease'):
        raise LicenseError(
            f'Lease file does not exist: {candidate_path}',
            code='lease_file_not_found',
        )

    record = {
        'schema_version': 1,
        'mode': 'license_key',
        'license_key': raw_input,
        'activated_at': int(time.time()),
    }
    if effective_url:
        record['license_url'] = effective_url
    if effective_pub:
        record['pubkey_hex'] = effective_pub

    status_env = dict(effective_env)
    status_env['CRIMSON_LICENSE_KEY'] = raw_input
    status_env['CRIMSON_LEASE'] = ''
    status_env['CRIMSON_LEASE_FILE'] = ''
    if effective_url:
        # Verify the key once. Keeping this session would charge a seat between launches.
        client = LicenseClient(license_key=raw_input, license_url=effective_url, pubkey_hex=effective_pub,
                               http_post=http_post)
        acquired = client.acquire_lease()
        if not client.release_lease(acquired.session_id):
            raise LicenseError('Could not release the verification session.', code='activation_release_failed')
        status_env['CRIMSON_LICENSE_URL'] = effective_url
        status_env['CRIMSON_LEASE'] = acquired.lease
    _write_private_json_atomic(cfg_path, record)
    return license_status(env=status_env, install_dir=root, pubkey_hex=effective_pub)


def license_status(
    *,
    env: Optional[Mapping[str, Any]] = None,
    install_dir: Optional[Union[str, Path]] = None,
    pubkey_hex: Optional[str] = None,
    now: Optional[float] = None,
) -> Dict[str, Any]:
    """Return a redacted customer-facing summary of active license, lease, seats, and TTL."""
    effective_env = os.environ if env is None else env
    root = Path(install_dir) if install_dir is not None else INSTALL_DIR
    saved = load_activated_license(install_dir=root) or {}

    current_ts = time.time() if now is None else float(now)
    lic_key = str(
        effective_env.get('CRIMSON_LICENSE_KEY')
        or saved.get('license_key')
        or ''
    ).strip()
    lic_url = str(
        effective_env.get('CRIMSON_LICENSE_URL')
        or saved.get('license_url')
        or ''
    ).strip() or None
    eff_pub = (
        pubkey_hex
        if pubkey_hex is not None
        else str(effective_env.get('CRIMSON_LICENSE_PUBKEY') or saved.get('pubkey_hex') or '')
    ).strip().lower() or None

    raw_lease = str(effective_env.get('CRIMSON_LEASE') or '').strip()
    source: Optional[str] = 'env' if raw_lease else None
    lease_file_str: Optional[str] = None

    if not raw_lease:
        env_lf = str(effective_env.get('CRIMSON_LEASE_FILE') or '').strip()
        if env_lf and Path(env_lf).is_file():
            try:
                raw_lease = Path(env_lf).read_text(encoding='utf-8').strip()
                if raw_lease:
                    source = 'file'
                    lease_file_str = env_lf
            except OSError:
                pass

    if not raw_lease:
        saved_lf = str(saved.get('lease_file') or '').strip()
        if saved_lf and Path(saved_lf).is_file():
            try:
                raw_lease = Path(saved_lf).read_text(encoding='utf-8').strip()
                if raw_lease:
                    source = 'activated'
                    lease_file_str = saved_lf
            except OSError:
                pass

    if not source and lic_key and saved.get('license_key'):
        source = 'activated'

    pubkey_valid_format = bool(eff_pub and _HEX64_RE.fullmatch(eff_pub))
    result: Dict[str, Any] = {
        'configured': bool(raw_lease or lic_key),
        'valid': False,
        'status': 'not_configured',
        'source': source,
        'tier': None,
        'seats': None,
        'iat': None,
        'exp': None,
        'grace': None,
        'ttl_remaining_sec': None,
        'grace_remaining_sec': None,
        'expiry_countdown': None,
        'in_grace': False,
        'expired': False,
        'pubkey_configured': bool(eff_pub),
        'pubkey_valid_format': pubkey_valid_format,
        'signature_verified': None,
        'license_key_configured': bool(lic_key),
        'license_url': lic_url,
        'lease_file': lease_file_str,
        'error': None,
    }

    if not raw_lease:
        if lic_key:
            result['status'] = 'key_only'
            result['valid'] = True
        return result

    try:
        payload, _, _ = parse_lease(raw_lease)
    except LicenseError as exc:
        result['status'] = 'invalid'
        result['error'] = str(exc)
        return result

    tier = payload.get('tier')
    seats = payload.get('seats')
    iat = payload.get('iat')
    exp = payload.get('exp')
    grace = payload.get('grace', 0)

    result['tier'] = str(tier) if tier is not None else None
    result['seats'] = int(seats) if isinstance(seats, int) and not isinstance(seats, bool) else None
    result['iat'] = int(iat) if isinstance(iat, (int, float)) and not isinstance(iat, bool) else None
    result['exp'] = int(exp) if isinstance(exp, (int, float)) and not isinstance(exp, bool) else None
    result['grace'] = int(grace) if isinstance(grace, (int, float)) and not isinstance(grace, bool) else 0

    if eff_pub:
        try:
            verify_lease_locally(raw_lease, eff_pub, now=current_ts, allow_grace=True)
            result['signature_verified'] = True
        except LicenseError as exc:
            if exc.code == 'invalid_signature':
                result['signature_verified'] = False
                result['status'] = 'invalid'
                result['error'] = str(exc)
                return result
            if exc.code == 'clock_skew':
                result['signature_verified'] = True
                result['status'] = 'clock_skew'
                result['error'] = str(exc)
                return result
            if exc.code == 'lease_expired':
                result['signature_verified'] = True
            else:
                result['status'] = 'invalid'
                result['error'] = str(exc)
                return result

    if result['exp'] is None or result['iat'] is None or result['exp'] <= result['iat']:
        result['status'] = 'invalid'
        result['error'] = 'Lease has invalid iat/exp timestamps'
        return result

    if current_ts + MAX_CLOCK_SKEW_SEC < float(result['iat']):
        result['status'] = 'clock_skew'
        result['error'] = 'System clock precedes lease issuance timestamp; sync clock via NTP.'
        return result

    exp_f = float(result['exp'])
    grace_f = max(0.0, float(result['grace'] or 0))
    ttl_rem = int(round(exp_f - current_ts))
    grace_rem = int(round((exp_f + grace_f) - current_ts))
    result['ttl_remaining_sec'] = max(0, ttl_rem)
    result['grace_remaining_sec'] = max(0, grace_rem)

    if current_ts <= exp_f:
        result['status'] = 'active'
        result['valid'] = True
        result['in_grace'] = False
        result['expired'] = False
        result['expiry_countdown'] = format_duration_countdown(exp_f - current_ts)
    elif current_ts <= exp_f + grace_f:
        result['status'] = 'grace'
        result['valid'] = True
        result['in_grace'] = True
        result['expired'] = False
        result['expiry_countdown'] = f"in grace ({format_duration_countdown((exp_f + grace_f) - current_ts)} left)"
    else:
        result['status'] = 'expired'
        result['valid'] = False
        result['in_grace'] = False
        result['expired'] = True
        result['expiry_countdown'] = f"expired {format_duration_countdown(current_ts - (exp_f + grace_f))} ago"
        result['error'] = 'Lease has expired'

    return result


__all__ = [
    'ACTIVATED_LEASE_FILENAME',
    'ACTIVATED_LICENSE_FILENAME',
    'LeaseRefresher',
    'LeaseResult',
    'LicenseClient',
    'LicenseError',
    'MAX_CLOCK_SKEW_SEC',
    'SeatLimitError',
    'acquire_lease',
    'activate_license',
    'b64url_decode',
    'b64url_encode',
    'derive_seal_iv',
    'derive_seal_key',
    'ed25519_generate_keypair',
    'ed25519_public_from_seed',
    'ed25519_sign',
    'ed25519_verify',
    'format_duration_countdown',
    'license_status',
    'load_activated_license',
    'machine_fingerprint',
    'parse_lease',
    'seal_config_chunks',
    'unseal_config_chunks',
    'verify_lease_locally',
    'write_lease_file_atomic',
]
