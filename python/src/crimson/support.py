"""Enterprise & customer-support SDK helpers: replayable hardware personas,
encrypted portable session state with ``NewContext`` ``localStorage`` hydration,
pre-flight HTTP/SOCKS5 proxy health inspection, and proxy stealth grading.
"""

from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor, as_completed
import copy
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import hmac
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import secrets
import socket
import ssl
import struct
import tempfile
import threading
import time
from typing import Any, Callable, Dict, Iterator, List, Literal, Mapping, Optional, Sequence, Tuple, Union
from urllib.parse import unquote, urlsplit

import orjson
import requests

from camoucore.geolocation import ALLOW_GEOIP, get_geolocation as _orig_get_geolocation, get_mmdb_path

get_geolocation = _orig_get_geolocation
from camoucore.ip import Proxy, valid_ipv4, valid_ipv6

from . import clienthints
from .exceptions import InvalidLocale, UnknownIPLocation, UnknownTerritory
from .fingerprints import OS_NAMES
from .licensing import (
    _aes256_gcm_decrypt,
    _aes256_gcm_encrypt,
    b64url_decode,
    b64url_encode,
    parse_lease,
    unseal_config_chunks,
)
from .pkgman import OS_NAME
from .tunnels import (
    AnyTlsConfig,
    TunnelBinaryNotFoundError,
    TunnelError,
    WireGuardConfigError,
    WireGuardTunnel,
    extract_tunnel_spec,
    is_anytls_proxy,
    is_masque_proxy,
    is_tunnel_proxy,
)
from .utils import (
    ProxyInput,
    _load_properties,
    estimate_tunnel_rtt_ms,
    get_target_os,
    is_non_public_ip,
    launch_config,
    launch_options_of,
    normalize_proxy,
    socks5_proxy_key,
    validate_config,
)

NetworkProfileRecommendation = Literal['broadband', '5g', '4g', '3g', '2g']
ProxyStealthGrade = Literal['A+', 'A', 'B', 'C', 'F']
ExitTcpOs = Literal['windows', 'macos', 'linux', 'unknown']

DEFAULT_STEALTH_PROBE_URL = 'https://tls.peet.ws/api/all'
DEFAULT_UDP_STUN_TARGET: Tuple[str, int] = ('stun.cloudflare.com', 3478)

IDENTITY_SNAPSHOT_FORMAT = 'crimson-identity-v1'
IDENTITY_SNAPSHOT_VERSION = 1

SESSION_STATE_FORMAT = 'crimson-session-v1'
ENCRYPTED_SESSION_FORMAT = 'crimson-session-encrypted-v1'
SESSION_STATE_VERSION = 1
SESSION_PBKDF2_ITERATIONS = 210_000
SESSION_ENC_AAD = b'crimson-session-enc-v1'

DEFAULT_PROXY_PROBE_URLS: Tuple[str, ...] = (
    'https://api.ipify.org',
    'https://checkip.amazonaws.com',
)

# Ephemeral / proxy / credential / exit-location keys stripped from hardware
# persona snapshots so replaying an identity on a new proxy or location never
# leaks stale exit IPs, timezones, or proxy credentials.
EPHEMERAL_IDENTITY_KEYS = frozenset(
    {
        'proxy:socks5Credentials',
        'geolocation:latitude',
        'geolocation:longitude',
        'geolocation:accuracy',
        'timezone',
        'locale:intl',
        'navigator.languages',
        'webrtc:ipv4',
        'webrtc:ipv6',
        'network:ipv4Only',
        'connection.rtt',
        'connection.downlink',
        'connection.effectiveType',
        'certificates',
        'certificatePaths',
        'allowAddonNewtab',
        'instantAnimations',
        'showcursor',
    }
)

_EPHEMERAL_IDENTITY_PREFIXES: Tuple[str, ...] = (
    'proxy:',
    'geolocation:',
    'webrtc:',
    'connection.',
    'locale:',
)

_ROTATION_TOKEN_KEYS: Tuple[str, ...] = (
    'webGl:farblingToken',
    'AudioContext:profileToken',
    'fonts:metricToken',
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _atomic_write_json(path: Path, payload: Mapping[str, Any], *, private: bool = True) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f'.{path.name}.', suffix='.tmp', dir=str(path.parent))
    try:
        if private and os.name == 'posix':
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                pass
        with os.fdopen(fd, 'w', encoding='utf-8', newline='\n') as fh:
            json.dump(payload, fh, indent=2, sort_keys=True)
            fh.write('\n')
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


# ---------------------------------------------------------------------------
# 1. Replayable Hardware Persona Snapshot (export_identity / import_identity)
# ---------------------------------------------------------------------------


def _is_ephemeral_identity_key(key: str) -> bool:
    return key in EPHEMERAL_IDENTITY_KEYS or key.startswith(_EPHEMERAL_IDENTITY_PREFIXES)


def _extract_config_from_env(env: Mapping[str, Any]) -> Dict[str, Any]:
    cfg = launch_config({'env': env})
    if cfg:
        return cfg

    has_sealed = any(re.fullmatch(r'CRIMSON_CONFIG_SEALED_\d+', str(k)) for k in env)
    if not has_sealed:
        return {}

    raw_lease = str(env.get('CRIMSON_LEASE') or '').strip()
    if not raw_lease:
        lease_file = str(env.get('CRIMSON_LEASE_FILE') or '').strip()
        if lease_file and Path(lease_file).is_file():
            try:
                raw_lease = Path(lease_file).read_text(encoding='utf-8').strip()
            except OSError:
                raw_lease = ''
    if not raw_lease:
        raise ValueError(
            'Launch options carry sealed CRIMSON_CONFIG_SEALED_* chunks without an accessible '
            'CRIMSON_LEASE or CRIMSON_LEASE_FILE to unseal them.'
        )
    lease_payload, _, _ = parse_lease(raw_lease)
    return unseal_config_chunks(
        dict(env),
        sealed_key=str(lease_payload.get('sealed_key') or ''),
        nonce=str(lease_payload.get('nonce') or ''),
    )


def _extract_source_config(target: Any) -> Tuple[Dict[str, Any], Optional[str]]:
    if target is None:
        raise ValueError('export_identity requires launch_options() output, a Crimson Browser, or a config dict')

    # Crimson / AsyncCrimson context-manager wrapper
    inner_browser = getattr(target, 'browser', None)
    if inner_browser is not None and not isinstance(target, Mapping):
        target = inner_browser

    if not isinstance(target, Mapping):
        opts = launch_options_of(target)
        cfg = _extract_config_from_env(opts.get('env') or {})
        return cfg, OS_NAMES.get(get_target_os(cfg)) if cfg else None

    if 'env' in target and isinstance(target.get('env'), Mapping):
        cfg = _extract_config_from_env(target['env'])
        return cfg, OS_NAMES.get(get_target_os(cfg)) if cfg else None

    if target.get('format') == IDENTITY_SNAPSHOT_FORMAT and isinstance(target.get('config'), Mapping):
        raw_cfg = dict(target['config'])
        os_hint = target.get('os')
        return raw_cfg, str(os_hint) if isinstance(os_hint, str) else None

    known_props = set(_load_properties())
    if any(k in known_props for k in target):
        raw_cfg = dict(target)
        return raw_cfg, OS_NAMES.get(get_target_os(raw_cfg))

    raise ValueError(
        'Could not find CRIMSON_CONFIG_* keys on target; pass the dict returned by '
        'launch_options(), a Browser returned by Crimson/NewBrowser, or a config dict.'
    )


def _infer_persona_os(config: Mapping[str, Any], explicit_os: Optional[str] = None) -> str:
    ua = config.get('navigator.userAgent')
    if isinstance(ua, str) and ua:
        ua_key = clienthints.ua_os(ua)
        if ua_key and ua_key in OS_NAMES:
            return OS_NAMES[ua_key]

    nav_plat = config.get('navigator.platform')
    if nav_plat == 'Win32':
        return 'windows'
    if nav_plat == 'MacIntel':
        return 'macos'
    if isinstance(nav_plat, str) and 'Linux' in nav_plat:
        return 'linux'

    ch_plat = config.get('userAgentData.platform')
    if ch_plat == 'Windows':
        return 'windows'
    if ch_plat == 'macOS':
        return 'macos'
    if ch_plat == 'Linux':
        return 'linux'

    if explicit_os in ('windows', 'macos', 'linux'):
        return explicit_os
    return OS_NAMES[OS_NAME]


def _normalize_hmac_key(hmac_key: Union[str, bytes]) -> bytes:
    if isinstance(hmac_key, bytes):
        key_bytes = hmac_key
    elif isinstance(hmac_key, str):
        key_bytes = hmac_key.encode('utf-8')
    else:
        raise TypeError(f'hmac_key must be str or bytes, got {type(hmac_key).__name__}')
    if not key_bytes:
        raise ValueError('hmac_key must not be empty')
    return key_bytes


def _compute_snapshot_hmac(snapshot_core: Mapping[str, Any], key_bytes: bytes) -> str:
    canonical = json.dumps(
        {
            'format': snapshot_core['format'],
            'schema_version': snapshot_core['schema_version'],
            'os': snapshot_core['os'],
            'rotate_identity': snapshot_core['rotate_identity'],
            'config': snapshot_core['config'],
        },
        sort_keys=True,
        separators=(',', ':'),
        ensure_ascii=False,
    ).encode('utf-8')
    return hmac.new(key_bytes, canonical, hashlib.sha256).hexdigest()


def export_identity(
    launch_options_or_browser: Any,
    *,
    hmac_key: Optional[Union[str, bytes]] = None,
) -> Dict[str, Any]:
    """Extract a portable, JSON-serializable hardware persona snapshot.

    Keeps every hardware and persona ``CRIMSON_CONFIG_*`` key (including
    ``webGl:*``, ``webGl2:*``, ``webGpu:*``, ``screen.*``, ``window.*``,
    ``fonts``, ``voices``, ``navigator.*``, ``userAgentData.*``,
    ``canvas:farblingToken``, ``webGl:farblingToken``,
    ``AudioContext:profileToken``, ``fonts:metricToken``, and ``cpu:*``) while
    stripping ephemeral proxy, credential, WebRTC-exit, network-RTT, and GeoIP
    keys so the persona can be bound permanently to an account across restarts.
    """
    raw_config, os_hint = _extract_source_config(launch_options_or_browser)
    if not raw_config:
        raise ValueError('Target contains no CRIMSON_CONFIG_* identity properties to export')

    known_props = set(_load_properties())
    persona_config: Dict[str, Any] = {}
    for key, value in raw_config.items():
        if _is_ephemeral_identity_key(key):
            continue
        if key in known_props:
            persona_config[key] = copy.deepcopy(value)

    if not persona_config:
        raise ValueError('No hardware/persona CRIMSON_CONFIG_* keys remained after stripping ephemeral keys')

    # Verify strict JSON round-trip serializability.
    persona_config = json.loads(orjson.dumps(persona_config).decode('utf-8'))
    resolved_os = _infer_persona_os(persona_config, os_hint)
    has_rotation = any(tok in persona_config for tok in _ROTATION_TOKEN_KEYS)

    snapshot: Dict[str, Any] = {
        'schema_version': IDENTITY_SNAPSHOT_VERSION,
        'format': IDENTITY_SNAPSHOT_FORMAT,
        'exported_at': _utc_now_iso(),
        'os': resolved_os,
        'rotate_identity': has_rotation,
        'config': persona_config,
    }
    if hmac_key is not None:
        snapshot['hmac_sha256'] = _compute_snapshot_hmac(snapshot, _normalize_hmac_key(hmac_key))
    return snapshot


def import_identity(
    snapshot: Union[Mapping[str, Any], str, bytes],
    *,
    hmac_key: Optional[Union[str, bytes]] = None,
    as_config: bool = False,
    **overrides: Any,
) -> Dict[str, Any]:
    """Validate a hardware persona snapshot and return kwargs ready to feed into
    ``launch_options(**...)``, ``Crimson(**...)``, ``NewBrowser(pw, **...)``,
    ``NewContext(browser, **...)``, or ``AsyncNewContext(browser, **...)``.

    Pass ``as_config=True`` to receive only the validated ``config`` dict for
    direct ``launch_options(config=...)`` composition.
    """
    if isinstance(snapshot, (str, bytes)):
        try:
            parsed = json.loads(snapshot.decode('utf-8') if isinstance(snapshot, bytes) else snapshot)
        except Exception as exc:
            raise ValueError(f'Invalid JSON in identity snapshot: {exc}') from exc
    elif isinstance(snapshot, Mapping):
        parsed = dict(snapshot)
    else:
        raise TypeError(f'snapshot must be a mapping or JSON string/bytes, got {type(snapshot).__name__}')

    if not isinstance(parsed, dict):
        raise ValueError('Identity snapshot must decode to a JSON object')

    fmt = parsed.get('format')
    if fmt != IDENTITY_SNAPSHOT_FORMAT:
        raise ValueError(f'Unsupported identity snapshot format {fmt!r} (expected {IDENTITY_SNAPSHOT_FORMAT!r})')

    version = parsed.get('schema_version')
    if version != IDENTITY_SNAPSHOT_VERSION:
        raise ValueError(
            f'Unsupported identity snapshot schema_version {version!r} (expected {IDENTITY_SNAPSHOT_VERSION})'
        )

    raw_cfg = parsed.get('config')
    if not isinstance(raw_cfg, Mapping) or not raw_cfg:
        raise ValueError('Identity snapshot must contain a non-empty config object')

    resolved_os = parsed.get('os')
    if resolved_os not in ('windows', 'macos', 'linux'):
        raise ValueError(f"Identity snapshot 'os' must be 'windows', 'macos', or 'linux', got {resolved_os!r}")

    rotate_flag = bool(parsed.get('rotate_identity'))

    if hmac_key is not None:
        tag = parsed.get('hmac_sha256')
        if not isinstance(tag, str) or not tag:
            raise ValueError('Identity snapshot is missing hmac_sha256 signature')
        expected_tag = _compute_snapshot_hmac(
            {
                'format': fmt,
                'schema_version': version,
                'os': resolved_os,
                'rotate_identity': rotate_flag,
                'config': raw_cfg,
            },
            _normalize_hmac_key(hmac_key),
        )
        if not hmac.compare_digest(tag.lower(), expected_tag.lower()):
            raise ValueError('Identity snapshot HMAC verification failed (tampered snapshot or wrong hmac_key)')

    persona_config: Dict[str, Any] = {
        k: copy.deepcopy(v) for k, v in raw_cfg.items() if not _is_ephemeral_identity_key(k)
    }
    ua = persona_config.get('navigator.userAgent')
    if isinstance(ua, str) and clienthints.non_chrome_ua_token(ua):
        persona_config['navigator.userAgent'] = clienthints.retarget_user_agent(ua)

    validate_config(persona_config)

    if as_config:
        return persona_config

    has_rotation = rotate_flag or any(tok in persona_config for tok in _ROTATION_TOKEN_KEYS)
    extra = dict(overrides)
    override_cfg = extra.pop('config', None)
    if override_cfg:
        if not isinstance(override_cfg, Mapping):
            raise TypeError('config override must be a mapping')
        persona_config = {**persona_config, **copy.deepcopy(dict(override_cfg))}
        validate_config(persona_config)

    result: Dict[str, Any] = {
        'os': resolved_os,
        'config': persona_config,
        'rotate_identity': has_rotation,
        'i_know_what_im_doing': True,
    }
    result.update(extra)
    return result


# ---------------------------------------------------------------------------
# 2. Encrypted Portable Session State + NewContext localStorage Hydration
# ---------------------------------------------------------------------------

_PAGE_EXTRACT_STORAGE_JS = """() => {
  try {
    const origin = window.location && window.location.origin;
    if (!origin || origin === "null" || (!origin.startsWith("http://") && !origin.startsWith("https://"))) {
      return null;
    }
    const localItems = [];
    try {
      for (let i = 0; i < window.localStorage.length; i++) {
        const key = window.localStorage.key(i);
        if (key !== null) {
          localItems.push({ name: key, value: String(window.localStorage.getItem(key) ?? "") });
        }
      }
    } catch {}
    const sessionItems = [];
    try {
      for (let i = 0; i < window.sessionStorage.length; i++) {
        const key = window.sessionStorage.key(i);
        if (key !== null) {
          sessionItems.push({ name: key, value: String(window.sessionStorage.getItem(key) ?? "") });
        }
      }
    } catch {}
    return { origin, localStorage: localItems, sessionStorage: sessionItems };
  } catch {
    return null;
  }
}"""


def _safe_js_json_literal(data: Any) -> str:
    raw = json.dumps(data, separators=(',', ':'), ensure_ascii=False)
    return (
        raw.replace('<', '\\u003c')
        .replace('>', '\\u003e')
        .replace('\u2028', '\\u2028')
        .replace('\u2029', '\\u2029')
    )


def build_storage_hydration_script(origins_map: Mapping[str, Dict[str, List[Dict[str, str]]]]) -> str:
    """Build a zero-footprint IIFE init script that hydrates per-origin
    ``localStorage`` and ``sessionStorage`` without exposing globals on ``window``
    or overwriting keys mutated later by the page during the session.
    """
    literal = _safe_js_json_literal(origins_map)
    return (
        '(() => {\n'
        '  try {\n'
        '    const origin = window.location && window.location.origin;\n'
        '    if (!origin || origin === "null") return;\n'
        f'    const records = {literal};\n'
        '    if (!Object.prototype.hasOwnProperty.call(records, origin)) return;\n'
        '    const entry = records[origin];\n'
        '    if (!entry) return;\n'
        '    if (Array.isArray(entry.localStorage)) {\n'
        '      for (let i = 0; i < entry.localStorage.length; i++) {\n'
        '        const item = entry.localStorage[i];\n'
        '        if (item && typeof item.name === "string" && window.localStorage.getItem(item.name) === null) {\n'
        '          window.localStorage.setItem(item.name, String(item.value ?? ""));\n'
        '        }\n'
        '      }\n'
        '    }\n'
        '    if (Array.isArray(entry.sessionStorage)) {\n'
        '      for (let i = 0; i < entry.sessionStorage.length; i++) {\n'
        '        const item = entry.sessionStorage[i];\n'
        '        if (item && typeof item.name === "string" && window.sessionStorage.getItem(item.name) === null) {\n'
        '          window.sessionStorage.setItem(item.name, String(item.value ?? ""));\n'
        '        }\n'
        '      }\n'
        '    }\n'
        '  } catch {}\n'
        '})();'
    )


def _normalize_storage_items(items: Any) -> List[Dict[str, str]]:
    if not isinstance(items, list):
        return []
    merged: Dict[str, str] = {}
    for entry in items:
        if isinstance(entry, Mapping) and isinstance(entry.get('name'), str):
            merged[entry['name']] = str(entry.get('value') if entry.get('value') is not None else '')
    return [{'name': k, 'value': v} for k, v in merged.items()]


def _merge_origin_records(
    base_origins: Sequence[Mapping[str, Any]],
    page_snapshots: Sequence[Optional[Mapping[str, Any]]],
    *,
    include_session_storage: bool,
) -> List[Dict[str, Any]]:
    by_origin: Dict[str, Dict[str, Dict[str, str]]] = {}

    for rec in base_origins:
        if not isinstance(rec, Mapping):
            continue
        origin = str(rec.get('origin') or '').strip()
        if not origin or origin == 'null':
            continue
        bucket = by_origin.setdefault(origin, {'localStorage': {}, 'sessionStorage': {}})
        for item in _normalize_storage_items(rec.get('localStorage')):
            bucket['localStorage'][item['name']] = item['value']
        if include_session_storage:
            for item in _normalize_storage_items(rec.get('sessionStorage')):
                bucket['sessionStorage'][item['name']] = item['value']

    for snap in page_snapshots:
        if not isinstance(snap, Mapping):
            continue
        origin = str(snap.get('origin') or '').strip()
        if not origin or origin == 'null':
            continue
        bucket = by_origin.setdefault(origin, {'localStorage': {}, 'sessionStorage': {}})
        for item in _normalize_storage_items(snap.get('localStorage')):
            bucket['localStorage'][item['name']] = item['value']
        if include_session_storage:
            for item in _normalize_storage_items(snap.get('sessionStorage')):
                bucket['sessionStorage'][item['name']] = item['value']

    out: List[Dict[str, Any]] = []
    for origin in sorted(by_origin):
        ls = [{'name': k, 'value': v} for k, v in by_origin[origin]['localStorage'].items()]
        ss = (
            [{'name': k, 'value': v} for k, v in by_origin[origin]['sessionStorage'].items()]
            if include_session_storage
            else []
        )
        if ls or ss:
            entry: Dict[str, Any] = {'origin': origin, 'localStorage': ls}
            if include_session_storage:
                entry['sessionStorage'] = ss
            out.append(entry)
    return out


def _derive_session_key(passphrase: str, salt: bytes, iterations: int) -> bytes:
    if not isinstance(passphrase, str) or not passphrase:
        raise ValueError('passphrase must be a non-empty string')
    if iterations < 10_000:
        raise ValueError(f'PBKDF2 iterations must be >= 10000, got {iterations}')
    return hashlib.pbkdf2_hmac('sha256', passphrase.encode('utf-8'), salt, iterations, dklen=32)


def encrypt_session_state(
    state: Mapping[str, Any],
    passphrase: str,
    *,
    iterations: int = SESSION_PBKDF2_ITERATIONS,
) -> Dict[str, Any]:
    """Encrypt a portable session state dict with PBKDF2-HMAC-SHA256 + AES-256-GCM."""
    salt = secrets.token_bytes(16)
    iv = secrets.token_bytes(12)
    key = _derive_session_key(passphrase, salt, iterations)
    plaintext = orjson.dumps(dict(state))
    ct_and_tag = _aes256_gcm_encrypt(key, iv, plaintext, SESSION_ENC_AAD)
    return {
        'schema_version': SESSION_STATE_VERSION,
        'format': ENCRYPTED_SESSION_FORMAT,
        'encrypted': True,
        'kdf': 'pbkdf2-sha256',
        'iterations': iterations,
        'cipher': 'aes-256-gcm',
        'salt': b64url_encode(salt),
        'iv': b64url_encode(iv),
        'ciphertext': b64url_encode(ct_and_tag),
    }


def decrypt_session_state(envelope: Mapping[str, Any], passphrase: str) -> Dict[str, Any]:
    """Decrypt an AES-256-GCM encrypted session state envelope."""
    if not isinstance(passphrase, str) or not passphrase:
        raise ValueError('Encrypted session state requires a non-empty passphrase')
    if envelope.get('format') != ENCRYPTED_SESSION_FORMAT or not envelope.get('encrypted'):
        raise ValueError(f"Unsupported encrypted session format: {envelope.get('format')!r}")
    if envelope.get('kdf') != 'pbkdf2-sha256' or envelope.get('cipher') != 'aes-256-gcm':
        raise ValueError('Unsupported session encryption KDF or cipher')

    iterations = int(envelope.get('iterations') or 0)
    if iterations < 10_000 or iterations > 10_000_000:
        raise ValueError(f'Invalid PBKDF2 iteration count in encrypted session: {iterations}')

    try:
        salt = b64url_decode(str(envelope.get('salt') or ''))
        iv = b64url_decode(str(envelope.get('iv') or ''))
        ciphertext = b64url_decode(str(envelope.get('ciphertext') or ''))
    except Exception as exc:
        raise ValueError(f'Malformed base64url field in encrypted session envelope: {exc}') from exc

    if len(salt) < 16 or len(iv) != 12:
        raise ValueError('Invalid salt or IV length in encrypted session envelope')

    key = _derive_session_key(passphrase, salt, iterations)
    try:
        plaintext = _aes256_gcm_decrypt(key, iv, ciphertext, SESSION_ENC_AAD)
    except Exception as exc:
        raise ValueError('Session decryption failed: invalid passphrase or tampered ciphertext') from exc

    try:
        decoded = orjson.loads(plaintext)
    except Exception as exc:
        raise ValueError(f'Decrypted session payload is not valid JSON: {exc}') from exc
    if not isinstance(decoded, dict):
        raise ValueError('Decrypted session payload must be a JSON object')
    return decoded


def _context_pages_list(context: Any) -> List[Any]:
    pages_attr = getattr(context, 'pages', None)
    if pages_attr is None:
        return []
    pages = pages_attr() if callable(pages_attr) else pages_attr
    return list(pages or [])


def export_session(
    context: Any,
    *,
    passphrase: Optional[str] = None,
    path: Optional[Union[str, Path]] = None,
    include_session_storage: bool = True,
) -> Dict[str, Any]:
    """Export cookies and per-origin ``localStorage`` + ``sessionStorage`` from a
    sync Playwright ``BrowserContext`` (with optional AES-256-GCM encryption).
    """
    cookies: List[Dict[str, Any]] = []
    base_origins: List[Mapping[str, Any]] = []

    if hasattr(context, 'storage_state') and callable(context.storage_state):
        raw_state = context.storage_state() or {}
        cookies = list(raw_state.get('cookies') or [])
        base_origins = list(raw_state.get('origins') or [])
    elif hasattr(context, 'cookies') and callable(context.cookies):
        cookies = list(context.cookies() or [])

    page_snapshots: List[Optional[Mapping[str, Any]]] = []
    for page in _context_pages_list(context):
        evaluate = getattr(page, 'evaluate', None)
        if callable(evaluate):
            try:
                snap = evaluate(_PAGE_EXTRACT_STORAGE_JS)
                if isinstance(snap, Mapping):
                    page_snapshots.append(snap)
            except Exception:
                pass

    origins = _merge_origin_records(
        base_origins,
        page_snapshots,
        include_session_storage=include_session_storage,
    )
    payload: Dict[str, Any] = {
        'schema_version': SESSION_STATE_VERSION,
        'format': SESSION_STATE_FORMAT,
        'exported_at': _utc_now_iso(),
        'cookies': copy.deepcopy(cookies),
        'origins': origins,
    }
    output = encrypt_session_state(payload, passphrase) if passphrase is not None else payload
    if path is not None:
        _atomic_write_json(Path(path), output, private=True)
    return output


async def async_export_session(
    context: Any,
    *,
    passphrase: Optional[str] = None,
    path: Optional[Union[str, Path]] = None,
    include_session_storage: bool = True,
) -> Dict[str, Any]:
    """Async variant of :func:`export_session` for ``AsyncCrimson`` / ``AsyncNewContext``."""
    cookies: List[Dict[str, Any]] = []
    base_origins: List[Mapping[str, Any]] = []

    if hasattr(context, 'storage_state') and callable(context.storage_state):
        raw_state = await context.storage_state() or {}
        cookies = list(raw_state.get('cookies') or [])
        base_origins = list(raw_state.get('origins') or [])
    elif hasattr(context, 'cookies') and callable(context.cookies):
        cookies = list((await context.cookies()) or [])

    page_snapshots: List[Optional[Mapping[str, Any]]] = []
    for page in _context_pages_list(context):
        evaluate = getattr(page, 'evaluate', None)
        if callable(evaluate):
            try:
                snap = await evaluate(_PAGE_EXTRACT_STORAGE_JS)
                if isinstance(snap, Mapping):
                    page_snapshots.append(snap)
            except Exception:
                pass

    origins = _merge_origin_records(
        base_origins,
        page_snapshots,
        include_session_storage=include_session_storage,
    )
    payload: Dict[str, Any] = {
        'schema_version': SESSION_STATE_VERSION,
        'format': SESSION_STATE_FORMAT,
        'exported_at': _utc_now_iso(),
        'cookies': copy.deepcopy(cookies),
        'origins': origins,
    }
    output = (
        await asyncio.get_running_loop().run_in_executor(None, encrypt_session_state, payload, passphrase)
        if passphrase is not None
        else payload
    )
    if path is not None:
        await asyncio.get_running_loop().run_in_executor(
            None, lambda: _atomic_write_json(Path(path), output, private=True)
        )
    return output


def _resolve_session_payload(
    state: Union[Mapping[str, Any], str, bytes, Path],
    passphrase: Optional[str],
) -> Tuple[List[Dict[str, Any]], Dict[str, Dict[str, List[Dict[str, str]]]]]:
    raw_obj: Any
    if isinstance(state, Path):
        raw_obj = json.loads(state.read_text(encoding='utf-8'))
    elif isinstance(state, bytes):
        raw_obj = json.loads(state.decode('utf-8'))
    elif isinstance(state, str):
        stripped = state.strip()
        if stripped.startswith('{'):
            raw_obj = json.loads(stripped)
        elif Path(state).is_file():
            raw_obj = json.loads(Path(state).read_text(encoding='utf-8'))
        else:
            raise ValueError('Session state string is neither valid JSON nor an existing file path')
    elif isinstance(state, Mapping):
        raw_obj = dict(state)
    else:
        raise TypeError(f'state must be a mapping, JSON string/bytes, or Path, got {type(state).__name__}')

    if not isinstance(raw_obj, Mapping):
        raise ValueError('Session state must decode to a JSON object')

    if raw_obj.get('encrypted') or raw_obj.get('format') == ENCRYPTED_SESSION_FORMAT:
        if passphrase is None:
            raise ValueError('Session state is encrypted; pass passphrase= to decrypt it')
        unwrapped = decrypt_session_state(raw_obj, passphrase)
    else:
        fmt = raw_obj.get('format')
        if fmt is not None and fmt != SESSION_STATE_FORMAT:
            raise ValueError(f'Unsupported session state format {fmt!r}')
        unwrapped = dict(raw_obj)

    raw_cookies = unwrapped.get('cookies') or []
    if not isinstance(raw_cookies, list):
        raise ValueError("Session state 'cookies' must be a list")
    cookies = [dict(c) for c in raw_cookies if isinstance(c, Mapping)]

    raw_origins = unwrapped.get('origins') or []
    if not isinstance(raw_origins, list):
        raise ValueError("Session state 'origins' must be a list")

    origins_map: Dict[str, Dict[str, List[Dict[str, str]]]] = {}
    for rec in raw_origins:
        if not isinstance(rec, Mapping):
            continue
        origin = str(rec.get('origin') or '').strip()
        if not origin or origin == 'null':
            continue
        ls = _normalize_storage_items(rec.get('localStorage'))
        ss = _normalize_storage_items(rec.get('sessionStorage'))
        if ls or ss:
            origins_map[origin] = {'localStorage': ls, 'sessionStorage': ss}

    return cookies, origins_map


def import_session(
    context: Any,
    state: Union[Mapping[str, Any], str, bytes, Path],
    *,
    passphrase: Optional[str] = None,
) -> Dict[str, Any]:
    """Hydrate cookies and per-origin ``localStorage`` + ``sessionStorage`` onto
    any sync ``Crimson`` or ``NewContext`` ``BrowserContext``.

    Installs cookies via ``context.add_cookies()`` and registers per-origin web
    storage hydration via ``context.add_init_script()`` *after*
    ``Target.setBrowserContextIdentity`` so ``NewContext`` identities stay intact.
    """
    cookies, origins_map = _resolve_session_payload(state, passphrase)
    if cookies:
        context.add_cookies(cookies)

    init_script_installed = False
    if origins_map:
        script = build_storage_hydration_script(origins_map)
        context.add_init_script(script)
        init_script_installed = True
        for page in _context_pages_list(context):
            evaluate = getattr(page, 'evaluate', None)
            if callable(evaluate):
                try:
                    evaluate(f'() => {{ {script} }}')
                except Exception:
                    pass

    return {
        'cookies_imported': len(cookies),
        'origins_imported': len(origins_map),
        'init_script_installed': init_script_installed,
    }


async def async_import_session(
    context: Any,
    state: Union[Mapping[str, Any], str, bytes, Path],
    *,
    passphrase: Optional[str] = None,
) -> Dict[str, Any]:
    """Async variant of :func:`import_session` for ``AsyncCrimson`` / ``AsyncNewContext``."""
    cookies, origins_map = await asyncio.get_running_loop().run_in_executor(
        None, _resolve_session_payload, state, passphrase
    )
    if cookies:
        await context.add_cookies(cookies)

    init_script_installed = False
    if origins_map:
        script = build_storage_hydration_script(origins_map)
        await context.add_init_script(script)
        init_script_installed = True
        for page in _context_pages_list(context):
            evaluate = getattr(page, 'evaluate', None)
            if callable(evaluate):
                try:
                    await evaluate(f'() => {{ {script} }}')
                except Exception:
                    pass

    return {
        'cookies_imported': len(cookies),
        'origins_imported': len(origins_map),
        'init_script_installed': init_script_installed,
    }


# ---------------------------------------------------------------------------
# 3. Pre-Flight Proxy & 4G Health Inspector (preflight_proxy)
# ---------------------------------------------------------------------------


def recommend_network_profile(
    latency_ms: Union[int, float],
    *,
    mobile: bool = False,
    cold_tunnel: bool = True,
) -> NetworkProfileRecommendation:
    """Map measured proxy latency (ms) to a coherent ``network_profile`` preset.

    ``preflight_proxy()`` measures a cold proxy tunnel (TCP + proxy handshake +
    TLS + HTTP GET ~ 5 RTTs), so ``cold_tunnel=True`` estimates the warm
    single-hop RTT first. On desktop identities (``mobile=False``, Crimson's
    default), ``"3g"`` and ``"2g"`` are never auto-recommended because real
    desktop Chrome broadband/Wi-Fi sessions report ``effectiveType == "4g"``.
    """
    rtt_ms = float(latency_ms) * 0.20 if cold_tunnel else float(latency_ms)
    if rtt_ms < 30.0:
        return 'broadband'
    if rtt_ms < 70.0:
        return '5g'
    if not mobile:
        return '4g'
    if rtt_ms < 270.0:
        return '4g'
    if rtt_ms < 450.0:
        return '3g'
    return '2g'


_DEFAULT_SCHEME_PORTS: Dict[str, int] = {
    'http': 80,
    'https': 443,
    'socks5': 1080,
    'quic': 443,
}


def upgrade_proxy_scheme(proxy: ProxyInput, scheme: str = 'socks5') -> ProxyInput:
    """Return ``proxy`` rewritten to ``scheme`` (default ``"socks5"``) on the
    exact same ``host:port`` and credentials without double-decoding."""
    target_scheme = str(scheme or '').strip().lower()
    if target_scheme == 'socks5h':
        target_scheme = 'socks5'
    elif target_scheme == 'masque':
        target_scheme = 'quic'
    if target_scheme not in _DEFAULT_SCHEME_PORTS:
        raise ValueError(
            f"Unsupported target proxy scheme {scheme!r}; expected 'socks5', 'http', 'https', or 'quic'."
        )

    if isinstance(proxy, str):
        raw = proxy.strip()
        if not raw:
            raise ValueError('proxy must not be empty')
        with_scheme = raw if '://' in raw else f'http://{raw}'
        parsed = urlsplit(with_scheme)
        orig_scheme = parsed.scheme.lower()
        if orig_scheme == 'socks5h':
            orig_scheme = 'socks5'
        elif orig_scheme == 'masque':
            orig_scheme = 'quic'
        host = parsed.hostname or ''
        if not host:
            raise ValueError('Proxy URL is missing a hostname')
        if ':' in host and not host.startswith('['):
            host = f'[{host}]'
        port = parsed.port if parsed.port is not None else _DEFAULT_SCHEME_PORTS.get(orig_scheme, 80)
        raw_netloc = parsed.netloc
        userinfo = raw_netloc.rsplit('@', 1)[0] + '@' if '@' in raw_netloc else ''
        return f'{target_scheme}://{userinfo}{host}:{port}'

    if isinstance(proxy, Mapping):
        norm = normalize_proxy(dict(proxy))
        if not norm or not norm.get('server'):
            raise ValueError('Proxy mapping is missing server')
        server = str(norm['server']).strip()
        with_scheme = server if '://' in server else f'http://{server}'
        parsed = urlsplit(with_scheme)
        orig_scheme = parsed.scheme.lower()
        if orig_scheme == 'socks5h':
            orig_scheme = 'socks5'
        elif orig_scheme == 'masque':
            orig_scheme = 'quic'
        host = parsed.hostname or ''
        if not host:
            raise ValueError('Proxy server URL is missing a hostname')
        if ':' in host and not host.startswith('['):
            host = f'[{host}]'
        port = parsed.port if parsed.port is not None else _DEFAULT_SCHEME_PORTS.get(orig_scheme, 80)
        norm['server'] = f'{target_scheme}://{host}:{port}'
        return norm

    raise TypeError(f'proxy must be a URL string or mapping, got {type(proxy).__name__}')


def redact_proxy_url(proxy: Optional[ProxyInput]) -> str:
    """Format ``proxy`` as a safe URL string with credentials and WireGuard
    keys/configs replaced by ``[REDACTED]``."""
    if not proxy:
        return ''
    if isinstance(proxy, WireGuardTunnel):
        return proxy.redacted_proxy_url
    if is_anytls_proxy(proxy):
        if isinstance(proxy, AnyTlsConfig):
            host = f'[{proxy.server}]' if ':' in proxy.server else proxy.server
            return f'anytls://[REDACTED]@{host}:{proxy.port}'
        if isinstance(proxy, Mapping):
            raw_srv = str(proxy.get('server') or '').strip()
            if '://' in raw_srv:
                return redact_proxy_url(raw_srv)
            host = raw_srv.strip('[]')
            if ':' in host:
                host = f'[{host}]'
            port = f':{proxy["port"]}' if proxy.get('port') else ''
            return f'anytls://[REDACTED]@{host}{port}' if host else 'anytls://[REDACTED]'
        raw = str(proxy).strip()
        parsed = urlsplit(raw)
        host = parsed.hostname or ''
        if ':' in host and not host.startswith('['):
            host = f'[{host}]'
        port = f':{parsed.port}' if parsed.port is not None else ''
        return f'anytls://[REDACTED]@{host}{port}' if host else 'anytls://[REDACTED]'
    if isinstance(proxy, Path):
        return f'wg://{proxy.name}'
    if is_tunnel_proxy(proxy):
        if isinstance(proxy, str):
            raw = proxy.strip()
            scheme = raw.split('://', 1)[0].lower() if '://' in raw else 'wg'
            if '?config=' in raw.lower() or '&config=' in raw.lower() or '[interface]' in raw.lower():
                return f'{scheme}://[REDACTED]'
            if '://' in raw:
                rest = raw.split('://', 1)[1].split('?', 1)[0].split('#', 1)[0]
                return f'{scheme}://{Path(unquote(rest)).name or "[REDACTED]"}'
            return f'wg://{Path(raw).name}'
        if isinstance(proxy, Mapping):
            t_type = str(proxy.get('type') or 'wg').strip().lower()
            if proxy.get('config_path') or proxy.get('configPath'):
                name = Path(str(proxy.get('config_path') or proxy.get('configPath'))).name
                return f'{t_type}://{name}'
            if isinstance(proxy.get('server'), str):
                return redact_proxy_url(str(proxy['server']))
            return f'{t_type}://[REDACTED]'
        return 'wg://[REDACTED]'
    try:
        norm = normalize_proxy(proxy)
    except Exception:
        raw = str(proxy if isinstance(proxy, str) else proxy.get('server', ''))
        return re.sub(r'://[^/@\s]+@', '://[REDACTED]@', raw)
    if not norm:
        return ''
    server = str(norm.get('server') or '').strip()
    has_auth = bool(norm.get('username') or norm.get('password'))
    if not server:
        return ''
    if '://' not in server:
        server = f'http://{server}'
    parsed = urlsplit(server)
    host = parsed.hostname or ''
    if ':' in host and not host.startswith('['):
        host = f'[{host}]'
    port = f':{parsed.port}' if parsed.port is not None else ''
    auth_prefix = '[REDACTED]@' if has_auth else ''
    return f'{parsed.scheme.lower()}://{auth_prefix}{host}{port}'


@dataclass
class ProxyPreflightResult:
    """Structured pre-flight proxy diagnostic report."""

    ok: bool
    proxy: str
    scheme: str
    authenticated: bool
    latency_ms: Optional[float] = None
    exit_ip: Optional[str] = None
    ip_version: Optional[int] = None
    is_public_ip: bool = False
    non_public_leak: bool = False
    country: Optional[str] = None
    timezone: Optional[str] = None
    locale: Optional[str] = None
    expected_country: Optional[str] = None
    country_match: Optional[bool] = None
    geoip_available: bool = False
    network_profile: Optional[NetworkProfileRecommendation] = None
    estimated_rtt_ms: Optional[int] = None
    supports_socks5: Optional[bool] = None
    supports_udp: Optional[bool] = None
    supports_quic: Optional[bool] = None
    udp_rtt_ms: Optional[float] = None
    recommended_scheme: Optional[str] = None
    recommended_proxy: Optional[str] = None
    target_os: Optional[str] = None
    exit_tcp_os: Optional[ExitTcpOs] = None
    ja4t: Optional[str] = None
    ja4t_mismatch: Optional[bool] = None
    tcp_rtt_ms: Optional[float] = None
    tls_rtt_ms: Optional[float] = None
    rtt_ratio: Optional[float] = None
    server_proxy_suspected: Optional[bool] = None
    exit_ip_mismatch: Optional[bool] = None
    ip_reputation: Optional[Dict[str, Any]] = None
    stealth_score: Optional[int] = None
    stealth_grade: Optional[ProxyStealthGrade] = None
    recommendations: List[str] = field(default_factory=list)
    tunnel_backend: Optional[str] = None
    is_l3_tunnel: bool = False
    error_code: Optional[str] = None
    diagnosis: str = ''
    remediation: Optional[str] = None

    @property
    def recommended_network_profile(self) -> Optional[NetworkProfileRecommendation]:
        return self.network_profile

    def to_dict(self) -> Dict[str, Any]:
        return {
            'ok': self.ok,
            'proxy': self.proxy,
            'scheme': self.scheme,
            'authenticated': self.authenticated,
            'latency_ms': self.latency_ms,
            'estimated_rtt_ms': self.estimated_rtt_ms,
            'exit_ip': self.exit_ip,
            'ip_version': self.ip_version,
            'is_public_ip': self.is_public_ip,
            'non_public_leak': self.non_public_leak,
            'country': self.country,
            'timezone': self.timezone,
            'locale': self.locale,
            'expected_country': self.expected_country,
            'country_match': self.country_match,
            'geoip_available': self.geoip_available,
            'network_profile': self.network_profile,
            'recommended_network_profile': self.network_profile,
            'supports_socks5': self.supports_socks5,
            'supports_udp': self.supports_udp,
            'supports_quic': self.supports_quic,
            'udp_rtt_ms': self.udp_rtt_ms,
            'recommended_scheme': self.recommended_scheme,
            'recommended_proxy': self.recommended_proxy,
            'target_os': self.target_os,
            'exit_tcp_os': self.exit_tcp_os,
            'ja4t': self.ja4t,
            'ja4t_mismatch': self.ja4t_mismatch,
            'tcp_rtt_ms': self.tcp_rtt_ms,
            'tls_rtt_ms': self.tls_rtt_ms,
            'rtt_ratio': self.rtt_ratio,
            'server_proxy_suspected': self.server_proxy_suspected,
            'exit_ip_mismatch': self.exit_ip_mismatch,
            'ip_reputation': copy.deepcopy(self.ip_reputation) if self.ip_reputation is not None else None,
            'stealth_score': self.stealth_score,
            'stealth_grade': self.stealth_grade,
            'recommendations': list(self.recommendations),
            'tunnel_backend': self.tunnel_backend,
            'is_l3_tunnel': self.is_l3_tunnel,
            'error_code': self.error_code,
            'diagnosis': self.diagnosis,
            'remediation': self.remediation,
        }

    def __getitem__(self, key: str) -> Any:
        data = self.to_dict()
        if key not in data:
            raise KeyError(key)
        return data[key]

    def __contains__(self, key: object) -> bool:
        return isinstance(key, str) and key in self.to_dict()

    def get(self, key: str, default: Any = None) -> Any:
        return self.to_dict().get(key, default)

    def keys(self) -> Iterator[str]:
        return iter(self.to_dict().keys())

    def items(self) -> Iterator[Tuple[str, Any]]:
        return iter(self.to_dict().items())

    def values(self) -> Iterator[Any]:
        return iter(self.to_dict().values())


def _classify_proxy_exception(exc: BaseException, scheme: str, authenticated: bool) -> Tuple[str, str, str]:
    text = f'{type(exc).__name__}: {exc}'
    low = text.lower()

    if (
        '407' in low
        or 'proxy authentication' in low
        or 'rejected the credentials' in low
        or 'username/password authentication failure' in low
        or 'authentication failed' in low
        or 'no acceptable methods' in low
        or 'offered no usable authentication' in low
        or '0x02' in low and 'auth' in low
    ):
        return (
            'auth_failed',
            f'Proxy authentication failed ({scheme.upper()}).',
            (
                'Verify proxy username and password, check URL percent-encoding for special characters, '
                'and confirm your IP or account has active bandwidth on the proxy provider.'
                if authenticated
                else 'This proxy requires credentials; supply username and password in `proxy`.'
            ),
        )

    if (
        isinstance(exc, socket.gaierror)
        or 'name or service not known' in low
        or 'nodename nor servname' in low
        or 'getaddrinfo failed' in low
        or 'nameresolutionerror' in low
        or 'failed to resolve' in low
        or 'enotfound' in low
        or 'eai_again' in low
        or '0x04: host unreachable' in low
        or '(code 4)' in low
    ):
        return (
            'dns_failed',
            'DNS resolution failed while connecting to or resolving through the proxy.',
            'Verify the proxy hostname is spelled correctly and that outbound DNS / remote proxy DNS is working.',
        )

    if (
        isinstance(exc, (TimeoutError, socket.timeout, requests.exceptions.Timeout))
        or 'timed out' in low
        or 'etimedout' in low
    ):
        return (
            'timeout',
            'Proxy probe timed out before receiving an exit IP response.',
            'Check whether the proxy port is reachable, increase `timeout`, or rotate to a healthy exit node.',
        )

    return (
        'tunnel_failed',
        f'Proxy tunnel connection failed ({scheme.upper()}).',
        'Verify the proxy scheme (http vs socks5), host:port, firewall rules, and upstream exit availability.',
    )


_MAX_PROXY_PROBE_BYTES = 4096


def _probe_exit_ip_via_requests(
    proxy_url: str,
    timeout: float,
    urls: Sequence[str],
    scheme: str = 'http',
) -> str:
    last_exc: Optional[BaseException] = None
    proxies = {'http': proxy_url, 'https': proxy_url}
    for url in urls:
        try:
            with requests.get(
                url,
                proxies=proxies,
                timeout=timeout,
                stream=True,
                headers={'Connection': 'close', 'User-Agent': 'curl/8.5.0'},
            ) as resp:
                if resp.status_code == 407:
                    raise PermissionError('407 Proxy Authentication Required')
                resp.raise_for_status()
                chunks: List[bytes] = []
                total = 0
                for chunk in resp.iter_content(chunk_size=1024):
                    if not chunk:
                        continue
                    total += len(chunk)
                    if total > _MAX_PROXY_PROBE_BYTES:
                        raise ValueError('Proxy exit-IP probe response exceeded maximum size')
                    chunks.append(chunk)
                return b''.join(chunks).decode('utf-8', errors='replace').strip()
        except BaseException as exc:
            last_exc = exc
            code, _, _ = _classify_proxy_exception(exc, scheme, '@' in proxy_url)
            if code in ('auth_failed', 'dns_failed'):
                raise
    assert last_exc is not None
    raise last_exc


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError('Unexpected EOF during SOCKS5 probe')
        buf.extend(chunk)
    return bytes(buf)


def _encode_socks5_udp_datagram(target_host: str, target_port: int, payload: bytes) -> bytes:
    clean = target_host.strip('[]')
    try:
        ip_obj = ipaddress.ip_address(clean)
        if isinstance(ip_obj, ipaddress.IPv4Address):
            addr_hdr = b'\x00\x00\x00\x01' + ip_obj.packed
        else:
            addr_hdr = b'\x00\x00\x00\x04' + ip_obj.packed
    except ValueError:
        host_bytes = clean.encode('utf-8')
        addr_hdr = b'\x00\x00\x00\x03' + bytes([len(host_bytes)]) + host_bytes
    return addr_hdr + struct.pack('!H', int(target_port)) + payload


def _verify_socks5_udp_relay(
    relay_host: str,
    relay_port: int,
    family: socket.AddressFamily,
    udp_target: Tuple[str, int],
    timeout: float,
) -> Tuple[bool, Optional[float]]:
    """Send an RFC 5389 STUN Binding Request through an active SOCKS5 UDP relay
    and verify a non-fragmented SOCKS5 UDP datagram carrying STUN magic cookie
    ``0x2112A442`` and matching transaction ID comes back, returning
    ``(ok, udp_rtt_ms)``.
    """
    tx_id = secrets.token_bytes(12)
    stun_req = struct.pack('!HHI', 0x0001, 0, 0x2112A442) + tx_id
    pkt = _encode_socks5_udp_datagram(udp_target[0], udp_target[1], stun_req)
    udp_timeout = max(0.15, min(float(timeout), 1.5))
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as udp_sock:
            udp_sock.settimeout(udp_timeout)
            dest = (relay_host, relay_port, 0, 0) if family == socket.AF_INET6 else (relay_host, relay_port)
            t0 = time.perf_counter()
            udp_sock.sendto(pkt, dest)
            reply, _ = udp_sock.recvfrom(2048)
            udp_rtt_ms = max(0.1, round((time.perf_counter() - t0) * 1000.0, 2))
            if len(reply) < 24 or reply[2] != 0x00:
                return False, None
            atyp = reply[3]
            if atyp == 0x01:
                hdr_len = 10
            elif atyp == 0x04:
                hdr_len = 22
            elif atyp == 0x03 and len(reply) >= 5:
                hdr_len = 7 + reply[4]
            else:
                return False, None
            body = reply[hdr_len:]
            if len(body) < 20:
                return False, None
            msg_type, _msg_len, cookie = struct.unpack('!HHI', body[:8])
            if msg_type == 0x0101 and cookie == 0x2112A442 and body[8:20] == tx_id:
                return True, udp_rtt_ms
            return False, None
    except BaseException:
        return False, None


def _probe_socks5_udp_capability_full(
    host: str,
    port: int,
    username: Optional[str],
    password: Optional[str],
    timeout: float,
    *,
    udp_target: Optional[Tuple[str, int]] = None,
) -> Tuple[bool, bool, Optional[bool], Optional[float]]:
    """Probe SOCKS5, RFC 1928 ``UDP ASSOCIATE``, optional end-to-end UDP
    forwarding to ``udp_target`` (STUN/QUIC), and single-hop ``udp_rtt_ms``.
    """
    u_bytes = (username or '').encode('utf-8')
    p_bytes = (password or '').encode('utf-8')
    has_auth = bool(u_bytes or p_bytes)
    if has_auth and (not (1 <= len(u_bytes) <= 255) or len(p_bytes) > 255):
        return False, False, (False if udp_target is not None else None), None

    probe_timeout = max(0.2, min(float(timeout), 3.0))
    clean_host = host.strip('[]')
    try:
        with socket.create_connection((clean_host, int(port)), timeout=probe_timeout) as sock:
            sock.settimeout(min(probe_timeout, 0.6))
            sock.sendall(b'\x05\x02\x00\x02' if has_auth else b'\x05\x01\x00')
            ver, method = _recv_exact(sock, 2)
            sock.settimeout(probe_timeout)
            if ver != 0x05:
                return False, False, (False if udp_target is not None else None), None
            if method == 0x02 and has_auth:
                auth_req = bytes([0x01, len(u_bytes)]) + u_bytes + bytes([len(p_bytes)]) + p_bytes
                sock.sendall(auth_req)
                auth_ver, status = _recv_exact(sock, 2)
                if auth_ver != 0x01 or status != 0x00:
                    return False, False, (False if udp_target is not None else None), None
            elif method != 0x00:
                return False, False, (False if udp_target is not None else None), None

            is_v6 = sock.family == socket.AF_INET6
            udp_req = (
                b'\x05\x03\x00\x04' + (b'\x00' * 18)
                if is_v6
                else b'\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00'
            )
            try:
                sock.sendall(udp_req)
                head = _recv_exact(sock, 5)
            except (OSError, EOFError):
                return True, False, (False if udp_target is not None else None), None

            if head[0] != 0x05:
                return False, False, (False if udp_target is not None else None), None
            if head[1] != 0x00:
                return True, False, (False if udp_target is not None else None), None

            atyp = head[3]
            if atyp == 0x01:
                rest = _recv_exact(sock, 5)
                bnd_addr = str(ipaddress.IPv4Address(bytes([head[4]]) + rest[:3]))
            elif atyp == 0x04:
                rest = _recv_exact(sock, 17)
                bnd_addr = str(ipaddress.IPv6Address(bytes([head[4]]) + rest[:15]))
            elif atyp == 0x03:
                rest = _recv_exact(sock, 2 + head[4])
                bnd_addr = rest[: head[4]].decode('utf-8', errors='replace')
            else:
                return True, False, (False if udp_target is not None else None), None

            bnd_port = (rest[-2] << 8) | rest[-1]
            if bnd_port <= 0:
                return True, False, (False if udp_target is not None else None), None

            if udp_target is None:
                return True, True, None, None

            # RFC 1928: when BND.ADDR is 0.0.0.0 or ::, send UDP packets to the control socket's peer IP.
            relay_host = bnd_addr
            try:
                if ipaddress.ip_address(bnd_addr).is_unspecified:
                    relay_host = str(sock.getpeername()[0])
            except ValueError:
                pass

            quic_ok, udp_rtt_ms = _verify_socks5_udp_relay(relay_host, bnd_port, sock.family, udp_target, probe_timeout)
            return True, True, quic_ok, udp_rtt_ms
    except BaseException:
        return False, False, (False if udp_target is not None else None), None


def _probe_socks5_udp_capability_ext(
    host: str,
    port: int,
    username: Optional[str],
    password: Optional[str],
    timeout: float,
    *,
    udp_target: Optional[Tuple[str, int]] = None,
) -> Tuple[bool, bool, Optional[bool]]:
    """Probe whether ``host:port`` speaks SOCKS5, RFC 1928 ``UDP ASSOCIATE``,
    and optionally end-to-end UDP forwarding to ``udp_target`` (STUN/QUIC).
    """
    s5_ok, udp_ok, quic_ok, _ = _probe_socks5_udp_capability_full(
        host,
        port,
        username,
        password,
        timeout,
        udp_target=udp_target,
    )
    return s5_ok, udp_ok, quic_ok


def _probe_socks5_udp_capability(
    host: str,
    port: int,
    username: Optional[str],
    password: Optional[str],
    timeout: float,
) -> Tuple[bool, bool]:
    """Probe whether ``host:port`` speaks SOCKS5 (with RFC 1929 auth when
    credentials are supplied) and RFC 1928 ``UDP ASSOCIATE`` (for WebRTC UDP).

    Returns ``(supports_socks5, supports_udp)`` and never raises or logs secrets.
    """
    s5_ok, udp_ok, _ = _probe_socks5_udp_capability_ext(host, port, username, password, timeout)
    return s5_ok, udp_ok


_MAX_STEALTH_PROBE_BYTES = 131_072


def _normalize_target_os(target_os: Optional[str]) -> Optional[Literal['windows', 'macos', 'linux']]:
    if target_os is None:
        return None
    val = str(target_os).strip().lower()
    if not val:
        return None
    if val in ('win', 'windows'):
        return 'windows'
    if val in ('mac', 'macos', 'darwin'):
        return 'macos'
    if val in ('lin', 'linux'):
        return 'linux'
    raise ValueError(f"target_os must be 'windows', 'macos', or 'linux', got {target_os!r}")


def _parse_p0f_signature(p0f_raw: Any) -> Tuple[Optional[int], Optional[int], Optional[int], Optional[int], List[str]]:
    """Parse ``ttl``, ``mss``, ``window``, ``wscale``, and option tokens from a
    p0f v3 string such as ``4:50+?:0:1460:42340,13:mss,sok,ts,nop,ws:df,id+:0``.
    """
    if not isinstance(p0f_raw, str) or not p0f_raw.strip():
        return None, None, None, None, []
    parts = p0f_raw.strip().split(':')
    if len(parts) < 6:
        return None, None, None, None, []

    def _lead_int(token: str) -> Optional[int]:
        m = re.match(r'^(\d+)', token.strip())
        return int(m.group(1)) if m else None

    ttl = _lead_int(parts[1])
    mss = _lead_int(parts[3])
    win_parts = parts[4].split(',')
    window = int(win_parts[0]) if win_parts and win_parts[0].strip().isdigit() else None
    wscale = int(win_parts[1]) if len(win_parts) >= 2 and win_parts[1].strip().isdigit() else None
    opts = [tok.strip().lower() for tok in parts[5].split(',') if tok.strip()]
    return ttl, mss, window, wscale, opts


def infer_exit_tcp_os(telemetry: Optional[Mapping[str, Any]]) -> Tuple[ExitTcpOs, Optional[str]]:
    """Infer passive exit TCP stack OS (``'windows'``, ``'macos'``, ``'linux'``,
    or ``'unknown'``) and optional ``JA4T`` string from passive TCP/TLS telemetry.
    """
    if not isinstance(telemetry, Mapping):
        return 'unknown', None

    tcpip = telemetry.get('tcpip')
    tcpip_map: Mapping[str, Any] = tcpip if isinstance(tcpip, Mapping) else {}
    ip_block = tcpip_map.get('ip') if isinstance(tcpip_map.get('ip'), Mapping) else {}
    tcp_block = tcpip_map.get('tcp') if isinstance(tcpip_map.get('tcp'), Mapping) else {}
    # tls.peet.ws places the real SYN fingerprint in tcpip.tcp_syn (and tcpip.p0f),
    # while tcpip.tcp reflects the post-handshake ACK packet (e.g. scaled window=6).
    tcp_syn_block = tcpip_map.get('tcp_syn') if isinstance(tcpip_map.get('tcp_syn'), Mapping) else {}

    raw_ja4t = (
        telemetry.get('ja4t')
        or tcpip_map.get('ja4t')
        or tcp_syn_block.get('ja4t')
        or tcp_block.get('ja4t')
        or ((telemetry.get('tls') or {}).get('ja4t') if isinstance(telemetry.get('tls'), Mapping) else None)
    )
    ja4t_str = str(raw_ja4t).strip() if isinstance(raw_ja4t, str) and raw_ja4t.strip() else None

    for os_hint_key in ('os', 'os_guess', 'p0f_os', 'tcp_os', 'exit_tcp_os'):
        hint_raw = (
            tcpip_map.get(os_hint_key)
            or tcp_syn_block.get(os_hint_key)
            or tcp_block.get(os_hint_key)
            or telemetry.get(os_hint_key)
        )
        if isinstance(hint_raw, str) and hint_raw.strip():
            low_hint = hint_raw.strip().lower()
            if 'windows' in low_hint or low_hint == 'win':
                return 'windows', ja4t_str
            if 'mac' in low_hint or 'darwin' in low_hint or 'ios' in low_hint:
                return 'macos', ja4t_str
            if 'linux' in low_hint or 'android' in low_hint:
                return 'linux', ja4t_str

    def _int_or_none(v: Any) -> Optional[int]:
        if isinstance(v, bool) or v is None:
            return None
        try:
            return int(v)
        except (TypeError, ValueError):
            return None

    def _first_int(*values: Any) -> Optional[int]:
        for val in values:
            parsed = _int_or_none(val)
            if parsed is not None:
                return parsed
        return None

    p0f_ttl, p0f_mss, p0f_window, p0f_wscale, p0f_opts = _parse_p0f_signature(
        tcpip_map.get('p0f') or telemetry.get('p0f')
    )

    ttl = _first_int(
        tcp_syn_block.get('ttl'),
        ip_block.get('ttl'),
        tcp_block.get('ttl'),
        tcpip_map.get('ttl'),
        telemetry.get('ttl'),
        p0f_ttl,
    )
    window = _first_int(
        tcp_syn_block.get('window'),
        tcp_syn_block.get('window_size'),
        p0f_window,
        tcp_block.get('window'),
        tcp_block.get('window_size'),
        tcpip_map.get('window'),
        telemetry.get('window'),
    )
    mss = _first_int(
        tcp_syn_block.get('mss'),
        p0f_mss,
        tcp_block.get('mss'),
        tcpip_map.get('mss'),
        telemetry.get('mss'),
    )
    wscale = _first_int(
        tcp_syn_block.get('wscale'),
        tcp_syn_block.get('window_scale'),
        p0f_wscale,
        tcp_block.get('wscale'),
        tcp_block.get('window_scale'),
        tcpip_map.get('wscale'),
        telemetry.get('wscale'),
    )

    opt_tokens: List[str] = []
    raw_opts = (
        tcp_syn_block.get('options')
        or tcp_syn_block.get('option_order')
        or tcp_syn_block.get('options_order')
        or tcp_block.get('options')
        or tcp_block.get('options_order')
        or tcpip_map.get('options')
        or telemetry.get('tcp_options')
    )
    if isinstance(raw_opts, str):
        opt_tokens.extend(t for t in re.split(r'[,;\s_-]+', raw_opts.lower()) if t)
    elif isinstance(raw_opts, Sequence):
        for item in raw_opts:
            if isinstance(item, str):
                cleaned = item.strip().lower()
                if cleaned:
                    opt_tokens.append(cleaned)
            elif isinstance(item, int) and not isinstance(item, bool):
                opt_tokens.append(str(item))
            elif isinstance(item, Mapping):
                kind_v = item.get('kind') if item.get('kind') is not None else item.get('type') or item.get('name')
                if kind_v is not None:
                    opt_tokens.append(str(kind_v).strip().lower())
    if not opt_tokens and p0f_opts:
        opt_tokens.extend(p0f_opts)

    if ja4t_str:
        parts = ja4t_str.split('_')
        if len(parts) >= 4:
            if window is None:
                window = _int_or_none(parts[0])
            if not opt_tokens and parts[1]:
                opt_tokens.extend(p.strip().lower() for p in parts[1].split('-') if p.strip())
            if mss is None:
                mss = _int_or_none(parts[2])
            if wscale is None:
                wscale = _int_or_none(parts[3])

    explicit_ts: Any = None
    for src, key in (
        (tcp_syn_block, 'timestamps'),
        (tcp_syn_block, 'timestamp'),
        (telemetry, 'timestamp'),
        (telemetry, 'timestamps'),
        (tcp_block, 'timestamps'),
        (tcp_block, 'timestamp'),
    ):
        if key in src and isinstance(src.get(key), bool):
            explicit_ts = src.get(key)
            break

    if isinstance(explicit_ts, bool):
        has_ts: Optional[bool] = explicit_ts
    elif opt_tokens:
        has_ts = any(t in ('8', 'ts', 'timestamp', 'timestamps', 'tsopt') for t in opt_tokens)
    else:
        has_ts = None

    has_eol = any(t in ('0', 'eol', 'eool') for t in opt_tokens)

    # Initial TTL 65..128 is Windows TCP/IP stack (initial TTL 128 minus hops).
    if ttl is not None and 65 <= ttl <= 128:
        return 'windows', ja4t_str

    # Initial TTL <= 64 covers macOS/Darwin and Linux (both start at TTL 64).
    # macOS/XNU signature: window 65535 + wscale 6 (or EOL option kind 0 with wscale 5..6).
    is_macos_shape = (
        (window == 65535 and wscale in (5, 6))
        or (has_eol and wscale in (5, 6))
        or (mss in (1460, 1440, 1360) and wscale == 6 and window == 65535)
    )
    if ttl is not None and 1 <= ttl <= 64:
        if is_macos_shape:
            return 'macos', ja4t_str
        if has_ts is True:
            return 'linux', ja4t_str
        if has_ts is False and window in (64240, 65535, 8192) and wscale == 8:
            return 'windows', ja4t_str
        return 'unknown', ja4t_str

    # No TTL provided (e.g. JA4T-only telemetry): infer from window + options + wscale.
    if is_macos_shape:
        return 'macos', ja4t_str
    if has_ts is False and wscale == 8 and (window in (64240, 65535, 8192) or mss in (1460, 1440, 1400, 1360)):
        return 'windows', ja4t_str
    if has_ts is True and wscale is not None and 7 <= wscale <= 14 and window != 65535:
        return 'linux', ja4t_str

    return 'unknown', ja4t_str


def _merge_bool_flag(current: Optional[bool], incoming: Optional[bool]) -> Optional[bool]:
    if incoming is True:
        return True
    if incoming is False and current is None:
        return False
    return current


_PROXY_PORTS = frozenset(
    {1080, 1081, 3128, 3129, 4145, 4153, 5678, 8080, 8081, 8118, 8888, 9050, 9999, 10080}
)

_PTR_HOSTING_RE = re.compile(
    r'(?:^|[.\-_])(?:vps|vds|cloud|server|srv|host|hosting|datacenter|datacentre|dc|coloc|dedi|dedicated|'
    r'proxy|vpn|tor|exit|relay|ec2|amazonaws|compute|googleusercontent|azure|digitalocean|linode|vultr|'
    r'hetzner|ovh|contabo|choopa|leaseweb|m247|worldstream|clouvider|hilco|ipxo|bart)(?:$|[.\-_0-9])',
    re.IGNORECASE,
)

_PTR_MOBILE_RE = re.compile(
    r'(?:^|[.\-_])(?:mobile|cell|cellular|lte|4g|5g|wireless|umts|gprs|wap|tmobile|t-mobile|vzw|'
    r'verizonwireless|attmobile)(?:$|[.\-_0-9])',
    re.IGNORECASE,
)

_PTR_RESIDENTIAL_RE = re.compile(
    r'(?:^|[.\-_])(?:pool|dyn|dynamic|dhcp|home|res|resid|residential|cable|fiber|fibre|ftth|fttx|'
    r'dsl|adsl|vdsl|xdsl|broadband|bb|cpe|sub|hsd1|comcast|xfinity|spectrum|charter|cox|verizon|fios|'
    r'att|sbcglobal|bellsouth|centurylink|optimum|rcn|astound|frontier|windstream|mediacom|'
    r'btcentralplus|virginm|sky|t-online|vodafone|orange|freebox|sfr|telus|rogers|shaw|bell)(?:$|[.\-_0-9])',
    re.IGNORECASE,
)

_BROKER_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ('hilco', re.compile(r'\bhilco\b', re.IGNORECASE)),
    ('ipv4.global', re.compile(r'ipv4\.global', re.IGNORECASE)),
    ('ipxo', re.compile(r'\bipxo\b', re.IGNORECASE)),
    ('heficed', re.compile(r'\bheficed\b', re.IGNORECASE)),
    ('larus', re.compile(r'\blarus\b', re.IGNORECASE)),
    ('alpha strike', re.compile(r'alpha\s*strike', re.IGNORECASE)),
    ('cogent', re.compile(r'\bcogent\b', re.IGNORECASE)),
    ('m247', re.compile(r'\bm247\b', re.IGNORECASE)),
    ('worldstream', re.compile(r'\bworldstream\b', re.IGNORECASE)),
    ('clouvider', re.compile(r'\bclouvider\b', re.IGNORECASE)),
    ('datacamp', re.compile(r'\bdatacamp\b', re.IGNORECASE)),
    ('choopa', re.compile(r'\bchoopa\b', re.IGNORECASE)),
    ('vultr', re.compile(r'\bvultr\b', re.IGNORECASE)),
    ('hetzner', re.compile(r'\bhetzner\b', re.IGNORECASE)),
    ('ovh', re.compile(r'\bovh\b', re.IGNORECASE)),
    ('contabo', re.compile(r'\bcontabo\b', re.IGNORECASE)),
    ('leaseweb', re.compile(r'\bleaseweb\b', re.IGNORECASE)),
    ('psychz', re.compile(r'\bpsychz\b', re.IGNORECASE)),
    ('frantech', re.compile(r'\bfrantech\b', re.IGNORECASE)),
    ('buyvm', re.compile(r'\bbuyvm\b', re.IGNORECASE)),
    ('netactuate', re.compile(r'\bnetactuate\b', re.IGNORECASE)),
    ('bart_proxy', re.compile(r'bart[_\-\s]*proxy', re.IGNORECASE)),
    ('lse-lease', re.compile(r'(?:^|[\s,;:/])lse-\d+\b', re.IGNORECASE)),
    ('ip broker', re.compile(r'\bip\s+broker\b', re.IGNORECASE)),
    ('ip lease', re.compile(r'\bip\s+lease\b', re.IGNORECASE)),
)

_HOSTING_TRANSIT_CUE_RE = re.compile(
    r'\b(?:hosting|datacenter|datacentre|cloud|vps|colocation|transit|backbone|carrier|lir|broker|lease)\b',
    re.IGNORECASE,
)

_ORG_STOPWORDS = frozenset(
    {
        'inc', 'llc', 'ltd', 'corp', 'corporation', 'company', 'co', 'plc', 'gmbh',
        'sa', 'ag', 'nv', 'bv', 'lp', 'llp', 'services', 'service', 'communications',
        'communication', 'telecom', 'telecommunications', 'networks', 'network',
        'internet', 'broadband', 'holding', 'holdings', 'group', 'international',
        'global', 'technologies', 'technology', 'tech', 'the', 'and', 'of', 'us',
        'usa', 'uk', 'eu', 'net', 'com',
    }
)

_DBA_GROUP_TOKENS: Tuple[Tuple[str, Tuple[str, ...]], ...] = (
    ('comcast', ('comcast', 'xfinity')),
    ('charter', ('charter', 'spectrum', 'twc', 'timewarner', 'brighthouse')),
    ('att', ('att', 'sbc', 'sbcglobal', 'bellsouth', 'cingular')),
    ('verizon', ('verizon', 'mci', 'uunet', 'fios')),
    ('astound', ('rcn', 'astound', 'grande', 'wave')),
    ('tmobile', ('tmobile', 'sprint', 'metropcs')),
    ('vodafone', ('vodafone', 'kabeldeutschland', 'unitymedia')),
    ('telekom', ('telekom', 'dtag', 'tonline')),
    ('orange', ('orange', 'wanadoo')),
    ('bt', ('bt', 'british', 'ee')),
    ('algerie_telecom', ('algerietelecom', 'telecomalgeria', 'djaweb', 'algerie')),
)

_HARD_SPUR_RISKS = frozenset(
    {
        'CALLBACK_PROXY',
        'RESIDENTIAL_PROXY',
        'MOBILE_PROXY',
        'BOTNET',
        'MALWARE_INFRASTRUCTURE',
        'ANONYMIZED_TRAFFIC',
        'TUNNEL',
    }
)

_IP_INTEL_CACHE_TTL_S = 300.0
_PREFIX_INTEL_CACHE_TTL_S = 900.0
_INTEL_CACHE_LOCK = threading.Lock()
_IP_INTEL_CACHE: Dict[str, Tuple[float, Dict[str, Any]]] = {}
_PREFIX_INTEL_CACHE: Dict[str, Tuple[float, Dict[str, Any]]] = {}

_ORDERED_INTEL_SOURCES: Tuple[str, ...] = (
    'ipapi.is',
    'spur.us',
    'synthient',
    'ip2proxy',
    'ip-api.com',
    'ipinfo.io',
    'proxycheck.io',
    'shodan',
    'ripe',
    'rdap',
)

_GRADE_RANK: Dict[str, int] = {'A+': 4, 'A': 3, 'B': 2, 'C': 1, 'F': 0}


def clear_ip_reputation_cache() -> None:
    """Clear in-memory IP and /24 prefix intelligence TTL caches (useful for tests)."""
    with _INTEL_CACHE_LOCK:
        _IP_INTEL_CACHE.clear()
        _PREFIX_INTEL_CACHE.clear()


def _ip_prefix_cache_key(ip: str) -> str:
    addr = ipaddress.ip_address(ip)
    if isinstance(addr, ipaddress.IPv4Address):
        return str(ipaddress.ip_network(f'{ip}/24', strict=False))
    return str(ipaddress.ip_network(f'{ip}/48', strict=False))


def _classify_ptr(ptr: Optional[str]) -> str:
    clean = str(ptr or '').strip().rstrip('.')
    if not clean:
        return 'missing'
    if _PTR_HOSTING_RE.search(clean):
        return 'hosting_or_proxy'
    if _PTR_MOBILE_RE.search(clean):
        return 'mobile'
    if _PTR_RESIDENTIAL_RE.search(clean):
        return 'residential'
    return 'generic'


def _detect_leased_broker(candidates: Sequence[Optional[str]]) -> Tuple[bool, Optional[str]]:
    for text in candidates:
        if not text:
            continue
        for label, pat in _BROKER_PATTERNS:
            if pat.search(text):
                return True, label
    return False, None


def _normalized_org_tokens(text: Optional[str]) -> set[str]:
    if not text:
        return set()
    low = text.lower().replace('t-mobile', 'tmobile').replace('t-online', 'tonline').replace('at&t', 'att')
    low = re.sub(r'\bas\d+\b', ' ', low)
    low = re.sub(r'[^a-z0-9]+', ' ', low)
    raw_tokens = [tok for tok in low.split() if len(tok) >= 2 and tok not in _ORG_STOPWORDS]
    out: set[str] = set()
    for tok in raw_tokens:
        mapped = tok
        for group_id, aliases in _DBA_GROUP_TOKENS:
            if tok in aliases:
                mapped = group_id
                break
        out.add(mapped)
    joined = ''.join(raw_tokens)
    for group_id, aliases in _DBA_GROUP_TOKENS:
        if any(a in joined for a in aliases if len(a) >= 5):
            out.add(group_id)
    return out


def _detect_org_asn_mismatch(
    *,
    rdap_org: Optional[str],
    asn_holder: Optional[str],
    leased_broker_match: bool,
    asn_type: Optional[str],
    company_type: Optional[str],
    rdap_country: Optional[str],
    ip_country: Optional[str],
    extra_cue_text: str,
) -> bool:
    rdap_tokens = _normalized_org_tokens(rdap_org)
    holder_tokens = _normalized_org_tokens(asn_holder)
    if not rdap_tokens or not holder_tokens:
        return False
    if rdap_tokens & holder_tokens:
        return False
    has_cue = (
        leased_broker_match
        or (asn_type or '').lower() == 'hosting'
        or (company_type or '').lower() == 'hosting'
        or bool(_HOSTING_TRANSIT_CUE_RE.search(extra_cue_text))
        or (
            bool(rdap_country)
            and bool(ip_country)
            and rdap_country.strip().upper() != ip_country.strip().upper()
        )
    )
    return has_cue


def _is_delisted_within_30d(delisted_at: Optional[str]) -> bool:
    if not delisted_at:
        return False
    txt = str(delisted_at).strip()
    if not txt:
        return False
    try:
        iso = txt.replace('Z', '+00:00')
        dt = datetime.fromisoformat(iso)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        age_s = (datetime.now(timezone.utc) - dt).total_seconds()
        return 0 <= age_s <= 30 * 86400
    except ValueError:
        return False


def _extract_rdap_info(data: Mapping[str, Any]) -> Dict[str, Any]:
    handles: List[str] = []
    orgs: List[str] = []
    remarks: List[str] = []

    top_name = data.get('name')
    if isinstance(top_name, str) and top_name.strip():
        handles.append(top_name.strip())
    top_handle = data.get('handle')
    if isinstance(top_handle, str) and top_handle.strip():
        handles.append(top_handle.strip())
    country_val = data.get('country')
    rdap_country = str(country_val).strip().upper() if isinstance(country_val, str) and country_val.strip() else None

    for rem in data.get('remarks') or []:
        if isinstance(rem, Mapping):
            title = rem.get('title')
            if isinstance(title, str) and title.strip():
                remarks.append(title.strip())
            for desc in rem.get('description') or []:
                if isinstance(desc, str) and desc.strip():
                    remarks.append(desc.strip())

    def _walk_entities(entities: Any) -> None:
        if not isinstance(entities, Sequence) or isinstance(entities, (str, bytes)):
            return
        for ent in entities:
            if not isinstance(ent, Mapping):
                continue
            eh = ent.get('handle')
            if isinstance(eh, str) and eh.strip():
                handles.append(eh.strip())
            vcard = ent.get('vcardArray')
            if isinstance(vcard, Sequence) and len(vcard) >= 2 and isinstance(vcard[1], Sequence):
                for prop in vcard[1]:
                    if isinstance(prop, Sequence) and len(prop) >= 4 and str(prop[0]).lower() == 'fn':
                        fn_val = prop[3]
                        if isinstance(fn_val, str) and fn_val.strip():
                            orgs.append(fn_val.strip())
            _walk_entities(ent.get('entities'))

    _walk_entities(data.get('entities'))

    rdap_org = orgs[0] if orgs else (str(top_name).strip() if isinstance(top_name, str) and top_name.strip() else None)
    return {
        'rdap_org': rdap_org,
        'rdap_country': rdap_country,
        'rdap_handles': handles,
        'rdap_remarks': remarks,
    }


def _extract_telemetry_exit_ip(telemetry: Mapping[str, Any]) -> Optional[str]:
    for key in ('ip', 'exit_ip', 'client_ip', 'ip_address'):
        val = telemetry.get(key)
        if isinstance(val, str):
            cand = val.strip()
            if valid_ipv4(cand) or valid_ipv6(cand):
                return cand
    tcpip = telemetry.get('tcpip')
    if isinstance(tcpip, Mapping):
        ip_blk = tcpip.get('ip')
        if isinstance(ip_blk, Mapping):
            for key in ('src', 'ip', 'addr'):
                val = ip_blk.get(key)
                if isinstance(val, str):
                    cand = val.strip()
                    if valid_ipv4(cand) or valid_ipv6(cand):
                        return cand
    return None


def _normalize_str_list(raw_val: Any, *, upper: bool = False, lower: bool = False) -> List[str]:
    if not isinstance(raw_val, Sequence) or isinstance(raw_val, (str, bytes)):
        return []
    out: set[str] = set()
    for item in raw_val:
        if isinstance(item, str):
            s = item.strip()
            if not s:
                continue
            if upper:
                s = s.upper()
            elif lower:
                s = s.lower()
            out.add(s)
    return sorted(out)


def _normalize_ip_reputation(ip: str, raw: Mapping[str, Any]) -> Dict[str, Any]:
    """Normalize an IP intelligence dict into a consistent schema with active ``flags``."""
    def _opt_bool(*keys: str) -> Optional[bool]:
        for k in keys:
            val = raw.get(k)
            if isinstance(val, bool):
                return val
        return None

    def _opt_str(*keys: str) -> Optional[str]:
        for k in keys:
            val = raw.get(k)
            if isinstance(val, str) and val.strip():
                return val.strip()
        return None

    def _opt_int(*keys: str) -> Optional[int]:
        for k in keys:
            val = raw.get(k)
            if isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(float(val)):
                return max(0, int(round(float(val))))
        return None

    is_proxy = _opt_bool('is_proxy', 'isProxy')
    is_vpn = _opt_bool('is_vpn', 'isVpn')
    is_relay = _opt_bool('is_relay', 'isRelay')
    is_datacenter = _opt_bool('is_datacenter', 'isDatacenter', 'hosting')
    is_tor = _opt_bool('is_tor', 'isTor')
    is_abuser = _opt_bool('is_abuser', 'isAbuser')
    is_mobile = _opt_bool('is_mobile', 'isMobile', 'mobile')
    is_anycast = _opt_bool('is_anycast', 'isAnycast')
    is_satellite = _opt_bool('is_satellite', 'isSatellite')
    is_anonymous = _opt_bool('is_anonymous', 'isAnonymous')
    is_compromised = _opt_bool('is_compromised', 'isCompromised')
    is_scraper = _opt_bool('is_scraper', 'isScraper')
    asn_type = _opt_str('asn_type', 'asnType')
    company_type = _opt_str('company_type', 'companyType')
    org = _opt_str('org')
    isp = _opt_str('isp')
    ptr = _opt_str('ptr', 'hostname', 'reverse')
    asn_raw = _opt_str('asn')
    asn = None
    if asn_raw:
        asn_m = re.search(r'(\d+)', asn_raw)
        asn = f'AS{asn_m.group(1)}' if asn_m else asn_raw.upper()
    prefix = _opt_str('prefix')
    as_holder = _opt_str('as_holder', 'asHolder')
    rdap_org = _opt_str('rdap_org', 'rdapOrg')
    delisted_at = _opt_str('delisted_at', 'delistedAt')
    privacy_service = _opt_str('privacy_service', 'privacyService')
    subnet_devices = _opt_int('subnet_devices', 'subnetDevices')
    addr_devices = _opt_int('addr_devices', 'addrDevices')

    raw_conc = raw.get('concentration_density') if 'concentration_density' in raw else raw.get('concentrationDensity')
    concentration_density: Optional[float] = None
    if isinstance(raw_conc, (int, float)) and not isinstance(raw_conc, bool) and math.isfinite(float(raw_conc)):
        concentration_density = round(max(0.0, min(1.0, float(raw_conc))), 4)

    raw_risk = raw.get('risk_score') if 'risk_score' in raw else raw.get('riskScore')
    risk_score: Optional[int] = None
    if isinstance(raw_risk, (int, float)) and not isinstance(raw_risk, bool) and math.isfinite(float(raw_risk)):
        risk_score = max(0, min(100, int(round(float(raw_risk)))))

    raw_sources = raw.get('sources')
    sources = (
        [str(s) for s in raw_sources if isinstance(s, str) and s]
        if isinstance(raw_sources, Sequence) and not isinstance(raw_sources, (str, bytes))
        else []
    )

    keyed_tier = any(s in ('spur.us', 'synthient', 'ipapi.is') for s in sources)
    raw_intel_status = _opt_str('intel_status', 'intelStatus')
    if raw_intel_status in ('ok', 'partial', 'unavailable'):
        intel_status = raw_intel_status
    elif len(sources) >= 2 or keyed_tier:
        intel_status = 'ok'
    elif len(sources) == 1:
        intel_status = 'partial'
    else:
        intel_status = 'unavailable'

    delisted_within_30d = bool(raw.get('delisted_within_30d')) if isinstance(raw.get('delisted_within_30d'), bool) else _is_delisted_within_30d(delisted_at)

    raw_ptr_class = _opt_str('ptr_class', 'ptrClass')
    if raw_ptr_class in ('residential', 'mobile', 'hosting_or_proxy', 'generic', 'missing'):
        ptr_class = raw_ptr_class
    else:
        ptr_class = _classify_ptr(ptr)

    raw_rpki = (_opt_str('rpki_status', 'rpkiStatus') or 'unknown').lower()
    rpki_status = raw_rpki if raw_rpki in ('valid', 'invalid', 'unknown') else 'unknown'

    open_proxy_ports_raw = raw.get('open_proxy_ports') if 'open_proxy_ports' in raw else raw.get('openProxyPorts')
    open_proxy_ports: List[int] = []
    if isinstance(open_proxy_ports_raw, Sequence) and not isinstance(open_proxy_ports_raw, (str, bytes)):
        open_proxy_ports = sorted({int(p) for p in open_proxy_ports_raw if isinstance(p, int) and not isinstance(p, bool)})

    shodan_tags = _normalize_str_list(raw.get('shodan_tags') if 'shodan_tags' in raw else raw.get('shodanTags'), lower=True)
    spur_risks = _normalize_str_list(raw.get('spur_risks') if 'spur_risks' in raw else raw.get('spurRisks'), upper=True)
    client_proxies = _normalize_str_list(raw.get('client_proxies') if 'client_proxies' in raw else raw.get('clientProxies'), upper=True)

    raw_ccs = raw.get('country_codes') if 'country_codes' in raw else raw.get('countryCodes')
    country_codes: Dict[str, str] = {}
    if isinstance(raw_ccs, Mapping):
        for k, v in raw_ccs.items():
            if isinstance(k, str) and isinstance(v, str) and len(v.strip()) == 2:
                country_codes[k] = v.strip().upper()
    geo_mismatch = (
        bool(raw.get('geo_mismatch'))
        if isinstance(raw.get('geo_mismatch'), bool)
        else len(set(country_codes.values())) >= 2
    )

    rdap_handles = _normalize_str_list(raw.get('rdap_handles'))
    rdap_remarks = _normalize_str_list(raw.get('rdap_remarks'))
    operator_name = _opt_str('operator_name', 'operatorName')

    broker_candidates: List[Optional[str]] = [
        org,
        isp,
        as_holder,
        rdap_org,
        operator_name,
        privacy_service,
        ptr,
        *rdap_handles,
        *rdap_remarks,
        *spur_risks,
        *client_proxies,
    ]
    detected_broker, detected_broker_name = _detect_leased_broker(broker_candidates)
    if isinstance(raw.get('leased_broker_match'), bool):
        leased_broker_match = raw['leased_broker_match'] or detected_broker
    else:
        leased_broker_match = detected_broker
    broker_name = _opt_str('broker_name', 'brokerName') or detected_broker_name

    ip_country = country_codes.get('ip-api.com') or country_codes.get('ipinfo.io') or country_codes.get('proxycheck.io') or country_codes.get('ipapi.is')
    rdap_country = country_codes.get('rdap')
    extra_cue = ' '.join(x for x in [org, isp, as_holder, rdap_org, *rdap_handles, *rdap_remarks] if x)
    if isinstance(raw.get('org_asn_mismatch'), bool):
        org_asn_mismatch = raw['org_asn_mismatch']
    else:
        org_asn_mismatch = _detect_org_asn_mismatch(
            rdap_org=rdap_org,
            asn_holder=as_holder or isp or org,
            leased_broker_match=leased_broker_match,
            asn_type=asn_type,
            company_type=company_type,
            rdap_country=rdap_country,
            ip_country=ip_country,
            extra_cue_text=extra_cue,
        )

    flags: List[str] = []
    if is_tor is True:
        flags.append('tor')
    if is_compromised is True:
        flags.append('compromised')
    if is_abuser is True:
        flags.append('abuser')
    if is_proxy is True:
        flags.append('proxy')
    if is_relay is True:
        flags.append('relay')
    if is_vpn is True:
        flags.append('vpn')
    if is_datacenter is True:
        flags.append('datacenter')
    if (asn_type or '').lower() == 'hosting' or (company_type or '').lower() == 'hosting':
        flags.append('hosting_asn')
    if leased_broker_match:
        flags.append('leased_broker')
    if org_asn_mismatch:
        flags.append('org_asn_mismatch')
    if ptr_class == 'hosting_or_proxy':
        flags.append('hosting_ptr')
    if rpki_status == 'invalid':
        flags.append('rpki_invalid')
    if open_proxy_ports:
        flags.append('open_proxy_ports')
    if geo_mismatch:
        flags.append('geo_mismatch')
    if 'CALLBACK_PROXY' in spur_risks:
        flags.append('callback_proxy')
    if 'RESIDENTIAL_PROXY' in spur_risks:
        flags.append('residential_proxy')
    if 'MOBILE_PROXY' in spur_risks:
        flags.append('mobile_proxy')
    if 'BOTNET' in spur_risks:
        flags.append('botnet')
    if client_proxies:
        flags.append('client_proxy_sdk')
    if risk_score is not None and risk_score >= 67:
        flags.append('high_risk')
    elif risk_score is not None and risk_score >= 33:
        flags.append('elevated_risk')

    return {
        'ip': str(raw.get('ip') or ip),
        'sources': sources,
        'intel_status': intel_status,
        'is_proxy': is_proxy,
        'is_relay': is_relay,
        'is_vpn': is_vpn,
        'is_datacenter': is_datacenter,
        'is_tor': is_tor,
        'is_abuser': is_abuser,
        'is_mobile': is_mobile,
        'is_anycast': is_anycast,
        'is_satellite': is_satellite,
        'is_anonymous': is_anonymous,
        'is_compromised': is_compromised,
        'is_scraper': is_scraper,
        'asn_type': asn_type.lower() if asn_type else None,
        'company_type': company_type.lower() if company_type else None,
        'org': org,
        'isp': isp,
        'risk_score': risk_score,
        'delisted_at': delisted_at,
        'delisted_within_30d': delisted_within_30d,
        'subnet_devices': subnet_devices,
        'addr_devices': addr_devices,
        'ptr': ptr,
        'ptr_class': ptr_class,
        'asn': asn,
        'prefix': prefix,
        'as_holder': as_holder,
        'rdap_org': rdap_org,
        'leased_broker_match': leased_broker_match,
        'broker_name': broker_name,
        'org_asn_mismatch': org_asn_mismatch,
        'rpki_status': rpki_status,
        'open_proxy_ports': open_proxy_ports,
        'shodan_tags': shodan_tags,
        'country_codes': country_codes,
        'geo_mismatch': geo_mismatch,
        'spur_risks': spur_risks,
        'client_proxies': client_proxies,
        'concentration_density': concentration_density,
        'privacy_service': privacy_service,
        'flags': flags,
    }


_DOC_NETWORKS = (
    ipaddress.ip_network('192.0.2.0/24'),
    ipaddress.ip_network('198.51.100.0/24'),
    ipaddress.ip_network('203.0.113.0/24'),
    ipaddress.ip_network('2001:db8::/32'),
)

_BROWSER_INTEL_UA = (
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) '
    'AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36'
)


def _is_doc_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(str(ip).strip())
        return addr.is_reserved or any(addr in net for net in _DOC_NETWORKS)
    except ValueError:
        return True


def _is_loopback_url(url: Optional[str]) -> bool:
    if not url:
        return False
    try:
        host = (urlsplit(url).hostname or '').strip('[]').lower()
        if not host:
            return False
        if host == 'localhost':
            return True
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _apply_synthient_category_flags(out: Dict[str, Any], tags: Sequence[str]) -> None:
    tag_set = set(tags)
    if tag_set & {
        'RESIDENTIAL_PROXY',
        'MOBILE_PROXY',
        'CALLBACK_PROXY',
        'PUBLIC_PROXY',
        'DATACENTER_PROXY',
        'BLOCKCHAIN_PROXY',
    }:
        out['is_proxy'] = True
    if 'DATACENTER_PROXY' in tag_set:
        out['is_datacenter'] = True
    if tag_set & {'FREE_VPN', 'COMMERCIAL_VPN', 'ENTERPRISE_VPN'}:
        out['is_vpn'] = True
    if 'TOR_NODE' in tag_set:
        out['is_tor'] = True
    if 'PRIVATE_RELAY' in tag_set:
        out['is_relay'] = True
    if 'BOTNET' in tag_set:
        out['is_compromised'] = True


def probe_ip_reputation(
    ip: str,
    *,
    timeout: float = 5.0,
    ipapi_is_key: Optional[str] = None,
    spur_token: Optional[str] = None,
    ipinfo_token: Optional[str] = None,
    synthient_key: Optional[str] = None,
    ip2proxy_key: Optional[str] = None,
    use_cache: bool = True,
) -> Dict[str, Any]:
    """Query public IP intelligence providers concurrently over HTTPS for ``ip``
    (never sending proxy credentials or cleartext HTTP requests, and never
    scraping ``spur.us/context/<ip>``) and return normalized proxy, callback-mesh,
    leased-broker, rDNS/PTR, RPKI, RDAP, and open-port signals.
    """
    clean_ip = str(ip or '').strip()
    if not (valid_ipv4(clean_ip) or valid_ipv6(clean_ip)) or is_non_public_ip(clean_ip):
        return _normalize_ip_reputation(clean_ip, {})

    eff_timeout = max(1.0, min(float(timeout), 5.0))
    eff_ipapi_key = (
        ipapi_is_key.strip()
        if isinstance(ipapi_is_key, str)
        else os.environ.get('CRIMSON_IPAPI_IS_KEY', '').strip()
    )
    eff_spur_token = (
        spur_token.strip()
        if isinstance(spur_token, str)
        else os.environ.get('CRIMSON_SPUR_TOKEN', '').strip()
    )
    eff_ipinfo_token = (
        ipinfo_token.strip()
        if isinstance(ipinfo_token, str)
        else os.environ.get('CRIMSON_IPINFO_TOKEN', '').strip()
    )
    eff_synthient_key = (
        synthient_key.strip()
        if isinstance(synthient_key, str)
        else os.environ.get('CRIMSON_SYNTHIENT_KEY', '').strip()
    )
    eff_ip2proxy_key = (
        ip2proxy_key.strip()
        if isinstance(ip2proxy_key, str)
        else os.environ.get('CRIMSON_IP2PROXY_KEY', '').strip()
    )
    key_digest = hashlib.sha256(
        f'{eff_ipapi_key}|{eff_spur_token}|{eff_ipinfo_token}|{eff_synthient_key}|{eff_ip2proxy_key}'.encode('utf-8')
    ).hexdigest()[:16]
    cache_key = f'{clean_ip}|{key_digest}'
    prefix_key = _ip_prefix_cache_key(clean_ip)
    now = time.monotonic()

    if use_cache:
        with _INTEL_CACHE_LOCK:
            cached = _IP_INTEL_CACHE.get(cache_key)
            if cached and (now - cached[0]) < _IP_INTEL_CACHE_TTL_S:
                return copy.deepcopy(cached[1])

    hdrs = {'User-Agent': _BROWSER_INTEL_UA, 'Accept': 'application/json'}

    def _fetch_ipapi() -> Tuple[str, Dict[str, Any]]:
        if not eff_ipapi_key:
            return 'ipapi.is', {}
        resp = requests.get(
            'https://api.ipapi.is/',
            params={'q': clean_ip, 'key': eff_ipapi_key},
            headers=hdrs,
            timeout=eff_timeout,
        )
        if resp.status_code != 200:
            return 'ipapi.is', {}
        data = resp.json()
        if not isinstance(data, Mapping) or data.get('error'):
            return 'ipapi.is', {}
        out: Dict[str, Any] = {'ok': True}
        for field_name in ('is_proxy', 'is_vpn', 'is_datacenter', 'is_tor', 'is_abuser', 'is_mobile'):
            if isinstance(data.get(field_name), bool):
                out[field_name] = data[field_name]
        asn_obj = data.get('asn')
        if isinstance(asn_obj, Mapping):
            if isinstance(asn_obj.get('type'), str) and asn_obj['type'].strip():
                out['asn_type'] = asn_obj['type'].strip().lower()
            if isinstance(asn_obj.get('org'), str) and asn_obj['org'].strip():
                out['org'] = asn_obj['org'].strip()
            if asn_obj.get('asn') is not None:
                out['asn'] = str(asn_obj['asn'])
        comp_obj = data.get('company')
        if isinstance(comp_obj, Mapping):
            if isinstance(comp_obj.get('type'), str) and comp_obj['type'].strip():
                out['company_type'] = comp_obj['type'].strip().lower()
            if isinstance(comp_obj.get('name'), str) and comp_obj['name'].strip():
                out['isp'] = comp_obj['name'].strip()
        loc_obj = data.get('location')
        if isinstance(loc_obj, Mapping) and isinstance(loc_obj.get('country_code'), str):
            out['country_code'] = loc_obj['country_code'].strip().upper()
        if isinstance(data.get('hostname'), str) and data['hostname'].strip():
            out['ptr'] = data['hostname'].strip()
        return 'ipapi.is', out

    def _fetch_spur() -> Tuple[str, Dict[str, Any]]:
        if not eff_spur_token:
            return 'spur.us', {}
        resp = requests.get(
            f'https://api.spur.us/v2/context/{clean_ip}',
            headers={**hdrs, 'Token': eff_spur_token},
            timeout=eff_timeout,
        )
        if resp.status_code != 200:
            return 'spur.us', {}
        data = resp.json()
        if not isinstance(data, Mapping):
            return 'spur.us', {}
        out: Dict[str, Any] = {'ok': True}
        risks = _normalize_str_list(data.get('risks'), upper=True)
        out['spur_risks'] = risks
        infra = str(data.get('infrastructure') or '').strip().upper()
        if infra == 'DATACENTER':
            out['is_datacenter'] = True
        elif infra == 'MOBILE':
            out['is_mobile'] = True
        if 'CALLBACK_PROXY' in risks or 'RESIDENTIAL_PROXY' in risks:
            out['is_proxy'] = True
        if 'TUNNEL' in risks or 'ANONYMIZED_TRAFFIC' in risks:
            out['is_anonymous'] = True
        asn_obj = data.get('as')
        if isinstance(asn_obj, Mapping):
            if asn_obj.get('number') is not None:
                out['asn'] = str(asn_obj['number'])
            if isinstance(asn_obj.get('organization'), str) and asn_obj['organization'].strip():
                out['as_holder'] = asn_obj['organization'].strip()
        client_obj = data.get('client')
        if isinstance(client_obj, Mapping):
            proxies_list = _normalize_str_list(client_obj.get('proxies'), upper=True)
            out['client_proxies'] = proxies_list
            if proxies_list:
                out['is_proxy'] = True
            conc = client_obj.get('concentration')
            if isinstance(conc, Mapping) and isinstance(conc.get('density'), (int, float)) and not isinstance(conc.get('density'), bool):
                out['concentration_density'] = float(conc['density'])
            if isinstance(client_obj.get('count'), (int, float)) and not isinstance(client_obj.get('count'), bool):
                out['addr_devices'] = int(client_obj['count'])
        tunnels = data.get('tunnels')
        if isinstance(tunnels, Sequence) and not isinstance(tunnels, (str, bytes)):
            for tun in tunnels:
                if not isinstance(tun, Mapping):
                    continue
                ttype = str(tun.get('type') or '').strip().upper()
                if ttype == 'VPN':
                    out['is_vpn'] = True
                elif ttype == 'TOR':
                    out['is_tor'] = True
                elif ttype == 'PROXY':
                    out['is_proxy'] = True
                op = tun.get('operator')
                if isinstance(op, str) and op.strip():
                    out['operator_name'] = op.strip()
        return 'spur.us', out

    def _fetch_synthient() -> Tuple[str, Dict[str, Any]]:
        if not eff_synthient_key:
            return 'synthient', {}
        # Synthient API v4 requires x-api-key header (never Authorization: Bearer).
        resp = requests.get(
            f'https://api.synthient.com/api/v4/lookup/ip/{clean_ip}',
            headers={**hdrs, 'x-api-key': eff_synthient_key},
            timeout=eff_timeout,
        )
        if resp.status_code != 200:
            return 'synthient', {}
        data = resp.json()
        if not isinstance(data, Mapping):
            return 'synthient', {}
        out: Dict[str, Any] = {'ok': True}
        intel = data.get('intelligence') if isinstance(data.get('intelligence'), Mapping) else {}
        risk_val = intel.get('risk_score')
        if isinstance(risk_val, (int, float)) and not isinstance(risk_val, bool):
            out['risk_score'] = int(round(float(risk_val)))
        net_obj = data.get('network') if isinstance(data.get('network'), Mapping) else {}
        asn_num = net_obj.get('asn')
        if isinstance(asn_num, int) and not isinstance(asn_num, bool) and asn_num > 0:
            out['asn'] = str(asn_num)
        if isinstance(net_obj.get('isp'), str) and net_obj['isp'].strip():
            out['isp'] = net_obj['isp'].strip()
        if isinstance(net_obj.get('org'), str) and net_obj['org'].strip():
            out['org'] = net_obj['org'].strip()
        net_type = str(net_obj.get('type') or '').strip().lower()
        if net_type:
            out['asn_type'] = net_type
            if net_type == 'datacenter':
                out['is_datacenter'] = True
            elif net_type == 'mobile':
                out['is_mobile'] = True
            elif net_type == 'satellite':
                out['is_satellite'] = True
        loc_obj = data.get('location') if isinstance(data.get('location'), Mapping) else {}
        if isinstance(loc_obj.get('country'), str) and len(loc_obj['country'].strip()) == 2:
            out['country_code'] = loc_obj['country'].strip().upper()
        cats = _normalize_str_list(intel.get('categories'), upper=True)
        if cats:
            out['spur_risks'] = cats
            _apply_synthient_category_flags(out, cats)
        raw_provs = intel.get('providers')
        prov_names: List[str] = []
        prov_types: List[str] = []
        if isinstance(raw_provs, Sequence) and not isinstance(raw_provs, (str, bytes)):
            for entry in raw_provs:
                if isinstance(entry, Mapping):
                    pname = entry.get('provider')
                    if isinstance(pname, str) and pname.strip():
                        prov_names.append(pname.strip().upper())
                    ptype = entry.get('type')
                    if isinstance(ptype, str) and ptype.strip():
                        prov_types.append(ptype.strip().upper())
                elif isinstance(entry, str) and entry.strip():
                    prov_names.append(entry.strip().upper())
        if prov_names:
            out['client_proxies'] = _normalize_str_list(prov_names, upper=True)
            out['is_proxy'] = True
        if prov_types:
            _apply_synthient_category_flags(out, prov_types)
        behaviors = _normalize_str_list(intel.get('behavior'), upper=True)
        if 'TOR_USER' in behaviors:
            out['is_tor'] = True
        return 'synthient', out

    def _fetch_ip2proxy() -> Tuple[str, Dict[str, Any]]:
        if not eff_ip2proxy_key:
            return 'ip2proxy', {}
        resp = requests.get(
            'https://api.ip2location.io/',
            params={'key': eff_ip2proxy_key, 'ip': clean_ip},
            headers=hdrs,
            timeout=eff_timeout,
        )
        if resp.status_code != 200:
            return 'ip2proxy', {}
        data = resp.json()
        if not isinstance(data, Mapping) or data.get('error'):
            return 'ip2proxy', {}
        out: Dict[str, Any] = {'ok': True}
        if isinstance(data.get('is_proxy'), bool):
            out['is_proxy'] = data['is_proxy']
        ptype = str(data.get('proxy_type') or '').strip().upper()
        if ptype == 'VPN':
            out['is_vpn'] = True
        elif ptype == 'TOR':
            out['is_tor'] = True
        elif ptype == 'DCH':
            out['is_datacenter'] = True
        elif ptype in ('RES', 'CPN', 'EPN', 'PUB', 'SES'):
            out['is_proxy'] = True
        if isinstance(data.get('fraud_score'), (int, float)) and not isinstance(data.get('fraud_score'), bool):
            out['risk_score'] = int(round(float(data['fraud_score'])))
        if isinstance(data.get('country_code'), str) and data['country_code'].strip():
            out['country_code'] = data['country_code'].strip().upper()
        if data.get('asn') is not None:
            out['asn'] = str(data['asn'])
        if isinstance(data.get('as'), str) and data['as'].strip():
            out['as_holder'] = data['as'].strip()
        return 'ip2proxy', out

    def _fetch_ip_api() -> Tuple[str, Dict[str, Any]]:
        resp = requests.get(
            f'https://demo.ip-api.com/json/{clean_ip}',
            params={'fields': 'status,countryCode,isp,org,as,asname,mobile,proxy,hosting,reverse'},
            headers={**hdrs, 'Origin': 'https://ip-api.com', 'Referer': 'https://ip-api.com/'},
            timeout=eff_timeout,
        )
        if resp.status_code != 200:
            return 'ip-api.com', {}
        data = resp.json()
        if not isinstance(data, Mapping) or data.get('status') != 'success':
            return 'ip-api.com', {}
        out: Dict[str, Any] = {'ok': True}
        if isinstance(data.get('proxy'), bool):
            out['is_proxy'] = data['proxy']
        if isinstance(data.get('hosting'), bool):
            out['is_datacenter'] = data['hosting']
        if isinstance(data.get('mobile'), bool):
            out['is_mobile'] = data['mobile']
        if isinstance(data.get('isp'), str) and data['isp'].strip():
            out['isp'] = data['isp'].strip()
        raw_org = data.get('org') or data.get('as')
        if isinstance(raw_org, str) and raw_org.strip():
            out['org'] = raw_org.strip()
        if isinstance(data.get('asname'), str) and data['asname'].strip():
            out['as_holder'] = data['asname'].strip()
        if isinstance(data.get('as'), str) and data['as'].strip():
            out['asn'] = data['as'].strip()
        if isinstance(data.get('countryCode'), str) and data['countryCode'].strip():
            out['country_code'] = data['countryCode'].strip().upper()
        if isinstance(data.get('reverse'), str) and data['reverse'].strip():
            out['ptr'] = data['reverse'].strip()
        return 'ip-api.com', out

    def _fetch_ipinfo() -> Tuple[str, Dict[str, Any]]:
        if eff_ipinfo_token:
            resp = requests.get(
                f'https://ipinfo.io/{clean_ip}',
                params={'token': eff_ipinfo_token},
                headers={**hdrs, 'Authorization': f'Bearer {eff_ipinfo_token}'},
                timeout=eff_timeout,
            )
            body = resp.json() if resp.status_code == 200 else None
            info_data = body if isinstance(body, Mapping) else None
        else:
            resp = requests.get(
                f'https://ipinfo.io/widget/demo/{clean_ip}',
                headers={**hdrs, 'Referer': 'https://ipinfo.io/'},
                timeout=eff_timeout,
            )
            body = resp.json() if resp.status_code == 200 else None
            info_data = body.get('data') if isinstance(body, Mapping) and isinstance(body.get('data'), Mapping) else None
        if not isinstance(info_data, Mapping):
            return 'ipinfo.io', {}
        out: Dict[str, Any] = {'ok': True}
        priv = info_data.get('privacy') if isinstance(info_data.get('privacy'), Mapping) else {}
        for src_k, dst_k in (('vpn', 'is_vpn'), ('proxy', 'is_proxy'), ('tor', 'is_tor'), ('relay', 'is_relay'), ('hosting', 'is_datacenter')):
            if isinstance(priv.get(src_k), bool):
                out[dst_k] = priv[src_k]
        if isinstance(priv.get('service'), str) and priv['service'].strip():
            out['privacy_service'] = priv['service'].strip()
        if isinstance(info_data.get('is_hosting'), bool):
            out['is_datacenter'] = _merge_bool_flag(out.get('is_datacenter'), info_data['is_hosting'])
        if isinstance(info_data.get('is_mobile'), bool):
            out['is_mobile'] = info_data['is_mobile']
        if isinstance(info_data.get('is_anycast'), bool):
            out['is_anycast'] = info_data['is_anycast']
        if isinstance(info_data.get('is_satellite'), bool):
            out['is_satellite'] = info_data['is_satellite']
        if isinstance(info_data.get('is_anonymous'), bool):
            out['is_anonymous'] = info_data['is_anonymous']
            if info_data['is_anonymous'] is True and not any(
                out.get(k) is True for k in ('is_proxy', 'is_vpn', 'is_tor', 'is_relay')
            ):
                out['is_proxy'] = True
        if isinstance(info_data.get('hostname'), str) and info_data['hostname'].strip():
            out['ptr'] = info_data['hostname'].strip()
        if isinstance(info_data.get('country'), str) and len(info_data['country'].strip()) == 2:
            out['country_code'] = info_data['country'].strip().upper()
        asn_obj = info_data.get('asn')
        if isinstance(asn_obj, Mapping):
            if isinstance(asn_obj.get('type'), str) and asn_obj['type'].strip():
                out['asn_type'] = asn_obj['type'].strip().lower()
            if isinstance(asn_obj.get('name'), str) and asn_obj['name'].strip():
                out['isp'] = asn_obj['name'].strip()
            if isinstance(asn_obj.get('asn'), str) and asn_obj['asn'].strip():
                out['asn'] = asn_obj['asn'].strip()
        comp_obj = info_data.get('company')
        if isinstance(comp_obj, Mapping):
            if isinstance(comp_obj.get('type'), str) and comp_obj['type'].strip():
                out['company_type'] = comp_obj['type'].strip().lower()
            if isinstance(comp_obj.get('name'), str) and comp_obj['name'].strip():
                out['org'] = comp_obj['name'].strip()
        return 'ipinfo.io', out

    def _parse_proxycheck_entry(entry: Mapping[str, Any]) -> Dict[str, Any]:
        out: Dict[str, Any] = {'ok': True}
        # Support both proxycheck.io v3 structured schema and v2 legacy schema.
        det = entry.get('detections') if isinstance(entry.get('detections'), Mapping) else None
        if det is not None:
            if isinstance(det.get('proxy'), bool):
                out['is_proxy'] = det['proxy']
            if isinstance(det.get('vpn'), bool):
                out['is_vpn'] = det['vpn']
            if isinstance(det.get('tor'), bool):
                out['is_tor'] = det['tor']
            if isinstance(det.get('hosting'), bool):
                out['is_datacenter'] = det['hosting']
            if isinstance(det.get('compromised'), bool):
                out['is_compromised'] = det['compromised']
            if isinstance(det.get('scraper'), bool):
                out['is_scraper'] = det['scraper']
            if isinstance(det.get('anonymous'), bool):
                out['is_anonymous'] = det['anonymous']
            raw_risk = det.get('risk')
            if isinstance(raw_risk, (int, float)) and not isinstance(raw_risk, bool):
                out['risk_score'] = max(0, min(100, int(round(float(raw_risk)))))
            hist = entry.get('detection_history')
            if isinstance(hist, Mapping) and hist.get('delisted') is True:
                dt = hist.get('delist_datetime')
                if isinstance(dt, str) and dt.strip():
                    out['delisted_at'] = dt.strip()
            devs = entry.get('device_estimate')
            if isinstance(devs, Mapping):
                if isinstance(devs.get('address'), (int, float)) and not isinstance(devs.get('address'), bool):
                    out['addr_devices'] = int(devs['address'])
                if isinstance(devs.get('subnet'), (int, float)) and not isinstance(devs.get('subnet'), bool):
                    out['subnet_devices'] = int(devs['subnet'])
            net_obj = entry.get('network')
            if isinstance(net_obj, Mapping):
                if net_obj.get('asn') is not None:
                    out['asn'] = str(net_obj['asn'])
                if isinstance(net_obj.get('range'), str) and net_obj['range'].strip():
                    out['prefix'] = net_obj['range'].strip()
                if isinstance(net_obj.get('hostname'), str) and net_obj['hostname'].strip():
                    out['ptr'] = net_obj['hostname'].strip()
                if isinstance(net_obj.get('provider'), str) and net_obj['provider'].strip():
                    out['isp'] = net_obj['provider'].strip()
                if isinstance(net_obj.get('organisation'), str) and net_obj['organisation'].strip():
                    out['org'] = net_obj['organisation'].strip()
                ntype = str(net_obj.get('type') or '').strip().lower()
                if ntype in ('hosting', 'datacenter', 'server'):
                    out['is_datacenter'] = _merge_bool_flag(out.get('is_datacenter'), True)
                elif ntype in ('wireless', 'mobile'):
                    out['is_mobile'] = True
            op_obj = entry.get('operator')
            if isinstance(op_obj, Mapping) and isinstance(op_obj.get('name'), str) and op_obj['name'].strip():
                out['operator_name'] = op_obj['name'].strip()
            loc_obj = entry.get('location')
            if isinstance(loc_obj, Mapping) and isinstance(loc_obj.get('country_code'), str):
                out['country_code'] = loc_obj['country_code'].strip().upper()
            return out

        px_val = str(entry.get('proxy') or '').strip().lower()
        kind_val = str(entry.get('type') or '').strip().lower()
        if px_val == 'yes':
            out['is_proxy'] = True
        elif px_val == 'no':
            out['is_proxy'] = False
        if kind_val == 'vpn':
            out['is_vpn'] = True
        elif kind_val == 'tor':
            out['is_tor'] = True
        elif kind_val in ('hosting', 'datacenter', 'server'):
            out['is_datacenter'] = True
        elif kind_val in ('wireless', 'mobile'):
            out['is_mobile'] = True
        raw_risk = entry.get('risk')
        if isinstance(raw_risk, (int, float)) and not isinstance(raw_risk, bool):
            out['risk_score'] = max(0, min(100, int(round(float(raw_risk)))))
        if isinstance(entry.get('organisation'), str) and entry['organisation'].strip():
            out['org'] = entry['organisation'].strip()
        if isinstance(entry.get('provider'), str) and entry['provider'].strip():
            out['isp'] = entry['provider'].strip()
        if isinstance(entry.get('isocode'), str) and entry['isocode'].strip():
            out['country_code'] = entry['isocode'].strip().upper()
        return out

    def _fetch_proxycheck() -> Tuple[str, Dict[str, Any]]:
        resp = requests.get(
            f'https://proxycheck.io/v3/{clean_ip}',
            params={'vpn': '1', 'asn': '1', 'risk': '1'},
            headers=hdrs,
            timeout=eff_timeout,
        )
        if resp.status_code != 200:
            return 'proxycheck.io', {}
        data = resp.json()
        entry = data.get(clean_ip) if isinstance(data, Mapping) else None
        if not isinstance(data, Mapping) or data.get('status') not in ('ok', 'warning') or not isinstance(entry, Mapping):
            return 'proxycheck.io', {}
        return 'proxycheck.io', _parse_proxycheck_entry(entry)

    def _fetch_shodan() -> Tuple[str, Dict[str, Any]]:
        resp = requests.get(
            f'https://internetdb.shodan.io/{clean_ip}',
            headers=hdrs,
            timeout=eff_timeout,
        )
        if resp.status_code == 404:
            return 'shodan', {'ok': True, 'open_proxy_ports': [], 'shodan_tags': []}
        if resp.status_code != 200:
            return 'shodan', {}
        data = resp.json()
        if not isinstance(data, Mapping):
            return 'shodan', {}
        ports_raw = data.get('ports')
        open_proxy = sorted(
            {
                int(p)
                for p in (ports_raw if isinstance(ports_raw, Sequence) and not isinstance(ports_raw, (str, bytes)) else [])
                if isinstance(p, int) and not isinstance(p, bool) and p in _PROXY_PORTS
            }
        )
        tags = _normalize_str_list(data.get('tags'), lower=True)
        out: Dict[str, Any] = {'ok': True, 'open_proxy_ports': open_proxy, 'shodan_tags': tags}
        hosts = _normalize_str_list(data.get('hostnames'))
        if hosts:
            out['ptr'] = hosts[0]
        if 'compromised' in tags or 'malware' in tags:
            out['is_compromised'] = True
        if 'tor' in tags:
            out['is_tor'] = True
        return 'shodan', out

    def _fetch_ripe() -> Tuple[str, Dict[str, Any]]:
        p_key = f'ripe|{prefix_key}'
        if use_cache:
            with _INTEL_CACHE_LOCK:
                cached_p = _PREFIX_INTEL_CACHE.get(p_key)
                if cached_p and (time.monotonic() - cached_p[0]) < _PREFIX_INTEL_CACHE_TTL_S:
                    return 'ripe', copy.deepcopy(cached_p[1])
        resp = requests.get(
            'https://stat.ripe.net/data/network-info/data.json',
            params={'resource': clean_ip},
            headers=hdrs,
            timeout=eff_timeout,
        )
        if resp.status_code != 200:
            return 'ripe', {}
        data = resp.json()
        ni = data.get('data') if isinstance(data, Mapping) else None
        if not isinstance(ni, Mapping):
            return 'ripe', {}
        prefix_val = str(ni.get('prefix') or '').strip() or None
        asns_list = ni.get('asns')
        asn_num = str(asns_list[0]).strip() if isinstance(asns_list, Sequence) and not isinstance(asns_list, (str, bytes)) and asns_list else ''
        out: Dict[str, Any] = {'ok': True}
        if prefix_val:
            out['prefix'] = prefix_val
        if asn_num:
            out['asn'] = asn_num
            try:
                ao_resp = requests.get(
                    'https://stat.ripe.net/data/as-overview/data.json',
                    params={'resource': f'AS{asn_num}'},
                    headers=hdrs,
                    timeout=eff_timeout,
                )
                if ao_resp.status_code == 200:
                    ao_data = (ao_resp.json() or {}).get('data')
                    if isinstance(ao_data, Mapping) and isinstance(ao_data.get('holder'), str) and ao_data['holder'].strip():
                        out['as_holder'] = ao_data['holder'].strip()
            except Exception:
                pass
            if prefix_val:
                try:
                    rp_resp = requests.get(
                        'https://stat.ripe.net/data/rpki-validation/data.json',
                        params={'resource': asn_num, 'prefix': prefix_val},
                        headers=hdrs,
                        timeout=eff_timeout,
                    )
                    if rp_resp.status_code == 200:
                        rp_data = (rp_resp.json() or {}).get('data')
                        st = str((rp_data or {}).get('status') or '').strip().lower()
                        if st in ('valid', 'invalid', 'unknown'):
                            out['rpki_status'] = st
                except Exception:
                    pass
        if use_cache:
            with _INTEL_CACHE_LOCK:
                _PREFIX_INTEL_CACHE[p_key] = (time.monotonic(), copy.deepcopy(out))
        return 'ripe', out

    def _fetch_rdap() -> Tuple[str, Dict[str, Any]]:
        p_key = f'rdap|{prefix_key}'
        if use_cache:
            with _INTEL_CACHE_LOCK:
                cached_p = _PREFIX_INTEL_CACHE.get(p_key)
                if cached_p and (time.monotonic() - cached_p[0]) < _PREFIX_INTEL_CACHE_TTL_S:
                    return 'rdap', copy.deepcopy(cached_p[1])
        resp = requests.get(
            f'https://rdap.org/ip/{clean_ip}',
            headers=hdrs,
            timeout=eff_timeout,
        )
        if resp.status_code != 200:
            return 'rdap', {}
        data = resp.json()
        if not isinstance(data, Mapping):
            return 'rdap', {}
        extracted = _extract_rdap_info(data)
        out: Dict[str, Any] = {'ok': True, **extracted}
        if extracted.get('rdap_country'):
            out['country_code'] = extracted['rdap_country']
        if use_cache:
            with _INTEL_CACHE_LOCK:
                _PREFIX_INTEL_CACHE[p_key] = (time.monotonic(), copy.deepcopy(out))
        return 'rdap', out

    tasks = [
        _fetch_ipapi,
        _fetch_spur,
        _fetch_synthient,
        _fetch_ip2proxy,
        _fetch_ip_api,
        _fetch_ipinfo,
        _fetch_proxycheck,
        _fetch_shodan,
        _fetch_ripe,
        _fetch_rdap,
    ]
    provider_results: Dict[str, Dict[str, Any]] = {}
    with ThreadPoolExecutor(max_workers=len(tasks)) as executor:
        futures = [executor.submit(fn) for fn in tasks]
        for fut in as_completed(futures):
            try:
                name, payload = fut.result()
                if payload.get('ok'):
                    provider_results[name] = payload
            except Exception:
                pass

    sources: List[str] = [s for s in _ORDERED_INTEL_SOURCES if s in provider_results]
    merged: Dict[str, Any] = {'ip': clean_ip, 'sources': sources}
    country_codes: Dict[str, str] = {}
    shodan_tags_acc: List[str] = []
    spur_risks_acc: List[str] = []
    client_proxies_acc: List[str] = []
    open_ports_acc: List[int] = []
    rdap_handles_acc: List[str] = []
    rdap_remarks_acc: List[str] = []

    for src in sources:
        p = provider_results[src]
        for bkey in (
            'is_proxy',
            'is_relay',
            'is_vpn',
            'is_datacenter',
            'is_tor',
            'is_abuser',
            'is_mobile',
            'is_anycast',
            'is_satellite',
            'is_anonymous',
            'is_compromised',
            'is_scraper',
        ):
            if isinstance(p.get(bkey), bool):
                merged[bkey] = _merge_bool_flag(merged.get(bkey), p[bkey])
        for skey in (
            'asn_type',
            'company_type',
            'org',
            'isp',
            'ptr',
            'asn',
            'prefix',
            'as_holder',
            'rdap_org',
            'delisted_at',
            'operator_name',
            'privacy_service',
        ):
            if not merged.get(skey) and isinstance(p.get(skey), str) and p[skey].strip():
                merged[skey] = p[skey].strip()
        if isinstance(p.get('rpki_status'), str) and p['rpki_status'] in ('valid', 'invalid', 'unknown'):
            if merged.get('rpki_status') != 'invalid':
                merged['rpki_status'] = p['rpki_status']
        if isinstance(p.get('risk_score'), int):
            prev = merged.get('risk_score')
            merged['risk_score'] = p['risk_score'] if prev is None else max(prev, p['risk_score'])
        if isinstance(p.get('subnet_devices'), int):
            merged['subnet_devices'] = p['subnet_devices']
        if isinstance(p.get('addr_devices'), int):
            merged['addr_devices'] = p['addr_devices']
        if isinstance(p.get('concentration_density'), float):
            prev_c = merged.get('concentration_density')
            merged['concentration_density'] = (
                p['concentration_density'] if prev_c is None else max(prev_c, p['concentration_density'])
            )
        if isinstance(p.get('country_code'), str) and len(p['country_code'].strip()) == 2:
            country_codes[src] = p['country_code'].strip().upper()
        shodan_tags_acc.extend(p.get('shodan_tags') or [])
        spur_risks_acc.extend(p.get('spur_risks') or [])
        client_proxies_acc.extend(p.get('client_proxies') or [])
        open_ports_acc.extend(p.get('open_proxy_ports') or [])
        rdap_handles_acc.extend(p.get('rdap_handles') or [])
        rdap_remarks_acc.extend(p.get('rdap_remarks') or [])

    merged['country_codes'] = country_codes
    merged['shodan_tags'] = shodan_tags_acc
    merged['spur_risks'] = spur_risks_acc
    merged['client_proxies'] = client_proxies_acc
    merged['open_proxy_ports'] = open_ports_acc
    merged['rdap_handles'] = rdap_handles_acc
    merged['rdap_remarks'] = rdap_remarks_acc

    normalized = _normalize_ip_reputation(clean_ip, merged)
    if use_cache and sources:
        with _INTEL_CACHE_LOCK:
            _IP_INTEL_CACHE[cache_key] = (time.monotonic(), copy.deepcopy(normalized))
    return normalized


def _open_proxy_tcp_tunnel(
    scheme: str,
    proxy_host: str,
    proxy_port: int,
    username: Optional[str],
    password: Optional[str],
    target_host: str,
    target_port: int,
    timeout: float,
) -> Tuple[socket.socket, float]:
    """Open a TCP tunnel through an HTTP(S) or SOCKS5 proxy and measure proxy
    TCP connect RTT (``tcp_rtt_ms``). Caller owns closing the returned socket.
    """
    clean_proxy = proxy_host.strip('[]')
    clean_target = target_host.strip('[]')
    t0 = time.perf_counter()
    raw_sock = socket.create_connection((clean_proxy, int(proxy_port)), timeout=timeout)
    tcp_rtt_ms = max(0.1, round((time.perf_counter() - t0) * 1000.0, 2))
    raw_sock.settimeout(timeout)

    try:
        sock: socket.socket = raw_sock
        if scheme == 'https':
            ctx = ssl.create_default_context()
            sock = ctx.wrap_socket(raw_sock, server_hostname=clean_proxy)
            sock.settimeout(timeout)

        if scheme == 'socks5':
            u_bytes = (username or '').encode('utf-8')
            p_bytes = (password or '').encode('utf-8')
            has_auth = bool(u_bytes or p_bytes)
            sock.sendall(b'\x05\x02\x00\x02' if has_auth else b'\x05\x01\x00')
            ver, method = _recv_exact(sock, 2)
            if ver != 0x05:
                raise ConnectionError('Invalid SOCKS5 greeting version')
            if method == 0x02 and has_auth:
                sock.sendall(bytes([0x01, len(u_bytes)]) + u_bytes + bytes([len(p_bytes)]) + p_bytes)
                auth_ver, status = _recv_exact(sock, 2)
                if auth_ver != 0x01 or status != 0x00:
                    raise PermissionError('SOCKS5 proxy rejected the credentials')
            elif method != 0x00:
                raise PermissionError('SOCKS5 proxy offered no usable authentication method')

            try:
                ip_obj = ipaddress.ip_address(clean_target)
                if isinstance(ip_obj, ipaddress.IPv4Address):
                    req = b'\x05\x01\x00\x01' + ip_obj.packed + struct.pack('!H', int(target_port))
                else:
                    req = b'\x05\x01\x00\x04' + ip_obj.packed + struct.pack('!H', int(target_port))
            except ValueError:
                hb = clean_target.encode('utf-8')
                req = b'\x05\x01\x00\x03' + bytes([len(hb)]) + hb + struct.pack('!H', int(target_port))

            sock.sendall(req)
            head = _recv_exact(sock, 5)
            if head[0] != 0x05 or head[1] != 0x00:
                raise ConnectionError(f'SOCKS5 CONNECT failed (code {head[1]})')
            atyp = head[3]
            if atyp == 0x01:
                _recv_exact(sock, 5)
            elif atyp == 0x04:
                _recv_exact(sock, 17)
            elif atyp == 0x03:
                _recv_exact(sock, 2 + head[4])
            else:
                raise ConnectionError('Malformed SOCKS5 CONNECT reply')
            return sock, tcp_rtt_ms

        # HTTP / HTTPS CONNECT tunnel
        auth_hdr = ''
        if username or password:
            import base64

            token = base64.b64encode(f'{username or ""}:{password or ""}'.encode('utf-8')).decode('ascii')
            auth_hdr = f'Proxy-Authorization: Basic {token}\r\n'
        host_port = f'[{clean_target}]:{target_port}' if ':' in clean_target else f'{clean_target}:{target_port}'
        connect_req = (
            f'CONNECT {host_port} HTTP/1.1\r\n'
            f'Host: {host_port}\r\n'
            f'{auth_hdr}'
            'Proxy-Connection: keep-alive\r\n\r\n'
        ).encode('latin-1')
        sock.sendall(connect_req)
        hdr_buf = bytearray()
        while b'\r\n\r\n' not in hdr_buf:
            chunk = sock.recv(1024)
            if not chunk:
                raise ConnectionError('EOF during HTTP CONNECT')
            hdr_buf.extend(chunk)
            if len(hdr_buf) > 16384:
                raise ValueError('HTTP CONNECT response header too large')
        status_line = bytes(hdr_buf).split(b'\r\n', 1)[0].decode('latin-1', errors='replace')
        if ' 407 ' in status_line or status_line.endswith(' 407'):
            raise PermissionError('407 Proxy Authentication Required')
        if not re.match(r'^HTTP/1\.[01]\s+200\b', status_line):
            raise ConnectionError(f'Proxy refused CONNECT: {status_line}')
        return sock, tcp_rtt_ms
    except BaseException:
        try:
            raw_sock.close()
        except OSError:
            pass
        raise


def _decode_http_body(raw_response: bytes) -> bytes:
    sep = raw_response.find(b'\r\n\r\n')
    if sep == -1:
        return raw_response
    hdr_bytes = raw_response[:sep]
    body = raw_response[sep + 4 :]
    hdr_text = hdr_bytes.decode('latin-1', errors='replace').lower()
    if 'transfer-encoding: chunked' not in hdr_text:
        return body
    out = bytearray()
    idx = 0
    while idx < len(body):
        line_end = body.find(b'\r\n', idx)
        if line_end == -1:
            break
        size_token = body[idx:line_end].split(b';', 1)[0].strip()
        if not size_token:
            break
        chunk_len = int(size_token, 16)
        if chunk_len == 0:
            break
        start = line_end + 2
        out.extend(body[start : start + chunk_len])
        idx = start + chunk_len + 2
    return bytes(out)


def _probe_stealth_telemetry_default(
    proxy_url: str,
    stealth_probe_url: str,
    timeout: float,
    *,
    include_local_tcp_rtt: bool = True,
) -> Dict[str, Any]:
    """Connect through ``proxy_url`` to ``stealth_probe_url``, measuring both
    first-hop TCP RTT (``tcp_rtt_ms``) and end-to-end TLS handshake RTT
    (``tls_rtt_ms``), and parse any JSON TCP/TLS fingerprint telemetry returned.
    """
    parsed_proxy = urlsplit(proxy_url if '://' in proxy_url else f'http://{proxy_url}')
    scheme = parsed_proxy.scheme.lower()
    if scheme == 'socks5h':
        scheme = 'socks5'
    proxy_host = parsed_proxy.hostname or ''
    proxy_port = parsed_proxy.port or _DEFAULT_SCHEME_PORTS.get(scheme, 80)
    username = unquote(parsed_proxy.username) if parsed_proxy.username else None
    password = unquote(parsed_proxy.password) if parsed_proxy.password else None

    target = urlsplit(stealth_probe_url)
    is_https = target.scheme.lower() == 'https'
    target_host = target.hostname or ''
    target_port = target.port or (443 if is_https else 80)
    path_q = (target.path or '/') + (f'?{target.query}' if target.query else '')

    # Plain HTTP target over an HTTP(S) proxy uses HTTP proxy-form GET directly
    # (many HTTP proxies reserve CONNECT strictly for TLS port 443).
    if not is_https and scheme in ('http', 'https'):
        clean_proxy = proxy_host.strip('[]')
        t0 = time.perf_counter()
        raw_sock = socket.create_connection((clean_proxy, int(proxy_port)), timeout=timeout)
        tcp_rtt_ms = max(0.1, round((time.perf_counter() - t0) * 1000.0, 2))
        raw_sock.settimeout(timeout)
        try:
            stream: socket.socket = raw_sock
            if scheme == 'https':
                ctx = ssl.create_default_context()
                stream = ctx.wrap_socket(raw_sock, server_hostname=clean_proxy)
                stream.settimeout(timeout)
            auth_hdr = ''
            if username or password:
                import base64

                tok = base64.b64encode(f'{username or ""}:{password or ""}'.encode('utf-8')).decode('ascii')
                auth_hdr = f'Proxy-Authorization: Basic {tok}\r\n'
            host_hdr = target.netloc or target_host
            req_bytes = (
                f'GET {stealth_probe_url} HTTP/1.1\r\n'
                f'Host: {host_hdr}\r\n'
                f'{auth_hdr}'
                'Accept: application/json\r\n'
                'Connection: close\r\n'
                'User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36\r\n\r\n'
            ).encode('latin-1')
            http_t0 = time.perf_counter()
            stream.sendall(req_bytes)
            chunks_http: List[bytes] = []
            total_http = 0
            first_byte_http: Optional[float] = None
            while True:
                chunk = stream.recv(4096)
                if not chunk:
                    break
                if first_byte_http is None:
                    first_byte_http = max(0.1, round((time.perf_counter() - http_t0) * 1000.0, 2))
                total_http += len(chunk)
                if total_http > _MAX_STEALTH_PROBE_BYTES:
                    break
                chunks_http.append(chunk)
            body_http = _decode_http_body(b''.join(chunks_http))
            parsed_http: Dict[str, Any] = {}
            try:
                dec = json.loads(body_http.decode('utf-8', errors='replace').strip())
                if isinstance(dec, Mapping):
                    parsed_http = dict(dec)
            except Exception:
                parsed_http = {}
            if include_local_tcp_rtt:
                parsed_http.setdefault('tcp_rtt_ms', tcp_rtt_ms)
            if first_byte_http is not None:
                parsed_http.setdefault('tls_rtt_ms', first_byte_http)
            return parsed_http
        finally:
            try:
                raw_sock.close()
            except OSError:
                pass

    tun_sock, tcp_rtt_ms = _open_proxy_tcp_tunnel(
        scheme,
        proxy_host,
        proxy_port,
        username,
        password,
        target_host,
        target_port,
        timeout,
    )
    try:
        tls_rtt_ms: Optional[float] = None
        stream: socket.socket = tun_sock
        if is_https:
            ctx = ssl.create_default_context()
            tls_t0 = time.perf_counter()
            sni_host = None
            try:
                ipaddress.ip_address(target_host.strip('[]'))
            except ValueError:
                sni_host = target_host.strip('[]')
            tls_sock = ctx.wrap_socket(tun_sock, server_hostname=sni_host, do_handshake_on_connect=False)
            tls_sock.settimeout(timeout)
            tls_sock.do_handshake()
            tls_rtt_ms = max(0.1, round((time.perf_counter() - tls_t0) * 1000.0, 2))
            stream = tls_sock

        host_hdr = target.netloc or target_host
        req_bytes = (
            f'GET {path_q} HTTP/1.1\r\n'
            f'Host: {host_hdr}\r\n'
            'Accept: application/json\r\n'
            'Connection: close\r\n'
            'User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36\r\n\r\n'
        ).encode('latin-1')
        http_t0 = time.perf_counter()
        stream.sendall(req_bytes)
        chunks: List[bytes] = []
        total = 0
        first_byte_ms: Optional[float] = None
        while True:
            chunk = stream.recv(4096)
            if not chunk:
                break
            if first_byte_ms is None:
                first_byte_ms = max(0.1, round((time.perf_counter() - http_t0) * 1000.0, 2))
            total += len(chunk)
            if total > _MAX_STEALTH_PROBE_BYTES:
                break
            chunks.append(chunk)

        if tls_rtt_ms is None and first_byte_ms is not None:
            tls_rtt_ms = first_byte_ms

        raw_resp = b''.join(chunks)
        body_bytes = _decode_http_body(raw_resp)
        parsed_json: Dict[str, Any] = {}
        try:
            decoded = json.loads(body_bytes.decode('utf-8', errors='replace').strip())
            if isinstance(decoded, Mapping):
                parsed_json = dict(decoded)
        except Exception:
            parsed_json = {}

        if include_local_tcp_rtt:
            parsed_json.setdefault('tcp_rtt_ms', tcp_rtt_ms)
        if tls_rtt_ms is not None:
            parsed_json.setdefault('tls_rtt_ms', tls_rtt_ms)
        return parsed_json
    finally:
        try:
            tun_sock.close()
        except OSError:
            pass


def _compute_proxy_stealth_score_and_grade(
    *,
    ok: bool,
    scheme: str,
    supports_socks5: Optional[bool],
    supports_udp: Optional[bool],
    supports_quic: Optional[bool],
    target_os: Optional[str],
    exit_tcp_os: Optional[ExitTcpOs],
    ja4t_mismatch: Optional[bool],
    rtt_ratio: Optional[float],
    server_proxy_suspected: Optional[bool] = None,
    exit_ip_mismatch: Optional[bool] = None,
    estimated_rtt_ms: Optional[int] = None,
    ip_reputation: Optional[Mapping[str, Any]] = None,
) -> Tuple[int, ProxyStealthGrade, List[str]]:
    if not ok:
        return 0, 'F', ['Replace or repair the unreachable or leaking proxy before launching a browser session.']

    recs: List[str] = []
    score = 100
    tier = 4  # 4=A+, 3=A, 2=B, 1=C
    hard_reject = False
    has_broker_or_mismatch = False
    score_cap = 100

    # 1. Transport & WebRTC UDP / QUIC readiness
    if scheme != 'socks5':
        if supports_socks5 is True:
            udp_clause = ' and WebRTC UDP' if supports_udp else ''
            recs.append(
                f'Switch proxy scheme from {scheme}:// to socks5:// on the same host and port to unlock SOCKS5{udp_clause}.'
            )
            score -= 18
            tier = min(tier, 2)
        else:
            recs.append(
                'Upgrade from HTTP CONNECT to a SOCKS5 proxy with UDP ASSOCIATE so WebRTC UDP candidates route through the exit IP.'
            )
            score -= 14
            tier = min(tier, 3)
    elif supports_udp is False:
        recs.append(
            'Enable RFC 1928 UDP ASSOCIATE on the SOCKS5 proxy or switch to a UDP-capable residential SOCKS5 provider for WebRTC and QUIC.'
        )
        score -= 12
        tier = min(tier, 3)
    elif supports_quic is False:
        recs.append(
            'Outbound UDP relay blocked STUN/QUIC packets; allow UDP port 443 and STUN on the SOCKS5 exit for HTTP/3 QUIC parity.'
        )
        score -= 10
        tier = min(tier, 3)

    # 2. Layer 4 JA4T / TCP SYN OS alignment
    if ja4t_mismatch is True and exit_tcp_os and target_os:
        recs.append(
            f'Exit TCP stack reports {exit_tcp_os} while target_os is {target_os}; align os="{exit_tcp_os}" or select a genuine {target_os} residential exit.'
        )
        score -= 18
        tier = min(tier, 2 if tier > 2 else 1)

    # 3. Split-TCP vs End-to-End TLS RTT ratio, server suspicion, exit IP stability, single-hop RTT
    if rtt_ratio is not None:
        if rtt_ratio > 2.8:
            recs.append(
                f'TLS/TCP RTT ratio is {rtt_ratio:.2f} (> 2.8), indicating split-TCP relay lag; run Crimson closer to the proxy exit region or use an end-to-end tunnel.'
            )
            score -= 35
            tier = min(tier, 1)
        elif rtt_ratio >= 1.8:
            recs.append(
                f'TLS/TCP RTT ratio is {rtt_ratio:.2f} (1.8 to 2.8); select a proxy gateway geographically closer to your exit IP to tighten handshake timing.'
            )
            score -= 18
            tier = min(tier, 2)
        elif rtt_ratio >= 1.45:
            score -= 5
    if server_proxy_suspected is True and (rtt_ratio is None or rtt_ratio <= 2.8):
        recs.append(
            'Server-side timing telemetry flagged this connection as a suspected proxy; run Crimson closer to the exit region or use an end-to-end tunnel.'
        )
        score -= 18
        tier = min(tier, 2)
    if exit_ip_mismatch is True:
        recs.append(
            'Exit IP changed between the IP probe and stealth telemetry probe; use a sticky residential session instead of a rotating pool.'
        )
        score -= 15
        tier = min(tier, 2)
        has_broker_or_mismatch = True
    if estimated_rtt_ms is not None:
        if estimated_rtt_ms > 400:
            score -= 10
        elif estimated_rtt_ms > 250:
            score -= 5

    # 4. IP reputation, Spur callback-mesh, leased broker, WHOIS/ASN mismatch, rDNS, RPKI, open ports
    has_rep_flags = False
    if isinstance(ip_reputation, Mapping):
        sources = ip_reputation.get('sources') or []
        intel_status = str(ip_reputation.get('intel_status') or '')
        if not sources and intel_status == 'unavailable':
            has_rep_flags = True
            score -= 10
            tier = min(tier, 3)
            recs.append(
                'IP intelligence sources were unavailable; verify exit reputation before launching strict sessions.'
            )

        spur_risks = {str(r).upper() for r in (ip_reputation.get('spur_risks') or [])}
        client_proxies = [str(p).upper() for p in (ip_reputation.get('client_proxies') or [])]
        shodan_tags = {str(t).lower() for t in (ip_reputation.get('shodan_tags') or [])}
        open_ports = list(ip_reputation.get('open_proxy_ports') or [])
        ptr_class = str(ip_reputation.get('ptr_class') or 'missing')
        rpki_status = str(ip_reputation.get('rpki_status') or 'unknown').lower()
        leased_broker = bool(ip_reputation.get('leased_broker_match'))
        broker_name = ip_reputation.get('broker_name')
        org_asn_mismatch = bool(ip_reputation.get('org_asn_mismatch'))
        geo_mismatch = bool(ip_reputation.get('geo_mismatch'))
        conc_density = ip_reputation.get('concentration_density')
        risk_val = ip_reputation.get('risk_score')
        risk_num = int(risk_val) if isinstance(risk_val, (int, float)) and not isinstance(risk_val, bool) else None

        # Tier-1 hard rejects
        if (
            ip_reputation.get('is_tor') is True
            or 'MALWARE_INFRASTRUCTURE' in spur_risks
            or 'malware' in shodan_tags
            or 'compromised' in shodan_tags
        ):
            hard_reject = True
            has_rep_flags = True
            score -= 65
            score_cap = min(score_cap, 15)
            tier = min(tier, 1)

        if (
            'CALLBACK_PROXY' in spur_risks
            or 'RESIDENTIAL_PROXY' in spur_risks
            or 'MOBILE_PROXY' in spur_risks
            or 'BOTNET' in spur_risks
            or bool(client_proxies)
        ):
            hard_reject = True
            has_rep_flags = True
            score -= 55
            score_cap = min(score_cap, 25)
            tier = min(tier, 1)

        severe_labels: List[str] = []
        if ip_reputation.get('is_tor') is True:
            severe_labels.append('Tor exit')
        if ip_reputation.get('is_abuser') is True:
            severe_labels.append('abuser')
        if ip_reputation.get('is_compromised') is True or 'compromised' in shodan_tags:
            severe_labels.append('compromised')
        if ip_reputation.get('is_proxy') is True:
            severe_labels.append('proxy')
        if ip_reputation.get('is_relay') is True:
            severe_labels.append('relay')
        if ip_reputation.get('is_vpn') is True:
            severe_labels.append('VPN')
        if ip_reputation.get('is_datacenter') is True:
            severe_labels.append('datacenter')
        if 'ANONYMIZED_TRAFFIC' in spur_risks:
            severe_labels.append('anonymized traffic')
        if 'TUNNEL' in spur_risks:
            severe_labels.append('tunnel')
        if 'CALLBACK_PROXY' in spur_risks:
            severe_labels.append('callback proxy')
        if 'RESIDENTIAL_PROXY' in spur_risks:
            severe_labels.append('residential proxy')
        if 'MOBILE_PROXY' in spur_risks:
            severe_labels.append('mobile proxy')
        if 'BOTNET' in spur_risks:
            severe_labels.append('botnet')
        if client_proxies:
            severe_labels.append(f'proxy SDK ({", ".join(client_proxies[:3])})')
        if 'MALWARE_INFRASTRUCTURE' in spur_risks or 'malware' in shodan_tags:
            severe_labels.append('malware')

        generic_severe_count = sum(
            1
            for active in (
                ip_reputation.get('is_proxy') is True,
                ip_reputation.get('is_relay') is True,
                ip_reputation.get('is_vpn') is True,
                ip_reputation.get('is_datacenter') is True,
                ip_reputation.get('is_abuser') is True,
                ip_reputation.get('is_compromised') is True,
                'ANONYMIZED_TRAFFIC' in spur_risks,
                'TUNNEL' in spur_risks,
            )
            if active
        )
        if generic_severe_count > 0:
            hard_reject = True
            has_rep_flags = True
            penalty = min(65, 45 + max(0, generic_severe_count - 1) * 10)
            score -= penalty
            score_cap = min(score_cap, 35)
            tier = min(tier, 1)

        if rpki_status == 'invalid':
            hard_reject = True
            has_rep_flags = True
            score -= 40
            score_cap = min(score_cap, 35)
            tier = min(tier, 1)
            severe_labels.append('RPKI invalid')

        if open_ports and (len(open_ports) >= 2 or 'proxy' in shodan_tags or 'vpn' in shodan_tags):
            hard_reject = True
            has_rep_flags = True
            score -= 45
            score_cap = min(score_cap, 35)
            tier = min(tier, 1)
            severe_labels.append(f'open proxy ports ({",".join(str(p) for p in open_ports[:4])})')

        if risk_num is not None and risk_num >= 67:
            hard_reject = True
            has_rep_flags = True
            score -= 40
            score_cap = min(score_cap, 35)
            tier = min(tier, 1)
            severe_labels.append(f'high risk score {risk_num}/100')

        if severe_labels:
            recs.append(
                f'IP intelligence flagged this exit ({", ".join(severe_labels)}); rotate to a clean residential ISP exit.'
            )

        # Structural penalties
        mod_labels: List[str] = []
        if leased_broker:
            has_rep_flags = True
            has_broker_or_mismatch = True
            score -= 35
            if ptr_class in ('missing', 'hosting_or_proxy') or org_asn_mismatch:
                tier = min(tier, 1)
            else:
                tier = min(tier, 2)
            mod_labels.append(f'leased IP broker ({broker_name or "matched"})')

        if org_asn_mismatch:
            has_rep_flags = True
            has_broker_or_mismatch = True
            score -= 20
            tier = min(tier, 2)
            mod_labels.append('WHOIS org and ASN holder mismatch')

        if str(ip_reputation.get('asn_type') or '').lower() == 'hosting' or str(
            ip_reputation.get('company_type') or ''
        ).lower() == 'hosting':
            has_rep_flags = True
            score -= 20
            tier = min(tier, 2)
            mod_labels.append('hosting ASN')

        if ptr_class == 'hosting_or_proxy':
            has_rep_flags = True
            score -= 20
            tier = min(tier, 2)
            mod_labels.append('hosting or proxy PTR record')
        elif ptr_class == 'missing' and sources:
            score -= 5

        if geo_mismatch:
            has_rep_flags = True
            score -= 15
            tier = min(tier, 2)
            mod_labels.append('cross-source country mismatch')

        if ip_reputation.get('is_anycast') is True:
            has_rep_flags = True
            score -= 15
            tier = min(tier, 2)
            mod_labels.append('anycast address')
        if ip_reputation.get('is_satellite') is True:
            has_rep_flags = True
            score -= 15
            tier = min(tier, 2)
            mod_labels.append('satellite ISP')
        if ip_reputation.get('delisted_within_30d') is True:
            has_rep_flags = True
            score -= 15
            tier = min(tier, 2)
            mod_labels.append('recently delisted (<30d)')
        if risk_num is not None and 33 <= risk_num < 67:
            has_rep_flags = True
            score -= 15
            tier = min(tier, 2)
            mod_labels.append(f'elevated risk score {risk_num}/100')

        if len(open_ports) == 1 and 'proxy' not in shodan_tags and 'vpn' not in shodan_tags:
            score -= 15
            mod_labels.append(f'open proxy port {open_ports[0]}')

        if isinstance(conc_density, (int, float)) and not isinstance(conc_density, bool) and conc_density >= 0.7:
            has_rep_flags = True
            score -= 20
            tier = min(tier, 2)
            mod_labels.append(f'high proxy concentration ({conc_density:.2f})')

        if mod_labels:
            recs.append(
                f'IP intelligence noted caution signals ({", ".join(mod_labels)}); prefer a residential ISP exit for strict targets.'
            )

        # Positive trust bonuses (only when zero hard rejects and zero broker/mismatch flags)
        if not hard_reject and not has_broker_or_mismatch:
            if ptr_class in ('residential', 'mobile'):
                score += 3
            if str(ip_reputation.get('asn_type') or '').lower() == 'isp' or ip_reputation.get('is_mobile') is True:
                score += 2
            if scheme == 'socks5' and supports_udp is True and supports_quic is True:
                score += 3

    # Cap at A unless SOCKS5 + UDP + clean RTT (< 1.8) + no JA4T mismatch + clean intel are confirmed
    if tier == 4:
        has_full_a_plus = (
            scheme == 'socks5'
            and supports_udp is True
            and supports_quic is not False
            and ja4t_mismatch is not True
            and server_proxy_suspected is not True
            and exit_ip_mismatch is not True
            and not has_rep_flags
            and (rtt_ratio is None or rtt_ratio < 1.8)
            and (exit_tcp_os in ('windows', 'macos', 'linux') or rtt_ratio is not None)
        )
        if not has_full_a_plus:
            tier = 3

    # Enforce monotonic score <-> grade agreement
    score = max(1, min(100, min(score, score_cap)))
    if tier == 3:
        score = min(score, 89)
    elif tier == 2:
        score = min(score, 74)
    elif tier == 1:
        score = min(score, 49)

    if score >= 90 and tier == 4:
        grade: ProxyStealthGrade = 'A+'
    elif score >= 75:
        grade = 'A'
    elif score >= 50:
        grade = 'B'
    else:
        grade = 'C'
    return score, grade, recs


def _compute_proxy_stealth_grade(
    *,
    ok: bool,
    scheme: str,
    supports_socks5: Optional[bool],
    supports_udp: Optional[bool],
    supports_quic: Optional[bool],
    target_os: Optional[str],
    exit_tcp_os: Optional[ExitTcpOs],
    ja4t_mismatch: Optional[bool],
    rtt_ratio: Optional[float],
    server_proxy_suspected: Optional[bool] = None,
    exit_ip_mismatch: Optional[bool] = None,
    estimated_rtt_ms: Optional[int] = None,
    ip_reputation: Optional[Mapping[str, Any]] = None,
) -> Tuple[ProxyStealthGrade, List[str]]:
    _, grade, recs = _compute_proxy_stealth_score_and_grade(
        ok=ok,
        scheme=scheme,
        supports_socks5=supports_socks5,
        supports_udp=supports_udp,
        supports_quic=supports_quic,
        target_os=target_os,
        exit_tcp_os=exit_tcp_os,
        ja4t_mismatch=ja4t_mismatch,
        rtt_ratio=rtt_ratio,
        server_proxy_suspected=server_proxy_suspected,
        exit_ip_mismatch=exit_ip_mismatch,
        estimated_rtt_ms=estimated_rtt_ms,
        ip_reputation=ip_reputation,
    )
    return grade, recs


def preflight_proxy(
    proxy: ProxyInput,
    *,
    timeout: float = 10.0,
    expected_country: Optional[str] = None,
    geoip_db: Optional[str] = None,
    probe_url: Optional[str] = None,
    probe_fn: Optional[Callable[[str, float], str]] = None,
    probe_socks5: bool = False,
    socks5_probe_fn: Optional[Callable[..., Union[Tuple[bool, bool], Tuple[bool, bool, Optional[bool]]]]] = None,
    probe_stealth: bool = False,
    target_os: Optional[str] = None,
    stealth_probe_url: Optional[str] = None,
    stealth_probe_fn: Optional[Callable[[str, float], Mapping[str, Any]]] = None,
    probe_udp_stun: bool = False,
    udp_stun_target: Optional[Tuple[str, int]] = None,
    probe_ip_intel: bool = False,
    ip_intel_fn: Optional[Callable[[str, float], Mapping[str, Any]]] = None,
    ipapi_is_key: Optional[str] = None,
    spur_token: Optional[str] = None,
    ipinfo_token: Optional[str] = None,
    synthient_key: Optional[str] = None,
    ip2proxy_key: Optional[str] = None,
    _is_l3_tunnel: bool = False,
) -> ProxyPreflightResult:
    """Probe an HTTP(S) or SOCKS5 proxy before browser launch.

    Measures round-trip latency (ms), exit IP, GeoIP country & timezone (when
    the GeoIP database is installed), non-public/CGNAT leak status, and
    auto-recommends ``network_profile`` (``"broadband"``, ``"5g"``, ``"4g"``,
    ``"3g"``, or ``"2g"``), returning actionable diagnostics on failure.
    When ``probe_stealth=True``, also grades Layer 4 ``JA4T`` OS alignment,
    ``TLS/TCP`` split-relay RTT ratio, and ``SOCKS5`` + ``UDP ASSOCIATE`` +
    optional STUN/QUIC reachability.
    """
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or timeout <= 0:
        raise ValueError(f'timeout must be a positive number of seconds, got {timeout!r}')

    resolved_target_os = _normalize_target_os(target_os)
    if probe_stealth and resolved_target_os is None:
        resolved_target_os = OS_NAMES.get(OS_NAME, 'windows')  # type: ignore[assignment]

    expected_cc = expected_country.strip().upper() if isinstance(expected_country, str) and expected_country.strip() else None
    safe_proxy_str = redact_proxy_url(proxy)
    fail_grade: Optional[ProxyStealthGrade] = 'F' if probe_stealth else None
    fail_recs: List[str] = (
        ['Replace or repair the unreachable or leaking proxy before launching a browser session.']
        if probe_stealth
        else []
    )

    if not proxy or (isinstance(proxy, str) and not proxy.strip()):
        return ProxyPreflightResult(
            ok=False,
            proxy='',
            scheme='',
            authenticated=False,
            expected_country=expected_cc,
            target_os=resolved_target_os,
            stealth_grade=fail_grade,
            recommendations=list(fail_recs),
            error_code='invalid_proxy',
            diagnosis='Proxy configuration is empty.',
            remediation='Pass a proxy URL such as "socks5://user:pass@host:1080" or "http://user:pass@host:8080".',
        )

    # Handle managed userspace WireGuard / AmneziaWG tunnels before URL parsing
    # (dict configs such as {"type": "wireguard", "config": ...} have no "server").
    if is_tunnel_proxy(proxy):
        is_anytls = is_anytls_proxy(proxy)
        owned_tunnel: Optional[WireGuardTunnel] = None
        try:
            if isinstance(proxy, WireGuardTunnel):
                tunnel_obj = proxy
                if not tunnel_obj.is_running:
                    tunnel_obj.start()
                    owned_tunnel = tunnel_obj
            else:
                tun_cfg, tunnel_opts = extract_tunnel_spec(proxy)
                tunnel_opts.pop('prefer_amneziawg', None)
                owned_tunnel = WireGuardTunnel(tun_cfg, **tunnel_opts).start()
                tunnel_obj = owned_tunnel
        except TunnelBinaryNotFoundError as exc:
            return ProxyPreflightResult(
                ok=False,
                proxy=safe_proxy_str,
                scheme='anytls' if is_anytls else 'wireguard',
                authenticated=False,
                expected_country=expected_cc,
                target_os=resolved_target_os,
                stealth_grade=fail_grade,
                recommendations=[str(exc)] if probe_stealth else [],
                is_l3_tunnel=not is_anytls,
                error_code='tunnel_binary_missing',
                diagnosis=str(exc),
                remediation=(
                    'Install sing-box or mihomo on PATH.'
                    if is_anytls
                    else 'Install wireproxy, sing-box, xray, or mihomo (or wireproxy-awg for AmneziaWG) on PATH.'
                ),
            )
        except WireGuardConfigError as exc:
            return ProxyPreflightResult(
                ok=False,
                proxy=safe_proxy_str,
                scheme='anytls' if is_anytls else 'wireguard',
                authenticated=False,
                expected_country=expected_cc,
                target_os=resolved_target_os,
                stealth_grade=fail_grade,
                recommendations=list(fail_recs),
                is_l3_tunnel=not is_anytls,
                error_code='invalid_proxy',
                diagnosis=f'Invalid {"AnyTLS" if is_anytls else "WireGuard"} configuration: {exc}',
                remediation=(
                    'Check anytls://password@host:port/?sni=...&insecure=... parameters.'
                    if is_anytls
                    else 'Check PrivateKey, Address, [Peer] PublicKey, Endpoint, and AllowedIPs in the config.'
                ),
            )
        except TunnelError as exc:
            return ProxyPreflightResult(
                ok=False,
                proxy=safe_proxy_str,
                scheme='wireguard',
                authenticated=False,
                expected_country=expected_cc,
                target_os=resolved_target_os,
                stealth_grade=fail_grade,
                recommendations=list(fail_recs),
                is_l3_tunnel=True,
                error_code='tunnel_failed',
                diagnosis=str(exc),
                remediation='Verify the WireGuard endpoint is reachable over UDP and keys are valid.',
            )
        try:
            res = preflight_proxy(
                tunnel_obj.proxy,
                timeout=timeout,
                expected_country=expected_country,
                geoip_db=geoip_db,
                probe_url=probe_url,
                probe_fn=probe_fn,
                probe_socks5=probe_socks5,
                socks5_probe_fn=socks5_probe_fn,
                probe_stealth=probe_stealth,
                target_os=target_os,
                stealth_probe_url=stealth_probe_url,
                stealth_probe_fn=stealth_probe_fn,
                probe_udp_stun=probe_udp_stun,
                udp_stun_target=udp_stun_target,
                probe_ip_intel=probe_ip_intel,
                ip_intel_fn=ip_intel_fn,
                ipapi_is_key=ipapi_is_key,
                spur_token=spur_token,
                ipinfo_token=ipinfo_token,
                synthient_key=synthient_key,
                ip2proxy_key=ip2proxy_key,
                _is_l3_tunnel=True,
            )
            res.proxy = safe_proxy_str
            res.tunnel_backend = tunnel_obj.backend
            res.is_l3_tunnel = True
            return res
        finally:
            if owned_tunnel is not None:
                owned_tunnel.stop()

    try:
        norm = normalize_proxy(proxy)
    except Exception as exc:
        return ProxyPreflightResult(
            ok=False,
            proxy=safe_proxy_str,
            scheme='',
            authenticated=False,
            expected_country=expected_cc,
            target_os=resolved_target_os,
            stealth_grade=fail_grade,
            recommendations=list(fail_recs),
            error_code='invalid_proxy',
            diagnosis=f'Malformed proxy configuration: {exc}',
            remediation='Use scheme://[user:pass@]host:port with http, https, or socks5.',
        )

    server = str((norm or {}).get('server') or '').strip()
    authenticated = bool((norm or {}).get('username') or (norm or {}).get('password'))
    if not server:
        return ProxyPreflightResult(
            ok=False,
            proxy=safe_proxy_str,
            scheme='',
            authenticated=authenticated,
            expected_country=expected_cc,
            target_os=resolved_target_os,
            stealth_grade=fail_grade,
            recommendations=list(fail_recs),
            error_code='invalid_proxy',
            diagnosis='Proxy server URL is missing.',
            remediation='Set `server` to "http://host:port" or "socks5://host:port".',
        )

    raw_with_scheme = server if '://' in server else f'http://{server}'
    parsed = urlsplit(raw_with_scheme)
    scheme = parsed.scheme.lower()
    if scheme == 'socks5h':
        scheme = 'socks5'
    elif scheme == 'masque':
        scheme = 'quic'
    if scheme not in ('http', 'https', 'socks5', 'quic'):
        return ProxyPreflightResult(
            ok=False,
            proxy=safe_proxy_str,
            scheme=scheme,
            authenticated=authenticated,
            expected_country=expected_cc,
            target_os=resolved_target_os,
            stealth_grade=fail_grade,
            recommendations=list(fail_recs),
            error_code='invalid_proxy',
            diagnosis=f"Unsupported proxy scheme '{scheme}://'.",
            remediation='Use http://, https://, socks5://, quic:// (MASQUE), or wg:// (WireGuard).',
        )
    if not parsed.hostname:
        return ProxyPreflightResult(
            ok=False,
            proxy=safe_proxy_str,
            scheme=scheme,
            authenticated=authenticated,
            expected_country=expected_cc,
            target_os=resolved_target_os,
            stealth_grade=fail_grade,
            recommendations=list(fail_recs),
            error_code='invalid_proxy',
            diagnosis='Proxy URL is missing a hostname.',
            remediation='Specify a valid proxy hostname or IP address and port.',
        )
    try:
        _ = parsed.port
    except ValueError:
        return ProxyPreflightResult(
            ok=False,
            proxy=safe_proxy_str,
            scheme=scheme,
            authenticated=authenticated,
            expected_country=expected_cc,
            target_os=resolved_target_os,
            stealth_grade=fail_grade,
            recommendations=list(fail_recs),
            error_code='invalid_proxy',
            diagnosis='Proxy URL has an invalid port number.',
            remediation='Specify a TCP port between 1 and 65535.',
        )

    if scheme == 'socks5' and authenticated:
        # normalize_proxy() already percent-decoded username and password once.
        user_val = str((norm or {}).get('username') or '')
        pass_val = str((norm or {}).get('password') or '')
        if len(user_val.encode('utf-8')) > 255 or (pass_val and len(pass_val.encode('utf-8')) > 255):
            return ProxyPreflightResult(
                ok=False,
                proxy=safe_proxy_str,
                scheme=scheme,
                authenticated=True,
                expected_country=expected_cc,
                target_os=resolved_target_os,
                stealth_grade=fail_grade,
                recommendations=list(fail_recs),
                error_code='invalid_proxy',
                diagnosis='SOCKS5 username or password exceeds RFC 1929 255-byte limit.',
                remediation='Shorten SOCKS5 credentials to 1-255 UTF-8 bytes or switch to HTTP proxy transport.',
            )
        # Validate canonical host:port parsing
        try:
            socks5_proxy_key(server)
        except Exception as exc:
            return ProxyPreflightResult(
                ok=False,
                proxy=safe_proxy_str,
                scheme=scheme,
                authenticated=True,
                expected_country=expected_cc,
                target_os=resolved_target_os,
                stealth_grade=fail_grade,
                recommendations=list(fail_recs),
                error_code='invalid_proxy',
                diagnosis=f'Invalid SOCKS5 endpoint: {exc}',
                remediation='Specify a valid host:port for the SOCKS5 proxy.',
            )

    try:
        proxy_str = Proxy(**(norm or {})).as_string()
        if scheme == 'socks5' and proxy_str.startswith('socks5://'):
            # socks5h ensures remote DNS resolution over SOCKS5 during preflight, matching Chromium.
            requests_proxy_str = 'socks5h://' + proxy_str[len('socks5://') :]
        else:
            requests_proxy_str = proxy_str
    except Exception as exc:
        return ProxyPreflightResult(
            ok=False,
            proxy=safe_proxy_str,
            scheme=scheme,
            authenticated=authenticated,
            expected_country=expected_cc,
            target_os=resolved_target_os,
            stealth_grade=fail_grade,
            recommendations=list(fail_recs),
            error_code='invalid_proxy',
            diagnosis=f'Could not build proxy URL: {exc}',
            remediation='Check proxy server, username, and password formatting.',
        )

    do_socks5_probe = bool(probe_socks5 or probe_stealth)
    suppress_default_external = _is_loopback_url(probe_url)
    effective_stun_target = (
        (udp_stun_target or DEFAULT_UDP_STUN_TARGET)
        if (probe_udp_stun and not (udp_stun_target is None and suppress_default_external))
        else None
    )

    def _invoke_s5_probe(eff_port: int) -> Tuple[bool, bool, Optional[bool], Optional[float]]:
        if socks5_probe_fn is not None:
            out = socks5_probe_fn(
                parsed.hostname,
                eff_port,
                (norm or {}).get('username'),
                (norm or {}).get('password'),
                float(timeout),
            )
            if len(out) >= 4:
                return (
                    bool(out[0]),
                    bool(out[1]),
                    (bool(out[2]) if out[2] is not None else None),
                    (round(float(out[3]), 2) if isinstance(out[3], (int, float)) and not isinstance(out[3], bool) and out[3] > 0 else None),
                )
            if len(out) == 3:
                return bool(out[0]), bool(out[1]), (bool(out[2]) if out[2] is not None else None), None
            return bool(out[0]), bool(out[1]), None, None
        return _probe_socks5_udp_capability_full(
            parsed.hostname,
            eff_port,
            (norm or {}).get('username'),
            (norm or {}).get('password'),
            float(timeout),
            udp_target=effective_stun_target,
        )

    if scheme == 'quic' and probe_fn is None:
        masque_fix = (
            'Chromium 158 supports quic:// MASQUE proxies natively; pass a custom probe_fn '
            'or use a local HTTP/SOCKS5 bridge for Python exit-IP preflight.'
        )
        return ProxyPreflightResult(
            ok=False,
            proxy=safe_proxy_str,
            scheme='quic',
            authenticated=authenticated,
            expected_country=expected_cc,
            supports_quic=True,
            target_os=resolved_target_os,
            stealth_grade=None,
            recommendations=[masque_fix] if probe_stealth else [],
            error_code='masque_probe_unsupported',
            diagnosis='MASQUE (quic://) proxy URL is valid, but direct Python requests cannot speak HTTP/3 CONNECT-UDP.',
            remediation=masque_fix,
        )

    urls = (probe_url,) if probe_url else DEFAULT_PROXY_PROBE_URLS
    started = time.perf_counter()
    try:
        if probe_fn is not None:
            raw_ip = str(probe_fn(proxy_str, float(timeout))).strip()
        else:
            raw_ip = _probe_exit_ip_via_requests(requests_proxy_str, float(timeout), urls, scheme=scheme)
    except BaseException as exc:
        elapsed_ms = round((time.perf_counter() - started) * 1000.0, 1)
        code, diag, fix = _classify_proxy_exception(exc, scheme, authenticated)
        supports_s5: Optional[bool] = None
        supports_udp_val: Optional[bool] = None
        supports_quic_val: Optional[bool] = None
        rec_scheme: Optional[str] = None
        rec_proxy: Optional[str] = None
        if do_socks5_probe and code == 'tunnel_failed' and scheme in ('http', 'https'):
            eff_port = parsed.port if parsed.port is not None else _DEFAULT_SCHEME_PORTS.get(scheme, 80)
            s5_ok, udp_ok, quic_ok, _ = _invoke_s5_probe(eff_port)
            supports_s5 = bool(s5_ok)
            supports_udp_val = bool(udp_ok)
            supports_quic_val = quic_ok
            if supports_s5:
                rec_scheme = 'socks5'
                rec_proxy = redact_proxy_url(upgrade_proxy_scheme(proxy, 'socks5'))
                udp_note = ' with UDP ASSOCIATE' if supports_udp_val else ''
                diag = f'{diag} Endpoint responded to SOCKS5{udp_note} on the same port.'
                fix = 'Switch proxy scheme from http:// to socks5:// (e.g. upgrade_proxy_scheme(proxy, "socks5")).'
                if probe_stealth:
                    fail_recs = [fix]
        return ProxyPreflightResult(
            ok=False,
            proxy=safe_proxy_str,
            scheme=scheme,
            authenticated=authenticated,
            latency_ms=elapsed_ms,
            expected_country=expected_cc,
            supports_socks5=supports_s5,
            supports_udp=supports_udp_val,
            supports_quic=supports_quic_val,
            recommended_scheme=rec_scheme,
            recommended_proxy=rec_proxy,
            target_os=resolved_target_os,
            stealth_score=0 if probe_stealth else None,
            stealth_grade=fail_grade,
            recommendations=list(fail_recs),
            error_code=code,
            diagnosis=diag,
            remediation=fix,
        )

    latency_ms = round((time.perf_counter() - started) * 1000.0, 1)
    est_rtt_ms = estimate_tunnel_rtt_ms(latency_ms)

    if not (valid_ipv4(raw_ip) or valid_ipv6(raw_ip)):
        return ProxyPreflightResult(
            ok=False,
            proxy=safe_proxy_str,
            scheme=scheme,
            authenticated=authenticated,
            latency_ms=latency_ms,
            estimated_rtt_ms=est_rtt_ms,
            expected_country=expected_cc,
            target_os=resolved_target_os,
            stealth_grade=fail_grade,
            recommendations=list(fail_recs),
            error_code='invalid_exit_ip',
            diagnosis='Proxy returned a non-IP response (possible captive portal or HTML error page).',
            remediation='Verify the proxy allows HTTPS CONNECT / outbound traffic without intercepting responses.',
        )

    ip_obj = ipaddress.ip_address(raw_ip)
    ip_ver = 4 if isinstance(ip_obj, ipaddress.IPv4Address) else 6
    non_public = is_non_public_ip(raw_ip)
    net_profile = recommend_network_profile(latency_ms)

    if non_public:
        return ProxyPreflightResult(
            ok=False,
            proxy=safe_proxy_str,
            scheme=scheme,
            authenticated=authenticated,
            latency_ms=latency_ms,
            estimated_rtt_ms=est_rtt_ms,
            exit_ip=raw_ip,
            ip_version=ip_ver,
            is_public_ip=False,
            non_public_leak=True,
            expected_country=expected_cc,
            network_profile=net_profile,
            target_os=resolved_target_os,
            stealth_grade=fail_grade,
            recommendations=list(fail_recs),
            error_code='non_public_ip',
            diagnosis=f"Proxy resolved to non-public/CGNAT address '{raw_ip}' (loopback/RFC1918/CGNAT/ULA).",
            remediation='Ensure the proxy routes traffic to a public internet egress IP rather than an internal or CGNAT interface.',
        )

    supports_socks5_res: Optional[bool] = True if scheme == 'socks5' else None
    supports_udp_res: Optional[bool] = None
    supports_quic_res: Optional[bool] = None
    udp_rtt_res: Optional[float] = None
    if do_socks5_probe:
        eff_port = parsed.port if parsed.port is not None else _DEFAULT_SCHEME_PORTS.get(scheme, 80)
        s5_ok, udp_ok, quic_ok, udp_rtt_val = _invoke_s5_probe(eff_port)
        supports_socks5_res = True if scheme == 'socks5' else bool(s5_ok)
        supports_udp_res = bool(udp_ok)
        supports_quic_res = quic_ok if supports_udp_res else (False if effective_stun_target is not None else None)
        if supports_quic_res is True and udp_rtt_val is not None and udp_rtt_val > 0:
            udp_rtt_res = round(float(udp_rtt_val), 2)

    rec_scheme_res = 'socks5' if supports_socks5_res is True else scheme
    rec_proxy_res = (
        redact_proxy_url(upgrade_proxy_scheme(proxy, 'socks5'))
        if rec_scheme_res == 'socks5' and scheme != 'socks5'
        else safe_proxy_str
    )

    exit_tcp_os_res: Optional[ExitTcpOs] = None
    ja4t_res: Optional[str] = None
    ja4t_mismatch_res: Optional[bool] = None
    tcp_rtt_res: Optional[float] = None
    tls_rtt_res: Optional[float] = None
    rtt_ratio_res: Optional[float] = None
    server_proxy_suspected_res: Optional[bool] = None
    exit_ip_mismatch_res: Optional[bool] = None
    ip_reputation_res: Optional[Dict[str, Any]] = None
    stealth_score_res: Optional[int] = None
    stealth_grade_res: Optional[ProxyStealthGrade] = None
    stealth_recs: List[str] = []

    if probe_stealth:
        telemetry: Optional[Mapping[str, Any]] = None
        eff_stealth_url = stealth_probe_url or DEFAULT_STEALTH_PROBE_URL
        try:
            if stealth_probe_fn is not None:
                telemetry = stealth_probe_fn(proxy_str, float(timeout))
            elif probe_fn is None and not (stealth_probe_url is None and suppress_default_external):
                telemetry = _probe_stealth_telemetry_default(
                    proxy_str,
                    eff_stealth_url,
                    float(timeout),
                    include_local_tcp_rtt=not _is_l3_tunnel,
                )
        except BaseException:
            telemetry = None

        if isinstance(telemetry, Mapping):
            exit_tcp_os_res, ja4t_res = infer_exit_tcp_os(telemetry)
            tel_ip = _extract_telemetry_exit_ip(telemetry)
            if tel_ip is not None:
                exit_ip_mismatch_res = tel_ip != raw_ip
            timing_block = telemetry.get('timing') if isinstance(telemetry.get('timing'), Mapping) else {}
            raw_srv_tcp = timing_block.get('tcp_min_rtt_ms')
            if not (isinstance(raw_srv_tcp, (int, float)) and not isinstance(raw_srv_tcp, bool) and raw_srv_tcp > 0):
                raw_srv_tcp = timing_block.get('tcp_handshake_rtt_ms')
            raw_srv_tls = timing_block.get('tls_rtt_ms')
            if (
                isinstance(raw_srv_tcp, (int, float))
                and not isinstance(raw_srv_tcp, bool)
                and raw_srv_tcp > 0
                and isinstance(raw_srv_tls, (int, float))
                and not isinstance(raw_srv_tls, bool)
                and raw_srv_tls > 0
            ):
                tcp_rtt_res = round(float(raw_srv_tcp), 2)
                tls_rtt_res = round(float(raw_srv_tls), 2)
            else:
                raw_tcp_rtt = telemetry.get('tcp_rtt_ms') if 'tcp_rtt_ms' in telemetry else telemetry.get('tcpRttMs')
                raw_tls_rtt = telemetry.get('tls_rtt_ms') if 'tls_rtt_ms' in telemetry else telemetry.get('tlsRttMs')
                if isinstance(raw_tcp_rtt, (int, float)) and not isinstance(raw_tcp_rtt, bool) and raw_tcp_rtt > 0:
                    tcp_rtt_res = round(float(raw_tcp_rtt), 2)
                if isinstance(raw_tls_rtt, (int, float)) and not isinstance(raw_tls_rtt, bool) and raw_tls_rtt > 0:
                    tls_rtt_res = round(float(raw_tls_rtt), 2)
            if tcp_rtt_res is not None and tls_rtt_res is not None and tcp_rtt_res > 0:
                rtt_ratio_res = round(tls_rtt_res / tcp_rtt_res, 2)
            if isinstance(timing_block.get('proxy_suspected'), bool):
                server_proxy_suspected_res = timing_block['proxy_suspected']
            elif isinstance(telemetry.get('proxy_suspected'), bool):
                server_proxy_suspected_res = telemetry['proxy_suspected']
            elif isinstance(telemetry.get('proxySuspected'), bool):
                server_proxy_suspected_res = telemetry['proxySuspected']
            if supports_quic_res is None and isinstance(telemetry.get('supports_quic'), bool):
                supports_quic_res = telemetry['supports_quic']
        else:
            exit_tcp_os_res = 'unknown'

        if resolved_target_os and exit_tcp_os_res in ('windows', 'macos', 'linux'):
            ja4t_mismatch_res = exit_tcp_os_res != resolved_target_os
        elif exit_tcp_os_res == 'unknown':
            ja4t_mismatch_res = None

    # Calibrate single-hop estimated_rtt_ms and network_profile:
    # priority 1: STUN UDP single RTT, priority 2: TLS handshake RTT, priority 3: cold probe fallback.
    if udp_rtt_res is not None and udp_rtt_res > 0:
        est_rtt_ms = estimate_tunnel_rtt_ms(latency_ms, single_rtt_ms=udp_rtt_res)
        net_profile = recommend_network_profile(udp_rtt_res, cold_tunnel=False)
    elif tls_rtt_res is not None and tls_rtt_res > 0:
        est_rtt_ms = estimate_tunnel_rtt_ms(latency_ms, single_rtt_ms=tls_rtt_res)
        net_profile = recommend_network_profile(tls_rtt_res, cold_tunnel=False)

    if probe_ip_intel:
        try:
            if ip_intel_fn is not None:
                raw_rep = ip_intel_fn(raw_ip, float(timeout))
                if isinstance(raw_rep, Mapping):
                    ip_reputation_res = _normalize_ip_reputation(raw_ip, raw_rep)
            elif probe_fn is None and not _is_loopback_url(probe_url) and not _is_doc_ip(raw_ip):
                ip_reputation_res = probe_ip_reputation(
                    raw_ip,
                    timeout=min(float(timeout), 5.0),
                    ipapi_is_key=ipapi_is_key,
                    spur_token=spur_token,
                    ipinfo_token=ipinfo_token,
                    synthient_key=synthient_key,
                    ip2proxy_key=ip2proxy_key,
                )
        except BaseException:
            ip_reputation_res = None

    country: Optional[str] = None
    tz_name: Optional[str] = None
    locale_tag: Optional[str] = None
    geoip_avail = False

    try:
        mmdb_ready = (
            geoip_db is not None
            or get_geolocation is not _orig_get_geolocation
            or (ALLOW_GEOIP and get_mmdb_path().exists())
        )
        if mmdb_ready:
            geo = get_geolocation(raw_ip, geoip_db=geoip_db)
            geoip_avail = True
            if getattr(geo, 'locale', None) is not None:
                region = getattr(geo.locale, 'region', None)
                lang = getattr(geo.locale, 'language', None)
                country = str(region).upper() if region else None
                if lang and region:
                    locale_tag = f'{lang}-{region}'
                elif lang:
                    locale_tag = str(lang)
            tz_val = getattr(geo, 'timezone', None)
            tz_name = str(tz_val) if tz_val else None
    except (UnknownIPLocation, UnknownTerritory, InvalidLocale, FileNotFoundError):
        geoip_avail = bool(ALLOW_GEOIP and get_mmdb_path().exists())
    except Exception:
        geoip_avail = False

    country_match: Optional[bool] = None
    if expected_cc is not None and country is not None:
        country_match = country == expected_cc
        if not country_match:
            mismatch_fix = f'Select a proxy exit node in {expected_cc} or update expected_country.'
            return ProxyPreflightResult(
                ok=False,
                proxy=safe_proxy_str,
                scheme=scheme,
                authenticated=authenticated,
                latency_ms=latency_ms,
                estimated_rtt_ms=est_rtt_ms,
                exit_ip=raw_ip,
                ip_version=ip_ver,
                is_public_ip=True,
                non_public_leak=False,
                country=country,
                timezone=tz_name,
                locale=locale_tag,
                expected_country=expected_cc,
                country_match=False,
                geoip_available=geoip_avail,
                network_profile=net_profile,
                supports_socks5=supports_socks5_res,
                supports_udp=supports_udp_res,
                supports_quic=supports_quic_res,
                udp_rtt_ms=udp_rtt_res,
                recommended_scheme=rec_scheme_res,
                recommended_proxy=rec_proxy_res,
                target_os=resolved_target_os,
                exit_tcp_os=exit_tcp_os_res,
                ja4t=ja4t_res,
                ja4t_mismatch=ja4t_mismatch_res,
                tcp_rtt_ms=tcp_rtt_res,
                tls_rtt_ms=tls_rtt_res,
                rtt_ratio=rtt_ratio_res,
                server_proxy_suspected=server_proxy_suspected_res,
                exit_ip_mismatch=exit_ip_mismatch_res,
                ip_reputation=ip_reputation_res,
                stealth_score=0 if probe_stealth else None,
                stealth_grade='F' if probe_stealth else None,
                recommendations=[mismatch_fix] if probe_stealth else [],
                error_code='country_mismatch',
                diagnosis=f'Proxy exits in {country}, but expected country {expected_cc}.',
                remediation=mismatch_fix,
            )

    if probe_stealth:
        stealth_score_res, stealth_grade_res, stealth_recs = _compute_proxy_stealth_score_and_grade(
            ok=True,
            scheme=scheme,
            supports_socks5=supports_socks5_res,
            supports_udp=supports_udp_res,
            supports_quic=supports_quic_res,
            target_os=resolved_target_os,
            exit_tcp_os=exit_tcp_os_res,
            ja4t_mismatch=ja4t_mismatch_res,
            rtt_ratio=rtt_ratio_res,
            server_proxy_suspected=server_proxy_suspected_res,
            exit_ip_mismatch=exit_ip_mismatch_res,
            estimated_rtt_ms=est_rtt_ms,
            ip_reputation=ip_reputation_res,
        )

    place_note = f' ({country}, {tz_name})' if country and tz_name else (f' ({country})' if country else '')
    if expected_cc is not None and country is None:
        place_note += ' [GeoIP DB unavailable; expected_country not verified]'
    upgrade_note = ''
    if scheme != 'socks5' and supports_socks5_res is True:
        udp_suffix = ' + UDP ASSOCIATE (WebRTC UDP ready)' if supports_udp_res else ''
        upgrade_note = f'; dual-stack socks5://{udp_suffix} available'
    stealth_note = ''
    if stealth_grade_res is not None:
        ratio_part = f', RTT ratio {rtt_ratio_res:.2f}' if rtt_ratio_res is not None else ''
        os_part = f', exit TCP OS={exit_tcp_os_res}' if exit_tcp_os_res else ''
        score_part = f' ({stealth_score_res}/100)' if stealth_score_res is not None else ''
        stealth_note = f' [stealth grade {stealth_grade_res}{score_part}{os_part}{ratio_part}]'

    return ProxyPreflightResult(
        ok=True,
        proxy=safe_proxy_str,
        scheme=scheme,
        authenticated=authenticated,
        latency_ms=latency_ms,
        estimated_rtt_ms=est_rtt_ms,
        exit_ip=raw_ip,
        ip_version=ip_ver,
        is_public_ip=True,
        non_public_leak=False,
        country=country,
        timezone=tz_name,
        locale=locale_tag,
        expected_country=expected_cc,
        country_match=country_match,
        geoip_available=geoip_avail,
        network_profile=net_profile,
        supports_socks5=supports_socks5_res,
        supports_udp=supports_udp_res,
        supports_quic=supports_quic_res,
        udp_rtt_ms=udp_rtt_res,
        recommended_scheme=rec_scheme_res,
        recommended_proxy=rec_proxy_res,
        target_os=resolved_target_os,
        exit_tcp_os=exit_tcp_os_res,
        ja4t=ja4t_res,
        ja4t_mismatch=ja4t_mismatch_res,
        tcp_rtt_ms=tcp_rtt_res,
        tls_rtt_ms=tls_rtt_res,
        rtt_ratio=rtt_ratio_res,
        server_proxy_suspected=server_proxy_suspected_res,
        exit_ip_mismatch=exit_ip_mismatch_res,
        ip_reputation=ip_reputation_res,
        stealth_score=stealth_score_res,
        stealth_grade=stealth_grade_res,
        recommendations=stealth_recs,
        error_code=None,
        diagnosis=(
            f'Proxy healthy via {raw_ip}{place_note} in {latency_ms}ms '
            f'(est. RTT ~{est_rtt_ms}ms, recommended network_profile={net_profile!r}){upgrade_note}{stealth_note}.'
        ),
        remediation=stealth_recs[0] if stealth_recs else None,
    )


def grade_proxy_stealth(
    proxy: ProxyInput,
    *,
    target_os: Optional[str] = None,
    timeout: float = 10.0,
    expected_country: Optional[str] = None,
    geoip_db: Optional[str] = None,
    probe_url: Optional[str] = None,
    probe_fn: Optional[Callable[[str, float], str]] = None,
    socks5_probe_fn: Optional[Callable[..., Union[Tuple[bool, bool], Tuple[bool, bool, Optional[bool]], Tuple[bool, bool, Optional[bool], Optional[float]]]]] = None,
    stealth_probe_url: Optional[str] = None,
    stealth_probe_fn: Optional[Callable[[str, float], Mapping[str, Any]]] = None,
    probe_udp_stun: bool = False,
    udp_stun_target: Optional[Tuple[str, int]] = None,
    probe_ip_intel: bool = True,
    ip_intel_fn: Optional[Callable[[str, float], Mapping[str, Any]]] = None,
    ipapi_is_key: Optional[str] = None,
    spur_token: Optional[str] = None,
    ipinfo_token: Optional[str] = None,
    synthient_key: Optional[str] = None,
    ip2proxy_key: Optional[str] = None,
) -> ProxyPreflightResult:
    """Dedicated helper that runs :func:`preflight_proxy` with ``probe_stealth=True``,
    ``probe_socks5=True``, and ``probe_ip_intel=True`` enabled.
    """
    return preflight_proxy(
        proxy,
        timeout=timeout,
        expected_country=expected_country,
        geoip_db=geoip_db,
        probe_url=probe_url,
        probe_fn=probe_fn,
        probe_socks5=True,
        socks5_probe_fn=socks5_probe_fn,
        probe_stealth=True,
        target_os=target_os,
        stealth_probe_url=stealth_probe_url,
        stealth_probe_fn=stealth_probe_fn,
        probe_udp_stun=probe_udp_stun,
        udp_stun_target=udp_stun_target,
        probe_ip_intel=probe_ip_intel,
        ip_intel_fn=ip_intel_fn,
        ipapi_is_key=ipapi_is_key,
        spur_token=spur_token,
        ipinfo_token=ipinfo_token,
        synthient_key=synthient_key,
        ip2proxy_key=ip2proxy_key,
    )


def parse_proxy_list_text(text: str) -> List[str]:
    """Parse newline-separated proxy entries from a ``.txt`` list, ignoring
    blank lines and ``#`` comments, and rewriting ``host:port:user:pass``
    shorthand into ``http://user:pass@host:port`` with percent-encoded credentials.
    """
    from urllib.parse import quote

    entries: List[str] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith('#'):
            continue
        if '://' not in line and '@' not in line:
            parts = line.split(':')
            if len(parts) == 4 and parts[1].isdigit():
                host, port, user, pw = parts
                entries.append(f'http://{quote(user, safe="")}:{quote(pw, safe="")}@{host}:{port}')
                continue
        entries.append(line)
    return entries


# ---------------------------------------------------------------------------
# 4. Concurrent Proxy Pool Ranker (rank_proxies / select_best_proxy)
# ---------------------------------------------------------------------------


@dataclass
class ProxyPoolEntry:
    """Ranked proxy candidate emitted by :func:`rank_proxies`.

    Credentials are never included in :meth:`to_dict` or ``repr()``; call
    :meth:`launch_proxy` only when passing the chosen exit to Crimson.
    """

    rank: int
    eligible: bool
    reject_reasons: List[str]
    stealth_score: int
    stealth_grade: ProxyStealthGrade
    proxy: str
    recommended_scheme: str
    result: ProxyPreflightResult
    _raw_proxy: ProxyInput = field(repr=False, compare=False, default='')

    def launch_proxy(self) -> ProxyInput:
        """Return the unredacted (and auto-upgraded if applicable) proxy input."""
        return self._raw_proxy

    def launchProxy(self) -> ProxyInput:
        """camelCase alias of :meth:`launch_proxy` for TypeScript SDK parity."""
        return self._raw_proxy

    @property
    def rejectReasons(self) -> List[str]:
        return list(self.reject_reasons)

    @property
    def stealthScore(self) -> int:
        return self.stealth_score

    @property
    def stealthGrade(self) -> ProxyStealthGrade:
        return self.stealth_grade

    @property
    def recommendedScheme(self) -> str:
        return self.recommended_scheme

    def to_dict(self) -> Dict[str, Any]:
        return {
            'rank': self.rank,
            'eligible': self.eligible,
            'reject_reasons': list(self.reject_reasons),
            'stealth_score': self.stealth_score,
            'stealth_grade': self.stealth_grade,
            'proxy': self.proxy,
            'recommended_scheme': self.recommended_scheme,
            'result': self.result.to_dict(),
        }

    def toJSON(self) -> Dict[str, Any]:
        """camelCase alias of :meth:`to_dict` for TypeScript SDK parity."""
        return self.to_dict()


def _evaluate_pool_eligibility(
    res: ProxyPreflightResult,
    *,
    min_grade: str,
    require_quic: bool,
    allow_broker: bool,
    allow_flagged_ip: bool,
) -> List[str]:
    reasons: List[str] = []
    if not res.ok:
        reasons.append(res.error_code or 'probe_failed')
        return reasons

    grade = res.stealth_grade or 'F'
    min_rank = _GRADE_RANK.get(min_grade, 2)
    if _GRADE_RANK.get(grade, 0) < min_rank:
        reasons.append(f'grade_below_{min_grade}')

    if require_quic and res.supports_quic is not True:
        reasons.append('quic_unavailable')

    rep = res.ip_reputation if isinstance(res.ip_reputation, Mapping) else None
    if rep is not None:
        if not allow_broker and rep.get('leased_broker_match'):
            reasons.append('leased_broker_subnet')
        if not allow_flagged_ip:
            spur_risks = {str(r).upper() for r in (rep.get('spur_risks') or [])}
            hard_flag = (
                rep.get('is_tor') is True
                or rep.get('is_abuser') is True
                or rep.get('is_proxy') is True
                or rep.get('is_relay') is True
                or rep.get('is_vpn') is True
                or rep.get('is_datacenter') is True
                or rep.get('is_compromised') is True
                or str(rep.get('rpki_status') or '').lower() == 'invalid'
                or bool(spur_risks & _HARD_SPUR_RISKS)
                or bool(rep.get('client_proxies'))
            )
            if hard_flag:
                reasons.append('flagged_ip')

    return reasons


def rank_proxies(
    proxies: Union[Sequence[ProxyInput], str, Path],
    *,
    target_os: Optional[str] = None,
    expected_country: Optional[str] = None,
    min_grade: ProxyStealthGrade = 'B',
    require_quic: bool = False,
    allow_broker: bool = False,
    allow_flagged_ip: bool = False,
    upgrade_socks5: bool = True,
    max_concurrency: int = 8,
    top: Optional[int] = None,
    timeout: float = 10.0,
    geoip_db: Optional[str] = None,
    probe_url: Optional[str] = None,
    probe_fn: Optional[Callable[[str, float], str]] = None,
    socks5_probe_fn: Optional[Callable[..., Union[Tuple[bool, bool], Tuple[bool, bool, Optional[bool]], Tuple[bool, bool, Optional[bool], Optional[float]]]]] = None,
    stealth_probe_url: Optional[str] = None,
    stealth_probe_fn: Optional[Callable[[str, float], Mapping[str, Any]]] = None,
    probe_udp_stun: bool = False,
    udp_stun_target: Optional[Tuple[str, int]] = None,
    probe_stealth: bool = True,
    probe_ip_intel: bool = True,
    ip_intel_fn: Optional[Callable[[str, float], Mapping[str, Any]]] = None,
    ipapi_is_key: Optional[str] = None,
    spur_token: Optional[str] = None,
    ipinfo_token: Optional[str] = None,
    synthient_key: Optional[str] = None,
    ip2proxy_key: Optional[str] = None,
) -> List[ProxyPoolEntry]:
    """Concurrently probe, filter, and rank a proxy list or `.txt` file.

    Returns :class:`ProxyPoolEntry` objects sorted best-first with all proxy
    credentials redacted in ``to_dict()`` and ``repr()``.
    """
    norm_min_grade = str(min_grade or 'B').strip().upper()
    if norm_min_grade not in _GRADE_RANK or norm_min_grade == 'F':
        raise ValueError(f"min_grade must be 'A+', 'A', 'B', or 'C', got {min_grade!r}")
    if isinstance(max_concurrency, bool) or not isinstance(max_concurrency, int) or max_concurrency < 1:
        raise ValueError(f'max_concurrency must be a positive integer, got {max_concurrency!r}')

    if isinstance(proxies, (str, Path)):
        items: List[ProxyInput] = list(parse_proxy_list_text(Path(proxies).read_text(encoding='utf-8')))
    else:
        items = list(proxies)
    if not items:
        return []

    eff_stun = bool(probe_udp_stun or require_quic)
    workers = min(max_concurrency, len(items))

    def _probe_one(idx: int, item: ProxyInput) -> Tuple[int, ProxyPoolEntry]:
        res = preflight_proxy(
            item,
            timeout=timeout,
            expected_country=expected_country,
            geoip_db=geoip_db,
            probe_url=probe_url,
            probe_fn=probe_fn,
            probe_socks5=True,
            socks5_probe_fn=socks5_probe_fn,
            probe_stealth=probe_stealth,
            target_os=target_os,
            stealth_probe_url=stealth_probe_url,
            stealth_probe_fn=stealth_probe_fn,
            probe_udp_stun=eff_stun,
            udp_stun_target=udp_stun_target,
            probe_ip_intel=probe_ip_intel,
            ip_intel_fn=ip_intel_fn,
            ipapi_is_key=ipapi_is_key,
            spur_token=spur_token,
            ipinfo_token=ipinfo_token,
            synthient_key=synthient_key,
            ip2proxy_key=ip2proxy_key,
        )
        launch_target: ProxyInput = item
        rec_scheme = res.recommended_scheme or res.scheme
        if (
            upgrade_socks5
            and res.ok
            and res.scheme in ('http', 'https')
            and res.supports_socks5 is True
        ):
            try:
                launch_target = upgrade_proxy_scheme(item, 'socks5')
                rec_scheme = 'socks5'
                new_score, new_grade, new_recs = _compute_proxy_stealth_score_and_grade(
                    ok=True,
                    scheme='socks5',
                    supports_socks5=True,
                    supports_udp=res.supports_udp,
                    supports_quic=res.supports_quic,
                    target_os=res.target_os,
                    exit_tcp_os=res.exit_tcp_os,
                    ja4t_mismatch=res.ja4t_mismatch,
                    rtt_ratio=res.rtt_ratio,
                    server_proxy_suspected=res.server_proxy_suspected,
                    exit_ip_mismatch=res.exit_ip_mismatch,
                    estimated_rtt_ms=res.estimated_rtt_ms,
                    ip_reputation=res.ip_reputation,
                )
                res.proxy = redact_proxy_url(launch_target)
                res.scheme = 'socks5'
                res.recommended_scheme = 'socks5'
                res.recommended_proxy = res.proxy
                res.stealth_score = new_score
                res.stealth_grade = new_grade
                res.recommendations = new_recs
                res.remediation = new_recs[0] if new_recs else None
            except Exception:
                launch_target = item
        elif not probe_stealth and res.ok and res.stealth_score is None:
            new_score, new_grade, new_recs = _compute_proxy_stealth_score_and_grade(
                ok=True,
                scheme=res.scheme,
                supports_socks5=res.supports_socks5,
                supports_udp=res.supports_udp,
                supports_quic=res.supports_quic,
                target_os=res.target_os,
                exit_tcp_os=None,
                ja4t_mismatch=None,
                rtt_ratio=None,
                server_proxy_suspected=None,
                exit_ip_mismatch=None,
                estimated_rtt_ms=res.estimated_rtt_ms,
                ip_reputation=res.ip_reputation,
            )
            res.stealth_score = new_score
            res.stealth_grade = new_grade
            res.recommendations = new_recs
            res.remediation = new_recs[0] if new_recs else None
        reject_reasons = _evaluate_pool_eligibility(
            res,
            min_grade=norm_min_grade,
            require_quic=require_quic,
            allow_broker=allow_broker,
            allow_flagged_ip=allow_flagged_ip,
        )
        entry = ProxyPoolEntry(
            rank=0,
            eligible=not reject_reasons,
            reject_reasons=reject_reasons,
            stealth_score=int(res.stealth_score if res.stealth_score is not None else 0),
            stealth_grade=res.stealth_grade or 'F',
            proxy=redact_proxy_url(launch_target) if launch_target is not item else res.proxy,
            recommended_scheme=rec_scheme,
            result=res,
            _raw_proxy=launch_target,
        )
        return idx, entry

    raw_entries: List[Tuple[int, ProxyPoolEntry]] = []
    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = [executor.submit(_probe_one, idx, item) for idx, item in enumerate(items)]
        for fut in as_completed(futures):
            raw_entries.append(fut.result())

    raw_entries.sort(
        key=lambda pair: (
            pair[1].eligible,
            pair[1].result.ok,
            pair[1].stealth_score,
            pair[1].result.supports_quic is True,
            pair[1].result.supports_udp is True,
            -(pair[1].result.estimated_rtt_ms if pair[1].result.estimated_rtt_ms is not None else 999999),
            -pair[0],
        ),
        reverse=True,
    )

    ranked: List[ProxyPoolEntry] = []
    for pos, (_, entry) in enumerate(raw_entries, start=1):
        entry.rank = pos
        ranked.append(entry)

    if top is not None:
        return ranked[: max(0, int(top))]
    return ranked


def select_best_proxy(
    proxies: Union[Sequence[ProxyInput], str, Path],
    **kwargs: Any,
) -> Optional[ProxyPoolEntry]:
    """Return the highest-ranked eligible :class:`ProxyPoolEntry`, or ``None``
    when no candidate meets the minimum grade / policy constraints.
    """
    ranked = rank_proxies(proxies, **kwargs)
    for entry in ranked:
        if entry.eligible:
            return entry
    return None
