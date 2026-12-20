"""Enterprise & customer-support SDK helpers: replayable hardware personas,
encrypted portable session state with ``NewContext`` ``localStorage`` hydration,
and pre-flight HTTP/SOCKS5 proxy health inspection.
"""

from __future__ import annotations

import asyncio
import copy
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
import tempfile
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
from .utils import (
    ProxyInput,
    _load_properties,
    get_target_os,
    is_non_public_ip,
    launch_config,
    launch_options_of,
    normalize_proxy,
    socks5_proxy_key,
    validate_config,
)

NetworkProfileRecommendation = Literal['broadband', '5g', '4g', '3g', '2g']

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


def recommend_network_profile(latency_ms: Union[int, float]) -> NetworkProfileRecommendation:
    """Map measured proxy round-trip latency (ms) to the matching ``network_profile``."""
    ms = float(latency_ms)
    if ms < 80.0:
        return 'broadband'
    if ms < 160.0:
        return '5g'
    if ms < 450.0:
        return '4g'
    if ms < 1000.0:
        return '3g'
    return '2g'


def redact_proxy_url(proxy: Optional[ProxyInput]) -> str:
    """Format ``proxy`` as a safe URL string with credentials replaced by ``[REDACTED]``."""
    if not proxy:
        return ''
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


def preflight_proxy(
    proxy: ProxyInput,
    *,
    timeout: float = 10.0,
    expected_country: Optional[str] = None,
    geoip_db: Optional[str] = None,
    probe_url: Optional[str] = None,
    probe_fn: Optional[Callable[[str, float], str]] = None,
) -> ProxyPreflightResult:
    """Probe an HTTP(S) or SOCKS5 proxy before browser launch.

    Measures round-trip latency (ms), exit IP, GeoIP country & timezone (when
    the GeoIP database is installed), non-public/CGNAT leak status, and
    auto-recommends ``network_profile`` (``"broadband"``, ``"5g"``, ``"4g"``,
    ``"3g"``, or ``"2g"``), returning actionable diagnostics on failure.
    """
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or timeout <= 0:
        raise ValueError(f'timeout must be a positive number of seconds, got {timeout!r}')

    expected_cc = expected_country.strip().upper() if isinstance(expected_country, str) and expected_country.strip() else None
    safe_proxy_str = redact_proxy_url(proxy)

    if not proxy or (isinstance(proxy, str) and not proxy.strip()):
        return ProxyPreflightResult(
            ok=False,
            proxy='',
            scheme='',
            authenticated=False,
            expected_country=expected_cc,
            error_code='invalid_proxy',
            diagnosis='Proxy configuration is empty.',
            remediation='Pass a proxy URL such as "socks5://user:pass@host:1080" or "http://user:pass@host:8080".',
        )

    try:
        norm = normalize_proxy(proxy)
    except Exception as exc:
        return ProxyPreflightResult(
            ok=False,
            proxy=safe_proxy_str,
            scheme='',
            authenticated=False,
            expected_country=expected_cc,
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
            error_code='invalid_proxy',
            diagnosis='Proxy server URL is missing.',
            remediation='Set `server` to "http://host:port" or "socks5://host:port".',
        )

    raw_with_scheme = server if '://' in server else f'http://{server}'
    parsed = urlsplit(raw_with_scheme)
    scheme = parsed.scheme.lower()
    if scheme == 'socks5h':
        scheme = 'socks5'
    if scheme not in ('http', 'https', 'socks5'):
        return ProxyPreflightResult(
            ok=False,
            proxy=safe_proxy_str,
            scheme=scheme,
            authenticated=authenticated,
            expected_country=expected_cc,
            error_code='invalid_proxy',
            diagnosis=f"Unsupported proxy scheme '{scheme}://'.",
            remediation='Use http://, https://, or socks5:// (or socks5h://).',
        )
    if not parsed.hostname:
        return ProxyPreflightResult(
            ok=False,
            proxy=safe_proxy_str,
            scheme=scheme,
            authenticated=authenticated,
            expected_country=expected_cc,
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
            error_code='invalid_proxy',
            diagnosis=f'Could not build proxy URL: {exc}',
            remediation='Check proxy server, username, and password formatting.',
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
        return ProxyPreflightResult(
            ok=False,
            proxy=safe_proxy_str,
            scheme=scheme,
            authenticated=authenticated,
            latency_ms=elapsed_ms,
            expected_country=expected_cc,
            error_code=code,
            diagnosis=diag,
            remediation=fix,
        )

    latency_ms = round((time.perf_counter() - started) * 1000.0, 1)

    if not (valid_ipv4(raw_ip) or valid_ipv6(raw_ip)):
        return ProxyPreflightResult(
            ok=False,
            proxy=safe_proxy_str,
            scheme=scheme,
            authenticated=authenticated,
            latency_ms=latency_ms,
            expected_country=expected_cc,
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
            exit_ip=raw_ip,
            ip_version=ip_ver,
            is_public_ip=False,
            non_public_leak=True,
            expected_country=expected_cc,
            network_profile=net_profile,
            error_code='non_public_ip',
            diagnosis=f"Proxy resolved to non-public/CGNAT address '{raw_ip}' (loopback/RFC1918/CGNAT/ULA).",
            remediation='Ensure the proxy routes traffic to a public internet egress IP rather than an internal or CGNAT interface.',
        )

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
            return ProxyPreflightResult(
                ok=False,
                proxy=safe_proxy_str,
                scheme=scheme,
                authenticated=authenticated,
                latency_ms=latency_ms,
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
                error_code='country_mismatch',
                diagnosis=f'Proxy exits in {country}, but expected country {expected_cc}.',
                remediation=f'Select a proxy exit node in {expected_cc} or update expected_country.',
            )

    place_note = f' ({country}, {tz_name})' if country and tz_name else (f' ({country})' if country else '')
    if expected_cc is not None and country is None:
        place_note += ' [GeoIP DB unavailable; expected_country not verified]'

    return ProxyPreflightResult(
        ok=True,
        proxy=safe_proxy_str,
        scheme=scheme,
        authenticated=authenticated,
        latency_ms=latency_ms,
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
        error_code=None,
        diagnosis=f'Proxy healthy via {raw_ip}{place_note} in {latency_ms}ms (recommended network_profile={net_profile!r}).',
        remediation=None,
    )
