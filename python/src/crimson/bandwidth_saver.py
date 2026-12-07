"""Stealth-safe proxy bandwidth saver for Playwright pages and browser contexts.

Cuts paid residential/mobile proxy traffic without introducing anti-bot
fingerprints or broken-resource traps:

- ``"stealth"`` (default): never touches ``document``, ``stylesheet``,
  ``script``, ``xhr``, ``fetch``, ``websocket``, ``eventsource``, ``font``,
  ``image``, or any security/challenge/auth/payment domain. Blocks only heavy
  streaming media and known third-party ad/analytics/session-replay trackers
  with clean HTTP responses (``200`` empty JS/CSS, 1x1 transparent PNG, or
  ``204 No Content``) rather than noisy network aborts.
- ``"balanced"``: additionally stubs non-allowlisted third-party images with a
  valid 68-byte 1x1 transparent RGBA PNG (``200 OK``, ``image/png``) so
  ``img.onload`` fires cleanly while first-party images, CSS, fonts, scripts,
  and all challenge assets stay real.
- ``"aggressive"``: stubs all non-allowlisted images (unless
  ``allow_first_party_images=True``) and blocks third-party fonts for maximum
  savings on low-defense targets.
- Local immutable static-asset cache (in-memory LRU + optional shared disk
  cache in ``os.tmpdir()``) serves public immutable ``GET`` JS/CSS/font bundles
  locally so concurrent workers (Python and TypeScript alike) do not
  re-download identical bundles over paid proxies.
"""

from __future__ import annotations

import base64
from collections import OrderedDict
from dataclasses import dataclass, field
import hashlib
import inspect
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import tempfile
import threading
import time
from typing import Any, Callable, Dict, Iterable, List, Literal, Mapping, Optional, Sequence, Tuple, Union
from urllib.parse import urlsplit, urlunsplit

BandwidthMode = Literal['stealth', 'balanced', 'aggressive']
RouteAction = Literal['continue', 'cache_or_continue', 'block', 'stub_image']

VALID_BANDWIDTH_MODES: Tuple[BandwidthMode, ...] = ('stealth', 'balanced', 'aggressive')

# Valid 68-byte 1x1 transparent RGBA PNG (IHDR/IDAT/IEND CRCs verified).
TRANSPARENT_PNG_1X1_B64 = (
    'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAAC0lEQVR4nGNgAAIAAAUAAXpeqz8AAAAASUVORK5CYII='
)
TRANSPARENT_PNG_1X1: bytes = base64.b64decode(TRANSPARENT_PNG_1X1_B64)

DEFAULT_MAX_CACHE_BYTES: int = 64 * 1024 * 1024
DEFAULT_MIN_CACHE_MAX_AGE: int = 3600
DEFAULT_IMMUTABLE_TTL_SECONDS: int = 86400
DEFAULT_CACHE_DIR_NAME: str = 'crimson-bandwidth-cache'

# Security, CAPTCHA, WAF, anti-bot, payment/3DS, KYC, and SSO/OAuth domains
# that are ALWAYS proxied untouched (never blocked, stubbed, or cached).
DEFAULT_SECURITY_ALLOWLIST: Tuple[str, ...] = (
    # Cloudflare / Turnstile (do NOT blanket-allow cloudflare.com so cdnjs.cloudflare.com remains cacheable)
    'challenges.cloudflare.com',
    'turnstile.cloudflare.com',
    'cf-assets.com',
    # CAPTCHA / bot challenges
    'hcaptcha.com',
    'hcaptcha.net',
    'recaptcha.net',
    'arkoselabs.com',
    'funcaptcha.com',
    'datadome.co',
    'captcha-delivery.com',
    'perimeterx.net',
    'px-cdn.net',
    'px-cloud.net',
    'pxchk.net',
    'humansecurity.com',
    'kasada.io',
    'kpsdk.net',
    'imperva.com',
    'incapsula.com',
    'incapdns.net',
    'awswaf.com',
    'geetest.com',
    'gee-test.com',
    'geevisit.com',
    'friendlycaptcha.com',
    'mtcaptcha.com',
    # Fraud / device verification / KYC
    'fpjs.io',
    'fpcdn.io',
    'fpnpmcdn.net',
    'fingerprint.com',
    'castle.io',
    'sift.com',
    'siftscience.com',
    'forter.com',
    'riskified.com',
    'signifyd.com',
    'kount.net',
    'threatmetrix.com',
    'online-metrix.net',
    'iovation.com',
    'withpersona.com',
    'veriff.com',
    'onfido.com',
    'id.me',
    # Payments / 3DS / banking
    'stripe.com',
    'stripe.network',
    'stripecdn.com',
    'paypal.com',
    'paypalobjects.com',
    'braintreegateway.com',
    'braintree-api.com',
    'adyen.com',
    'adyenpayments.com',
    'checkout.com',
    'cardinalcommerce.com',
    'squareup.com',
    'squarecdn.com',
    'plaid.com',
    # Auth / SSO / OAuth
    'accounts.google.com',
    'apis.google.com',
    'identitytoolkit.googleapis.com',
    'login.microsoftonline.com',
    'login.live.com',
    'msauth.net',
    'appleid.apple.com',
    'idmsa.apple.com',
    'auth0.com',
    'okta.com',
    'oktacdn.com',
    'onelogin.com',
    'clerk.accounts.dev',
    'clerk.com',
    'cognito-idp.amazonaws.com',
    'duosecurity.com',
)
DEFAULT_ALLOW_DOMAINS: Tuple[str, ...] = DEFAULT_SECURITY_ALLOWLIST

# Challenge URL path prefixes that ALWAYS bypass blocking, stubbing, and
# caching on ANY domain (including first-party WAF/challenge endpoints).
DEFAULT_CHALLENGE_PATH_PREFIXES: Tuple[str, ...] = (
    '/cdn-cgi/challenge-platform',
    '/cdn-cgi/bm/',
    '/cdn-cgi/turnstile',
    '/_incapsula_resource',
    '/_sec/',
    '/akam/',
    '/recaptcha/',
    '/hcaptcha/',
    '/turnstile/',
    '/arkose/',
    '/px/captcha',
)

# Third-party-only ad networks, analytics, and session-replay bloat.
# Never blocks first-party hosts, document navigations, or WebSockets.
DEFAULT_TRACKER_DOMAINS: Tuple[str, ...] = (
    'doubleclick.net',
    'googlesyndication.com',
    'googleadservices.com',
    'adservice.google.com',
    'google-analytics.com',
    'googletagmanager.com',
    'hotjar.com',
    'hotjar.io',
    'fullstory.com',
    'clarity.ms',
    'segment.io',
    'segment.com',
    'mixpanel.com',
    'mxpnl.com',
    'amplitude.com',
    'heap.io',
    'heapanalytics.com',
    'logrocket.com',
    'lr-ingest.io',
    'mouseflow.com',
    'crazyegg.com',
    'luckyorange.com',
    'inspectlet.com',
    'criteo.com',
    'criteo.net',
    'taboola.com',
    'outbrain.com',
    'adnxs.com',
    'pubmatic.com',
    'rubiconproject.com',
    'openx.net',
    'amazon-adsystem.com',
    'casalemedia.com',
    'adsrvr.org',
    'scorecardresearch.com',
    'quantserve.com',
    'omtrdc.net',
    'demdex.net',
    'krxd.net',
    'bat.bing.com',
    'newrelic.com',
    'nr-data.net',
)

DEFAULT_MEDIA_EXTENSIONS: Tuple[str, ...] = (
    '.mp4',
    '.m4v',
    '.webm',
    '.mkv',
    '.mov',
    '.avi',
    '.flv',
    '.m3u8',
    '.mpd',
    '.m4s',
    '.mp3',
    '.ogg',
    '.ogv',
    '.oga',
    '.opus',
    '.wav',
    '.flac',
    '.aac',
    '.m4a',
)

# Conservative per-resource-type byte estimates for blocked/stubbed requests
# whose upstream body is never fetched. Cache hits use exact len(body).
ESTIMATED_SAVED_BYTES: Dict[str, int] = {
    'media': 512_000,
    'image': 45_000,
    'font': 35_000,
    'script': 30_000,
    'stylesheet': 12_000,
}
DEFAULT_ESTIMATED_SAVED_BYTES: int = 2_048

_CACHEABLE_RESOURCE_TYPES = frozenset({'script', 'stylesheet', 'font'})
_PROTECTED_FROM_MEDIA_EXT = frozenset(
    {'document', 'stylesheet', 'script', 'websocket', 'eventsource', 'font', 'manifest'}
)
_NEVER_BLOCK_TYPES = frozenset({'document', 'websocket'})
_STRIPPED_RESPONSE_HEADERS = frozenset(
    {
        'set-cookie',
        'set-cookie2',
        'authorization',
        'proxy-authorization',
        'proxy-authenticate',
        'www-authenticate',
        'connection',
        'keep-alive',
        'transfer-encoding',
        'upgrade',
        'content-encoding',
        'content-length',
        'te',
        'trailer',
        'trailers',
        'proxy-connection',
    }
)

# Common two-label public suffixes for accurate first-party/same-site matching.
_MULTI_PART_TLDS = frozenset(
    {
        'co.uk',
        'org.uk',
        'ac.uk',
        'gov.uk',
        'com.au',
        'net.au',
        'org.au',
        'co.jp',
        'ne.jp',
        'or.jp',
        'co.nz',
        'com.br',
        'com.mx',
        'co.in',
        'com.cn',
        'com.hk',
        'com.tw',
        'com.sg',
        'co.kr',
        'co.za',
        'com.tr',
        'com.ar',
        'com.id',
        'com.ua',
        'com.pl',
    }
)

_MAX_TRACKED_CONTINUE_IDS = 4096
_CLOSED_TARGET_ERROR_RE = re.compile(
    r'Target .*closed|Route is already handled|Browser has been closed|Context closed|Protocol error',
    re.I,
)


def _is_closed_target_error(exc: BaseException) -> bool:
    return bool(_CLOSED_TARGET_ERROR_RE.search(str(exc)))


@dataclass(frozen=True)
class RouteDecision:
    """Pure routing decision produced by :meth:`BandwidthSaver.decide`."""

    action: RouteAction
    reason: str
    status: Optional[int] = None
    content_type: Optional[str] = None
    body: bytes = b''
    headers: Dict[str, str] = field(default_factory=dict)


@dataclass
class ResourceTypeStats:
    """Per-resource-type bandwidth metrics."""

    total: int = 0
    proxied: int = 0
    blocked: int = 0
    stubbed: int = 0
    cache_hits: int = 0
    proxied_bytes: int = 0
    saved_bytes: int = 0

    def to_dict(self) -> Dict[str, int]:
        return {
            'total': self.total,
            'proxied': self.proxied,
            'blocked': self.blocked,
            'stubbed': self.stubbed,
            'cache_hits': self.cache_hits,
            'proxied_bytes': self.proxied_bytes,
            'saved_bytes': self.saved_bytes,
        }


@dataclass
class BandwidthStats:
    """Live bandwidth savings snapshot returned by ``saver.stats()``."""

    total_requests: int = 0
    proxied_requests: int = 0
    blocked_requests: int = 0
    stubbed_images: int = 0
    cache_hits: int = 0
    cache_entries: int = 0
    proxied_bytes: int = 0
    saved_bytes: int = 0
    estimated_savings_pct: float = 0.0
    by_resource_type: Dict[str, ResourceTypeStats] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            'total_requests': self.total_requests,
            'proxied_requests': self.proxied_requests,
            'blocked_requests': self.blocked_requests,
            'stubbed_images': self.stubbed_images,
            'cache_hits': self.cache_hits,
            'cache_entries': self.cache_entries,
            'proxied_bytes': self.proxied_bytes,
            'saved_bytes': self.saved_bytes,
            'estimated_savings_pct': self.estimated_savings_pct,
            'by_resource_type': {
                rtype: entry.to_dict() for rtype, entry in self.by_resource_type.items()
            },
        }


def _normalize_domain(domain: str) -> str:
    cleaned = domain.strip().lower()
    if '://' in cleaned:
        cleaned = (urlsplit(cleaned).hostname or '').lower()
    if cleaned.startswith('*.'):
        cleaned = cleaned[2:]
    return cleaned.strip('.')


def _normalize_domains(domains: Optional[Iterable[str]]) -> Tuple[str, ...]:
    if not domains:
        return ()
    seen: List[str] = []
    seen_set = set()
    for raw in domains:
        norm = _normalize_domain(str(raw))
        if norm and norm not in seen_set:
            seen_set.add(norm)
            seen.append(norm)
    return tuple(seen)


def _host_matches(host: str, domains: Sequence[str]) -> bool:
    if not host or not domains:
        return False
    lowered = host.lower().rstrip('.')
    for domain in domains:
        if lowered == domain or lowered.endswith('.' + domain):
            return True
    return False


def _registrable_site(host: str) -> str:
    cleaned = host.lower().strip('[]').rstrip('.')
    if not cleaned or cleaned == 'localhost':
        return cleaned
    try:
        ipaddress.ip_address(cleaned)
        return cleaned
    except ValueError:
        pass
    parts = cleaned.split('.')
    if len(parts) <= 2:
        return cleaned
    suffix2 = '.'.join(parts[-2:])
    if suffix2 in _MULTI_PART_TLDS and len(parts) >= 3:
        return '.'.join(parts[-3:])
    return suffix2


def _extract_host(url: Optional[str]) -> Optional[str]:
    if not url:
        return None
    try:
        parsed = urlsplit(url)
    except ValueError:
        return None
    if parsed.scheme.lower() not in ('http', 'https') or not parsed.hostname:
        return None
    return parsed.hostname.lower().rstrip('.')


def _is_same_site(request_host: str, page_url: Optional[str]) -> Optional[bool]:
    """Return True if same-site as ``page_url``, False if cross-site, None if page origin unknown."""
    page_host = _extract_host(page_url)
    if not page_host:
        return None
    return _registrable_site(request_host) == _registrable_site(page_host)


def _canonical_cache_url(url: str) -> str:
    parsed = urlsplit(url)
    return urlunsplit((parsed.scheme.lower(), parsed.netloc.lower(), parsed.path, parsed.query, ''))


def _normalize_headers(headers: Optional[Mapping[str, str]]) -> Dict[str, str]:
    if not headers:
        return {}
    return {str(k).lower(): str(v) for k, v in headers.items()}


def _sanitize_cached_headers(
    headers: Mapping[str, str],
    body_length: int,
    status: int = 200,
) -> Dict[str, str]:
    clean = {
        k: v
        for k, v in _normalize_headers(headers).items()
        if k not in _STRIPPED_RESPONSE_HEADERS
    }
    if status not in (204, 304):
        clean['content-length'] = str(body_length)
    return clean


def _parse_cache_ttl(headers: Mapping[str, str], min_max_age: int) -> Optional[int]:
    """Return cache TTL in seconds if response is publicly cacheable, else None."""
    norm = _normalize_headers(headers)
    if 'set-cookie' in norm or 'set-cookie2' in norm:
        return None
    acao = norm.get('access-control-allow-origin')
    if acao is not None and acao.strip() != '*':
        return None
    vary = norm.get('vary', '')
    if vary:
        vary_tokens = {token.strip().lower() for token in vary.split(',') if token.strip()}
        if '*' in vary_tokens or 'cookie' in vary_tokens or 'authorization' in vary_tokens:
            return None
        if 'origin' in vary_tokens and (acao or '').strip() != '*':
            return None

    cc = norm.get('cache-control', '')
    if not cc:
        return None
    directives: Dict[str, Optional[str]] = {}
    for raw_part in cc.split(','):
        part = raw_part.strip()
        if not part:
            continue
        if '=' in part:
            k, v = part.split('=', 1)
            directives[k.strip().lower()] = v.strip().strip('"')
        else:
            directives[part.lower()] = None

    if 'no-store' in directives or 'no-cache' in directives or 'private' in directives:
        return None

    max_age: Optional[int] = None
    raw_max_age = directives.get('max-age')
    if raw_max_age is not None:
        try:
            max_age = int(raw_max_age)
        except ValueError:
            return None
        if max_age <= 0:
            return None

    if 'immutable' in directives:
        if max_age is not None:
            return max_age
        return max(DEFAULT_IMMUTABLE_TTL_SECONDS, min_max_age)
    if max_age is not None and max_age >= min_max_age:
        return max_age
    return None


def _estimated_saved_for(resource_type: str, stubbed: bool = False) -> int:
    estimate = ESTIMATED_SAVED_BYTES.get(resource_type, DEFAULT_ESTIMATED_SAVED_BYTES)
    if stubbed:
        return max(0, estimate - len(TRANSPARENT_PNG_1X1))
    return estimate


def _extract_request_page_url(request: Any, headers: Mapping[str, str]) -> Optional[str]:
    frame = None
    try:
        frame = getattr(request, 'frame', None)
    except Exception:
        frame = None
    if frame is not None:
        try:
            page = getattr(frame, 'page', None)
            if callable(page):
                page = page()
            if page is not None:
                page_url = getattr(page, 'url', None)
                if callable(page_url):
                    page_url = page_url()
                if isinstance(page_url, str) and page_url.startswith(('http://', 'https://')):
                    return page_url
            frame_url = getattr(frame, 'url', None)
            if callable(frame_url):
                frame_url = frame_url()
            if isinstance(frame_url, str) and frame_url.startswith(('http://', 'https://')):
                return frame_url
        except Exception:
            pass
    for key in ('referer', 'origin'):
        val = headers.get(key)
        if val and val.startswith(('http://', 'https://')):
            return val
    return None


@dataclass
class _CacheEntry:
    url: str
    status: int
    headers: Dict[str, str]
    body: bytes
    expires_at_ms: int


class _StaticAssetCache:
    """Thread-safe in-memory LRU + optional atomic shared disk cache.

    Uses the exact same ``<sha256>.meta.json`` + ``<sha256>.bin`` format and
    millisecond ``expiresAt`` timestamp as the TypeScript SDK so Python and
    Node.js workers can share one cache directory seamlessly.
    """

    def __init__(
        self,
        *,
        max_bytes: int = DEFAULT_MAX_CACHE_BYTES,
        cache_dir: Optional[Path] = None,
    ) -> None:
        if max_bytes < 0:
            raise ValueError(f'max_cache_bytes must be >= 0, got {max_bytes}')
        self.max_bytes = int(max_bytes)
        self.cache_dir = cache_dir
        self._lock = threading.Lock()
        self._entries: 'OrderedDict[str, _CacheEntry]' = OrderedDict()
        self._total_bytes: int = 0

    @staticmethod
    def _key_for(url: str) -> str:
        return hashlib.sha256(_canonical_cache_url(url).encode('utf-8')).hexdigest()

    @property
    def entry_count(self) -> int:
        with self._lock:
            return len(self._entries)

    def get(self, url: str) -> Optional[_CacheEntry]:
        if self.max_bytes <= 0:
            return None
        canonical = _canonical_cache_url(url)
        key = self._key_for(canonical)
        now_ms = int(time.time() * 1000)
        with self._lock:
            entry = self._entries.get(key)
            if entry is not None:
                if now_ms < entry.expires_at_ms:
                    self._entries.move_to_end(key)
                    return entry
                self._remove_locked(key)

        if self.cache_dir is not None:
            disk_entry = self._read_disk(key, canonical, now_ms)
            if disk_entry is not None:
                self._put_memory(key, disk_entry)
                return disk_entry
        return None

    def put(
        self,
        url: str,
        *,
        status: int,
        headers: Mapping[str, str],
        body: bytes,
        ttl_seconds: int,
    ) -> bool:
        if self.max_bytes <= 0 or ttl_seconds <= 0:
            return False
        size = len(body)
        if size <= 0 or size > self.max_bytes:
            return False
        canonical = _canonical_cache_url(url)
        key = self._key_for(canonical)
        entry = _CacheEntry(
            url=canonical,
            status=int(status),
            headers=_sanitize_cached_headers(headers, size, int(status)),
            body=body,
            expires_at_ms=int((time.time() + ttl_seconds) * 1000),
        )
        self._put_memory(key, entry)
        if self.cache_dir is not None:
            self._write_disk(key, entry)
        return True

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()
            self._total_bytes = 0
        if self.cache_dir is not None and self.cache_dir.is_dir():
            for child in self.cache_dir.iterdir():
                if child.is_file() and (
                    child.name.endswith('.meta.json') or child.suffix == '.bin'
                ):
                    try:
                        child.unlink()
                    except OSError:
                        pass

    def _remove_locked(self, key: str) -> None:
        removed = self._entries.pop(key, None)
        if removed is not None:
            self._total_bytes = max(0, self._total_bytes - len(removed.body))

    def _put_memory(self, key: str, entry: _CacheEntry) -> None:
        with self._lock:
            self._remove_locked(key)
            size = len(entry.body)
            while self._entries and self._total_bytes + size > self.max_bytes:
                _, oldest = self._entries.popitem(last=False)
                self._total_bytes = max(0, self._total_bytes - len(oldest.body))
            if size <= self.max_bytes:
                self._entries[key] = entry
                self._total_bytes += size

    def _read_disk(self, key: str, canonical: str, now_ms: int) -> Optional[_CacheEntry]:
        assert self.cache_dir is not None
        meta_path = self.cache_dir / f'{key}.meta.json'
        body_path = self.cache_dir / f'{key}.bin'
        if not meta_path.is_file() or not body_path.is_file():
            return None
        try:
            meta = json.loads(meta_path.read_text(encoding='utf-8'))
            expires_at_ms = int(meta.get('expiresAt', 0))
            if meta.get('url') != canonical or now_ms >= expires_at_ms:
                try:
                    meta_path.unlink(missing_ok=True)
                    body_path.unlink(missing_ok=True)
                except OSError:
                    pass
                return None
            body = body_path.read_bytes()
            if len(body) != int(meta.get('size', -1)) or len(body) > self.max_bytes:
                return None
            headers = meta.get('headers')
            if not isinstance(headers, dict):
                return None
            return _CacheEntry(
                url=canonical,
                status=int(meta.get('status', 200)),
                headers={str(k): str(v) for k, v in headers.items()},
                body=body,
                expires_at_ms=expires_at_ms,
            )
        except (OSError, ValueError, TypeError):
            return None

    def _write_disk(self, key: str, entry: _CacheEntry) -> None:
        assert self.cache_dir is not None
        try:
            self.cache_dir.mkdir(parents=True, exist_ok=True)
            nonce = secrets.token_hex(4)
            tmp_body = self.cache_dir / f'.{key}.{os.getpid()}.{nonce}.bin.tmp'
            tmp_meta = self.cache_dir / f'.{key}.{os.getpid()}.{nonce}.meta.tmp'
            body_path = self.cache_dir / f'{key}.bin'
            meta_path = self.cache_dir / f'{key}.meta.json'
            # Write payload before metadata so concurrent workers never read partial data.
            tmp_body.write_bytes(entry.body)
            os.replace(tmp_body, body_path)
            meta_payload = json.dumps(
                {
                    'url': entry.url,
                    'status': entry.status,
                    'headers': entry.headers,
                    'expiresAt': entry.expires_at_ms,
                    'size': len(entry.body),
                },
                sort_keys=True,
            )
            tmp_meta.write_text(meta_payload, encoding='utf-8', newline='\n')
            os.replace(tmp_meta, meta_path)
            self._prune_disk()
        except OSError:
            pass

    def _prune_disk(self) -> None:
        assert self.cache_dir is not None
        try:
            bins: List[Tuple[float, int, Path]] = []
            total = 0
            for child in self.cache_dir.iterdir():
                if child.is_file() and child.suffix == '.bin':
                    st = child.stat()
                    bins.append((st.st_mtime, st.st_size, child))
                    total += st.st_size
            if total <= self.max_bytes:
                return
            bins.sort(key=lambda item: item[0])
            for _, size, bin_path in bins:
                if total <= self.max_bytes:
                    break
                try:
                    bin_path.unlink(missing_ok=True)
                    meta_path = bin_path.with_name(f'{bin_path.stem}.meta.json')
                    meta_path.unlink(missing_ok=True)
                    total -= size
                except OSError:
                    pass
        except OSError:
            pass


def _resolve_cache_dir(
    cache_dir: Optional[Union[bool, str, Path]],
    disk_cache: bool,
) -> Optional[Path]:
    if isinstance(cache_dir, bool):
        return (Path(tempfile.gettempdir()) / DEFAULT_CACHE_DIR_NAME) if cache_dir else None
    if cache_dir is not None:
        cleaned = str(cache_dir).strip()
        if not cleaned:
            raise ValueError('cache_dir must be a non-empty path')
        return Path(cleaned).resolve()
    if disk_cache:
        return Path(tempfile.gettempdir()) / DEFAULT_CACHE_DIR_NAME
    return None


class _BandwidthSaverCore:
    """Shared pure decision engine, static-asset cache, and stats ledger."""

    def __init__(
        self,
        *,
        mode: BandwidthMode = 'stealth',
        allow_domains: Optional[Sequence[str]] = None,
        block_domains: Optional[Sequence[str]] = None,
        block_trackers: bool = True,
        allow_first_party_images: Optional[bool] = None,
        enable_static_cache: bool = True,
        max_cache_bytes: int = DEFAULT_MAX_CACHE_BYTES,
        min_cache_max_age: int = DEFAULT_MIN_CACHE_MAX_AGE,
        cache_dir: Optional[Union[bool, str, Path]] = None,
        disk_cache: bool = False,
    ) -> None:
        if mode not in VALID_BANDWIDTH_MODES:
            raise ValueError(
                f"Invalid bandwidth saver mode {mode!r}: expected one of {VALID_BANDWIDTH_MODES}."
            )
        if min_cache_max_age < 0:
            raise ValueError(f'min_cache_max_age must be >= 0, got {min_cache_max_age}')

        self.mode: BandwidthMode = mode
        self.user_allow_domains: Tuple[str, ...] = _normalize_domains(allow_domains)
        self.user_block_domains: Tuple[str, ...] = _normalize_domains(block_domains)
        self.block_trackers: bool = bool(block_trackers)
        self.allow_first_party_images: bool = (
            (mode == 'balanced')
            if allow_first_party_images is None
            else bool(allow_first_party_images)
        )
        self.enable_static_cache: bool = bool(enable_static_cache)
        self.max_cache_bytes: int = int(max_cache_bytes)
        self.min_cache_max_age: int = int(min_cache_max_age)
        self.cache_dir: Optional[Path] = _resolve_cache_dir(cache_dir, disk_cache)
        self._cache = _StaticAssetCache(
            max_bytes=max_cache_bytes,
            cache_dir=self.cache_dir,
        )

        self._stats_lock = threading.Lock()
        self._total_requests = 0
        self._proxied_requests = 0
        self._blocked_requests = 0
        self._stubbed_images = 0
        self._cache_hits = 0
        self._proxied_bytes = 0
        self._saved_bytes = 0
        self._by_type: Dict[str, ResourceTypeStats] = {}
        self._proxied_continue_ids: 'OrderedDict[int, str]' = OrderedDict()
        self._pending_cache_ids: 'OrderedDict[int, Tuple[str, str]]' = OrderedDict()

    def _is_security_bypass(self, host: str, path_lower: str) -> bool:
        if _host_matches(host, DEFAULT_SECURITY_ALLOWLIST):
            return True
        return any(prefix in path_lower for prefix in DEFAULT_CHALLENGE_PATH_PREFIXES)

    @staticmethod
    def _clean_block_decision(resource_type: str, reason: str) -> RouteDecision:
        if resource_type == 'image':
            return RouteDecision(
                action='stub_image',
                reason=reason,
                status=200,
                content_type='image/png',
                body=TRANSPARENT_PNG_1X1,
                headers={
                    'content-length': str(len(TRANSPARENT_PNG_1X1)),
                    'cache-control': 'public, max-age=3600',
                },
            )
        if resource_type == 'script':
            return RouteDecision(
                action='block',
                reason=reason,
                status=200,
                content_type='application/javascript; charset=utf-8',
                body=b'',
            )
        if resource_type == 'stylesheet':
            return RouteDecision(
                action='block',
                reason=reason,
                status=200,
                content_type='text/css; charset=utf-8',
                body=b'',
            )
        return RouteDecision(
            action='block',
            reason=reason,
            status=204,
            body=b'',
        )

    @staticmethod
    def _stub_image_decision(reason: str) -> RouteDecision:
        return RouteDecision(
            action='stub_image',
            reason=reason,
            status=200,
            content_type='image/png',
            body=TRANSPARENT_PNG_1X1,
            headers={
                'content-length': str(len(TRANSPARENT_PNG_1X1)),
                'cache-control': 'public, max-age=3600',
            },
        )

    def decide(
        self,
        url: str,
        resource_type: str,
        *,
        method: str = 'GET',
        page_url: Optional[str] = None,
        headers: Optional[Mapping[str, str]] = None,
    ) -> RouteDecision:
        """Compute the stealth-safe routing decision for a single request."""
        rtype = (resource_type or 'other').lower()
        upper_method = (method or 'GET').upper()
        norm_headers = _normalize_headers(headers)

        try:
            parsed = urlsplit(url)
        except ValueError:
            return RouteDecision(action='continue', reason='non_http')

        scheme = parsed.scheme.lower()
        host = (parsed.hostname or '').lower().rstrip('.')
        if scheme not in ('http', 'https') or not host:
            return RouteDecision(action='continue', reason='non_http')

        path_lower = (parsed.path or '/').lower()
        effective_page_url = (
            page_url
            or norm_headers.get('referer')
            or norm_headers.get('origin')
        )

        # 1. Built-in security/challenge/auth/payment allowlist & challenge paths.
        if self._is_security_bypass(host, path_lower):
            return RouteDecision(action='continue', reason='security_allowlist')

        # 2. User-configured allow_domains always bypass blocking, stubbing, and cache.
        if _host_matches(host, self.user_allow_domains):
            return RouteDecision(action='continue', reason='user_allowlist')

        same_site = _is_same_site(host, effective_page_url)

        # 3. User block_domains and third-party ad/analytics/replay trackers.
        if rtype not in _NEVER_BLOCK_TYPES:
            if _host_matches(host, self.user_block_domains):
                return self._clean_block_decision(rtype, 'user_blocklist')
            if (
                self.block_trackers
                and same_site is not True
                and _host_matches(host, DEFAULT_TRACKER_DOMAINS)
            ):
                return self._clean_block_decision(rtype, 'tracker')

        # 4. Streaming media blocked cleanly in all modes.
        is_media_ext = (
            rtype not in _PROTECTED_FROM_MEDIA_EXT
            and path_lower.endswith(DEFAULT_MEDIA_EXTENSIONS)
        )
        is_hls_ts = rtype in ('media', 'other') and path_lower.endswith('.ts')
        if rtype == 'media' or is_media_ext or is_hls_ts:
            return RouteDecision(action='block', reason='media', status=204, body=b'')

        # 5. Balanced & aggressive mode image stubbing and third-party font blocking.
        if self.mode == 'balanced' and rtype == 'image':
            if self.allow_first_party_images and same_site is True:
                return RouteDecision(action='continue', reason='first_party_image')
            return self._stub_image_decision('balanced_third_party_image')

        if self.mode == 'aggressive':
            if rtype == 'image':
                if self.allow_first_party_images and same_site is True:
                    return RouteDecision(action='continue', reason='first_party_image')
                return self._stub_image_decision('aggressive_image')
            if rtype == 'font' and same_site is not True:
                return RouteDecision(
                    action='block',
                    reason='aggressive_third_party_font',
                    status=204,
                    body=b'',
                )

        # 6. Public immutable static-asset cache (GET JS/CSS/font without Authorization).
        if (
            self.enable_static_cache
            and self.max_cache_bytes > 0
            and upper_method == 'GET'
            and rtype in _CACHEABLE_RESOURCE_TYPES
            and 'authorization' not in norm_headers
        ):
            return RouteDecision(action='cache_or_continue', reason='static_cache_eligible')

        return RouteDecision(action='continue', reason='stealth_passthrough')

    def _bucket_locked(self, resource_type: str) -> ResourceTypeStats:
        bucket = self._by_type.get(resource_type)
        if bucket is None:
            bucket = ResourceTypeStats()
            self._by_type[resource_type] = bucket
        return bucket

    def _record_proxied(
        self,
        resource_type: str,
        *,
        proxied_bytes: int = 0,
        request_obj: Any = None,
        cache_capture_url: Optional[str] = None,
    ) -> None:
        rtype = (resource_type or 'other').lower()
        with self._stats_lock:
            self._total_requests += 1
            self._proxied_requests += 1
            self._proxied_bytes += max(0, proxied_bytes)
            bucket = self._bucket_locked(rtype)
            bucket.total += 1
            bucket.proxied += 1
            bucket.proxied_bytes += max(0, proxied_bytes)
            if request_obj is not None and proxied_bytes == 0:
                req_id = id(request_obj)
                self._proxied_continue_ids[req_id] = rtype
                while len(self._proxied_continue_ids) > _MAX_TRACKED_CONTINUE_IDS:
                    self._proxied_continue_ids.popitem(last=False)
                if cache_capture_url is not None:
                    self._pending_cache_ids[req_id] = (cache_capture_url, rtype)
                    while len(self._pending_cache_ids) > _MAX_TRACKED_CONTINUE_IDS:
                        self._pending_cache_ids.popitem(last=False)

    def _record_blocked(self, resource_type: str, body_len: int = 0) -> None:
        rtype = (resource_type or 'other').lower()
        saved = max(0, _estimated_saved_for(rtype) - body_len)
        with self._stats_lock:
            self._total_requests += 1
            self._blocked_requests += 1
            self._saved_bytes += saved
            bucket = self._bucket_locked(rtype)
            bucket.total += 1
            bucket.blocked += 1
            bucket.saved_bytes += saved

    def _record_stubbed_image(self, resource_type: str = 'image') -> None:
        rtype = (resource_type or 'image').lower()
        saved = _estimated_saved_for('image', stubbed=True)
        with self._stats_lock:
            self._total_requests += 1
            self._stubbed_images += 1
            self._saved_bytes += saved
            bucket = self._bucket_locked(rtype)
            bucket.total += 1
            bucket.stubbed += 1
            bucket.saved_bytes += saved

    def _record_cache_hit(self, resource_type: str, body_len: int) -> None:
        rtype = (resource_type or 'other').lower()
        saved = max(0, body_len)
        with self._stats_lock:
            self._total_requests += 1
            self._cache_hits += 1
            self._saved_bytes += saved
            bucket = self._bucket_locked(rtype)
            bucket.total += 1
            bucket.cache_hits += 1
            bucket.saved_bytes += saved

    def _on_request_failed(self, request: Any) -> None:
        if request is None:
            return
        req_id = id(request)
        with self._stats_lock:
            self._proxied_continue_ids.pop(req_id, None)
            self._pending_cache_ids.pop(req_id, None)

    def _prepare_response_observation(
        self, response: Any
    ) -> Optional[Tuple[str, Optional[str], Optional[int], Dict[str, str], Optional[int]]]:
        """Pop tracking state and decide whether the response body should be captured for cache.

        Returns ``(rtype, cache_url_or_None, ttl_or_None, norm_headers, content_length_or_None)``
        or ``None`` when this response does not correspond to a tracked proxied request.
        """
        req = getattr(response, 'request', None)
        if req is None:
            return None
        req_id = id(req)
        with self._stats_lock:
            rtype = self._proxied_continue_ids.pop(req_id, None)
            pending = self._pending_cache_ids.pop(req_id, None)
        if rtype is None and pending is None:
            return None
        effective_rtype = rtype or (pending[1] if pending is not None else 'other')

        raw_headers = getattr(response, 'headers', None)
        if callable(raw_headers):
            try:
                raw_headers = raw_headers()
            except Exception:
                return None
        norm_headers = _normalize_headers(raw_headers) if isinstance(raw_headers, Mapping) else {}

        cl_bytes: Optional[int] = None
        cl_val = norm_headers.get('content-length')
        if cl_val:
            try:
                parsed_cl = int(cl_val)
                if parsed_cl > 0:
                    cl_bytes = parsed_cl
            except ValueError:
                pass

        cache_url: Optional[str] = None
        ttl: Optional[int] = None
        if pending is not None and self.enable_static_cache and self.max_cache_bytes > 0:
            pending_url = pending[0]
            raw_status = getattr(response, 'status', None)
            if callable(raw_status):
                try:
                    raw_status = raw_status()
                except Exception:
                    raw_status = None
            raw_resp_url = getattr(response, 'url', None)
            if callable(raw_resp_url):
                try:
                    raw_resp_url = raw_resp_url()
                except Exception:
                    raw_resp_url = None
            url_matches = (
                not isinstance(raw_resp_url, str)
                or not raw_resp_url
                or _canonical_cache_url(raw_resp_url) == _canonical_cache_url(pending_url)
            )
            size_ok = cl_bytes is None or cl_bytes <= self.max_cache_bytes
            if raw_status == 200 and url_matches and size_ok:
                candidate_ttl = _parse_cache_ttl(norm_headers, self.min_cache_max_age)
                if candidate_ttl is not None:
                    cache_url = pending_url
                    ttl = candidate_ttl

        return (effective_rtype, cache_url, ttl, norm_headers, cl_bytes)

    def _add_proxied_bytes(self, rtype: str, nbytes: int) -> None:
        if nbytes <= 0:
            return
        with self._stats_lock:
            self._proxied_bytes += nbytes
            bucket = self._bucket_locked(rtype)
            bucket.proxied_bytes += nbytes

    def _on_response(self, response: Any) -> None:
        obs = self._prepare_response_observation(response)
        if obs is None:
            return
        rtype, cache_url, ttl, norm_headers, cl_bytes = obs
        recorded_bytes = 0
        if cache_url is not None and ttl is not None:
            body_fn = getattr(response, 'body', None)
            if callable(body_fn):
                try:
                    body = body_fn()
                    if isinstance(body, str):
                        body = body.encode('utf-8')
                    if isinstance(body, (bytes, bytearray)):
                        body_bytes = bytes(body)
                        recorded_bytes = len(body_bytes)
                        if 0 < recorded_bytes <= self.max_cache_bytes:
                            self._cache.put(
                                cache_url,
                                status=200,
                                headers=norm_headers,
                                body=body_bytes,
                                ttl_seconds=ttl,
                            )
                except Exception:
                    pass
        if recorded_bytes > 0:
            self._add_proxied_bytes(rtype, recorded_bytes)
        elif cl_bytes is not None:
            self._add_proxied_bytes(rtype, cl_bytes)

    async def _on_response_async(self, response: Any) -> None:
        obs = self._prepare_response_observation(response)
        if obs is None:
            return
        rtype, cache_url, ttl, norm_headers, cl_bytes = obs
        recorded_bytes = 0
        if cache_url is not None and ttl is not None:
            body_fn = getattr(response, 'body', None)
            if callable(body_fn):
                try:
                    body_res = body_fn()
                    body = await body_res if inspect.isawaitable(body_res) else body_res
                    if isinstance(body, str):
                        body = body.encode('utf-8')
                    if isinstance(body, (bytes, bytearray)):
                        body_bytes = bytes(body)
                        recorded_bytes = len(body_bytes)
                        if 0 < recorded_bytes <= self.max_cache_bytes:
                            self._cache.put(
                                cache_url,
                                status=200,
                                headers=norm_headers,
                                body=body_bytes,
                                ttl_seconds=ttl,
                            )
                except Exception:
                    pass
        if recorded_bytes > 0:
            self._add_proxied_bytes(rtype, recorded_bytes)
        elif cl_bytes is not None:
            self._add_proxied_bytes(rtype, cl_bytes)

    def stats(self) -> BandwidthStats:
        """Return a consistent snapshot of bandwidth usage and savings."""
        with self._stats_lock:
            total_estimated = self._proxied_bytes + self._saved_bytes
            pct = (
                round((self._saved_bytes / total_estimated) * 100.0, 2)
                if total_estimated > 0
                else 0.0
            )
            by_type = {
                rtype: ResourceTypeStats(
                    total=b.total,
                    proxied=b.proxied,
                    blocked=b.blocked,
                    stubbed=b.stubbed,
                    cache_hits=b.cache_hits,
                    proxied_bytes=b.proxied_bytes,
                    saved_bytes=b.saved_bytes,
                )
                for rtype, b in self._by_type.items()
            }
            return BandwidthStats(
                total_requests=self._total_requests,
                proxied_requests=self._proxied_requests,
                blocked_requests=self._blocked_requests,
                stubbed_images=self._stubbed_images,
                cache_hits=self._cache_hits,
                cache_entries=self._cache.entry_count,
                proxied_bytes=self._proxied_bytes,
                saved_bytes=self._saved_bytes,
                estimated_savings_pct=pct,
                by_resource_type=by_type,
            )

    def reset_stats(self) -> None:
        """Reset all counters without clearing the static-asset cache."""
        with self._stats_lock:
            self._total_requests = 0
            self._proxied_requests = 0
            self._blocked_requests = 0
            self._stubbed_images = 0
            self._cache_hits = 0
            self._proxied_bytes = 0
            self._saved_bytes = 0
            self._by_type.clear()
            self._proxied_continue_ids.clear()
            self._pending_cache_ids.clear()

    def clear_cache(self) -> None:
        """Evict all cached static assets from memory and configured disk cache."""
        self._cache.clear()


def _fulfill_kwargs(decision: RouteDecision) -> Dict[str, Any]:
    headers = dict(decision.headers)
    if decision.content_type:
        headers.setdefault('content-type', decision.content_type)
    kwargs: Dict[str, Any] = {
        'status': decision.status if decision.status is not None else 204,
        'body': decision.body,
    }
    if headers:
        kwargs['headers'] = headers
    return kwargs


class BandwidthSaver(_BandwidthSaverCore):
    """Synchronous Playwright bandwidth saver for ``Page`` or ``BrowserContext``."""

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._attachments: List[Tuple[Any, Callable[[Any], None], bool]] = []

    def handle_route(self, route: Any) -> None:
        request = route.request
        url = str(getattr(request, 'url', ''))
        resource_type = str(getattr(request, 'resource_type', 'other') or 'other')
        method = str(getattr(request, 'method', 'GET') or 'GET')
        raw_headers = getattr(request, 'headers', None) or {}
        norm_headers = _normalize_headers(raw_headers)
        page_url = _extract_request_page_url(request, norm_headers)

        decision = self.decide(
            url,
            resource_type,
            method=method,
            page_url=page_url,
            headers=norm_headers,
        )

        try:
            if decision.action == 'block':
                self._record_blocked(resource_type, len(decision.body))
                route.fulfill(**_fulfill_kwargs(decision))
                return

            if decision.action == 'stub_image':
                self._record_stubbed_image(resource_type)
                route.fulfill(**_fulfill_kwargs(decision))
                return

            if decision.action == 'cache_or_continue':
                cached = self._cache.get(url)
                if cached is not None:
                    self._record_cache_hit(resource_type, len(cached.body))
                    route.fulfill(
                        status=cached.status,
                        headers=cached.headers,
                        body=cached.body,
                    )
                    return

                # Never call route.fetch() on a cache miss: Playwright's route.fetch()
                # goes through Node/OpenSSL HTTP/1.1 instead of Chromium's BoringSSL
                # HTTP/2/HTTP/3 stack. Let Chromium fetch natively via route.continue_()
                # and capture public immutable 200 responses in the response listener.
                self._record_proxied(
                    resource_type,
                    request_obj=request,
                    cache_capture_url=url,
                )
                route.continue_()
                return

            self._record_proxied(resource_type, request_obj=request)
            route.continue_()
        except Exception as exc:
            if _is_closed_target_error(exc):
                self._on_request_failed(request)
                return
            raise

    def attach(self, target: Any) -> 'BandwidthSaver':
        """Attach route interception to a sync Playwright ``Page`` or ``BrowserContext``."""
        if any(attached is target for attached, _, _ in self._attachments):
            return self
        handler = self.handle_route
        target.route('**/*', handler)
        has_listener = False
        on_fn = getattr(target, 'on', None)
        if callable(on_fn):
            try:
                on_fn('response', self._on_response)
                on_fn('requestfailed', self._on_request_failed)
                has_listener = True
            except Exception:
                has_listener = False
        self._attachments.append((target, handler, has_listener))
        return self

    def detach(self, target: Optional[Any] = None) -> None:
        """Remove route interception and listeners from ``target`` (or all attached targets)."""
        remaining: List[Tuple[Any, Callable[[Any], None], bool]] = []
        for attached_target, handler, has_listener in self._attachments:
            if target is not None and attached_target is not target:
                remaining.append((attached_target, handler, has_listener))
                continue
            unroute_fn = getattr(attached_target, 'unroute', None)
            if callable(unroute_fn):
                try:
                    unroute_fn('**/*', handler)
                except Exception:
                    pass
            if has_listener:
                remove_fn = getattr(attached_target, 'remove_listener', None)
                if callable(remove_fn):
                    for event_name, cb in (
                        ('response', self._on_response),
                        ('requestfailed', self._on_request_failed),
                    ):
                        try:
                            remove_fn(event_name, cb)
                        except Exception:
                            pass
        self._attachments = remaining

    def __enter__(self) -> 'BandwidthSaver':
        return self

    def __exit__(self, *args: Any) -> None:
        self.detach()


class AsyncBandwidthSaver(_BandwidthSaverCore):
    """Asynchronous Playwright bandwidth saver for async ``Page`` or ``BrowserContext``."""

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._attachments: List[Tuple[Any, Callable[[Any], Any], bool]] = []

    async def handle_route(self, route: Any) -> None:
        request = route.request
        url = str(getattr(request, 'url', ''))
        resource_type = str(getattr(request, 'resource_type', 'other') or 'other')
        method = str(getattr(request, 'method', 'GET') or 'GET')
        raw_headers = getattr(request, 'headers', None) or {}
        norm_headers = _normalize_headers(raw_headers)
        page_url = _extract_request_page_url(request, norm_headers)

        decision = self.decide(
            url,
            resource_type,
            method=method,
            page_url=page_url,
            headers=norm_headers,
        )

        try:
            if decision.action == 'block':
                self._record_blocked(resource_type, len(decision.body))
                await route.fulfill(**_fulfill_kwargs(decision))
                return

            if decision.action == 'stub_image':
                self._record_stubbed_image(resource_type)
                await route.fulfill(**_fulfill_kwargs(decision))
                return

            if decision.action == 'cache_or_continue':
                cached = self._cache.get(url)
                if cached is not None:
                    self._record_cache_hit(resource_type, len(cached.body))
                    await route.fulfill(
                        status=cached.status,
                        headers=cached.headers,
                        body=cached.body,
                    )
                    return

                # Never call route.fetch() on a cache miss: keep Chromium's native
                # BoringSSL HTTP/2/HTTP/3 stack via route.continue_() and capture
                # public immutable 200 responses in the async response listener.
                self._record_proxied(
                    resource_type,
                    request_obj=request,
                    cache_capture_url=url,
                )
                await route.continue_()
                return

            self._record_proxied(resource_type, request_obj=request)
            await route.continue_()
        except Exception as exc:
            if _is_closed_target_error(exc):
                self._on_request_failed(request)
                return
            raise

    async def attach(self, target: Any) -> 'AsyncBandwidthSaver':
        """Attach route interception to an async Playwright ``Page`` or ``BrowserContext``."""
        if any(attached is target for attached, _, _ in self._attachments):
            return self
        handler = self.handle_route
        await target.route('**/*', handler)
        has_listener = False
        on_fn = getattr(target, 'on', None)
        if callable(on_fn):
            try:
                on_fn('response', self._on_response_async)
                on_fn('requestfailed', self._on_request_failed)
                has_listener = True
            except Exception:
                has_listener = False
        self._attachments.append((target, handler, has_listener))
        return self

    async def detach(self, target: Optional[Any] = None) -> None:
        """Remove route interception and listeners from ``target`` (or all attached targets)."""
        remaining: List[Tuple[Any, Callable[[Any], Any], bool]] = []
        for attached_target, handler, has_listener in self._attachments:
            if target is not None and attached_target is not target:
                remaining.append((attached_target, handler, has_listener))
                continue
            unroute_fn = getattr(attached_target, 'unroute', None)
            if callable(unroute_fn):
                try:
                    res = unroute_fn('**/*', handler)
                    if inspect.isawaitable(res):
                        await res
                except Exception:
                    pass
            if has_listener:
                remove_fn = getattr(attached_target, 'remove_listener', None)
                if callable(remove_fn):
                    for event_name, cb in (
                        ('response', self._on_response_async),
                        ('requestfailed', self._on_request_failed),
                    ):
                        try:
                            remove_fn(event_name, cb)
                        except Exception:
                            pass
        self._attachments = remaining

    async def __aenter__(self) -> 'AsyncBandwidthSaver':
        return self

    async def __aexit__(self, *args: Any) -> None:
        await self.detach()


def _is_async_target(target: Any) -> bool:
    route_fn = getattr(target, 'route', None)
    if route_fn is None:
        raise TypeError(
            f'Target must be a Playwright Page or BrowserContext with a .route() method, '
            f'got {type(target).__name__}'
        )
    return inspect.iscoroutinefunction(route_fn)


def attach_bandwidth_saver(
    target: Any,
    *,
    mode: BandwidthMode = 'stealth',
    allow_domains: Optional[Sequence[str]] = None,
    block_domains: Optional[Sequence[str]] = None,
    block_trackers: bool = True,
    allow_first_party_images: Optional[bool] = None,
    enable_static_cache: bool = True,
    max_cache_bytes: int = DEFAULT_MAX_CACHE_BYTES,
    min_cache_max_age: int = DEFAULT_MIN_CACHE_MAX_AGE,
    cache_dir: Optional[Union[bool, str, Path]] = None,
    disk_cache: bool = False,
) -> Any:
    """Attach a bandwidth saver to a sync or async Playwright ``Page`` or ``BrowserContext``.

    Auto-detects sync vs async targets:
    - Sync target -> returns an attached :class:`BandwidthSaver`.
    - Async target -> returns an awaitable resolving to an attached :class:`AsyncBandwidthSaver`.
    """
    options: Dict[str, Any] = {
        'mode': mode,
        'allow_domains': allow_domains,
        'block_domains': block_domains,
        'block_trackers': block_trackers,
        'allow_first_party_images': allow_first_party_images,
        'enable_static_cache': enable_static_cache,
        'max_cache_bytes': max_cache_bytes,
        'min_cache_max_age': min_cache_max_age,
        'cache_dir': cache_dir,
        'disk_cache': disk_cache,
    }
    if _is_async_target(target):
        saver = AsyncBandwidthSaver(**options)
        return saver.attach(target)
    return BandwidthSaver(**options).attach(target)


async def async_attach_bandwidth_saver(
    target: Any,
    *,
    mode: BandwidthMode = 'stealth',
    allow_domains: Optional[Sequence[str]] = None,
    block_domains: Optional[Sequence[str]] = None,
    block_trackers: bool = True,
    allow_first_party_images: Optional[bool] = None,
    enable_static_cache: bool = True,
    max_cache_bytes: int = DEFAULT_MAX_CACHE_BYTES,
    min_cache_max_age: int = DEFAULT_MIN_CACHE_MAX_AGE,
    cache_dir: Optional[Union[bool, str, Path]] = None,
    disk_cache: bool = False,
) -> AsyncBandwidthSaver:
    """Attach an :class:`AsyncBandwidthSaver` to an async Playwright ``Page`` or ``BrowserContext``."""
    saver = AsyncBandwidthSaver(
        mode=mode,
        allow_domains=allow_domains,
        block_domains=block_domains,
        block_trackers=block_trackers,
        allow_first_party_images=allow_first_party_images,
        enable_static_cache=enable_static_cache,
        max_cache_bytes=max_cache_bytes,
        min_cache_max_age=min_cache_max_age,
        cache_dir=cache_dir,
        disk_cache=disk_cache,
    )
    return await saver.attach(target)


__all__ = [
    'AsyncBandwidthSaver',
    'BandwidthMode',
    'BandwidthSaver',
    'BandwidthStats',
    'DEFAULT_ALLOW_DOMAINS',
    'DEFAULT_CACHE_DIR_NAME',
    'DEFAULT_CHALLENGE_PATH_PREFIXES',
    'DEFAULT_MEDIA_EXTENSIONS',
    'DEFAULT_SECURITY_ALLOWLIST',
    'DEFAULT_TRACKER_DOMAINS',
    'ESTIMATED_SAVED_BYTES',
    'ResourceTypeStats',
    'RouteAction',
    'RouteDecision',
    'TRANSPARENT_PNG_1X1',
    'TRANSPARENT_PNG_1X1_B64',
    'VALID_BANDWIDTH_MODES',
    'async_attach_bandwidth_saver',
    'attach_bandwidth_saver',
]
