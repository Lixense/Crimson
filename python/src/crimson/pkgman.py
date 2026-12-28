import contextlib
import os
import platform
import re
import socket
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from functools import total_ordering
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple, Union
from urllib.parse import urljoin, urlsplit

import orjson
import requests

from camoucore.download import (  # noqa: F401 -- re-exported for the launcher's modules
    GITHUB_TOKEN,
    DownloadBuffer,
    ProgressCallback,
    console,
    flatten_single_root,
    rprint,
    unzip,
    verify_sha256,
    webdl,
    write_atomic,
)
from camoucore.download import load_yaml as _load_yaml
from camoucore.host import ARCH_MAP, OS_MAP, OS_NAME  # noqa: F401

from .__version__ import CONSTRAINTS
from .product import PRODUCT
from .exceptions import (
    CrimsonNotInstalled,
    MissingRelease,
    ProfileDirectoryError,
    UnsupportedArchitecture,
    UnsupportedOS,
    UnsupportedVersion,
)

_CACHE_ROOT = os.environ.get("CRIMSON_CACHE_ROOT", "").strip()
INSTALL_DIR: Path = Path(_CACHE_ROOT).resolve() / "crimson" if _CACHE_ROOT else PRODUCT.cache_dir
LOCAL_DATA: Path = Path(os.path.abspath(__file__)).parent
# Values both launchers hard-code, kept in one file the TypeScript package also ships.
LAUNCHER_CONSTANTS: Dict[str, Any] = orjson.loads((LOCAL_DATA / 'launcher-constants.json').read_bytes())

OS_ARCH_MATRIX: Dict[str, List[str]] = {
    'win': ['x86_64', 'i686'],
    'mac': ['x86_64', 'arm64'],
    'lin': ['x86_64', 'arm64', 'i686'],
}

LAUNCH_FILE = {
    'win': 'crimson.exe',
    'mac': '../MacOS/crimson',
    'lin': 'crimson',
}

def ensure_browser_profile_dir(
    env: Optional[Dict[str, Union[str, float, bool]]] = None,
) -> Optional[Path]:
    """Ensure Chromium's Linux configuration directory exists before startup.

    Chromium probes ``~/.config/crimson`` even when Playwright supplies a
    temporary profile. On a read-only HOME, a missing directory makes startup
    stall; an existing directory may itself remain read-only.
    """
    if OS_NAME != 'lin':
        return None

    environment = os.environ if env is None else env
    configured_home = environment.get('HOME')
    home = Path(str(configured_home)).expanduser() if configured_home else Path.home()
    profile_dir = home / '.config' / 'crimson'
    if profile_dir.is_dir():
        return profile_dir

    try:
        profile_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    except OSError as error:
        raise ProfileDirectoryError(
            f"Crimson requires '{profile_dir}' to exist before launch, but it "
            "could not be created. For a read-only runtime, create this directory "
            "before making HOME read-only."
        ) from error

    if not profile_dir.is_dir():
        raise ProfileDirectoryError(
            f"Crimson requires '{profile_dir}' to be a directory before launch."
        )
    return profile_dir


def _parse_semver(version: str) -> Tuple[int, ...]:
    """
    Parse a semver string into a comparable tuple
    """
    version = version.lstrip('^~')
    # A prerelease compares as its release: 0.5.8b1 (PEP 440) and 0.5.8-beta.1
    # (semver) are both 0.5.8 -- not 0.5.0, which is what splitting on '.'
    # alone made of them.
    version = re.split(r'(?<=\d)(?:[-+]|(?:a|b|rc|dev|\.dev|\.post)\d*)', version, maxsplit=1)[0]
    parts = []
    for part in version.split('.'):
        try:
            parts.append(int(part))
        except ValueError:
            parts.append(0)
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts)


def _get_library_version() -> str:
    """
    Get the current library version
    """
    from importlib.metadata import version

    for dist_name in ('crimsonbrowser', 'crimson'):
        try:
            return version(dist_name)
        except Exception:
            continue
    return '0.0.0'


DOWNLOAD_URL_ENV = 'CRIMSON_DOWNLOAD_URL'
LICENSE_KEY_ENV = 'CRIMSON_LICENSE_KEY'
AUTO_DOWNLOAD_ENV = 'CRIMSON_AUTO_DOWNLOAD'
SKIP_FONTS_ENV = 'CRIMSON_SKIP_FONTS'
DEFAULT_RELEASES_URL = 'https://license.crimsonbrowser.com/v1/releases'
DEFAULT_DOWNLOAD_BASE_URL = 'https://license.crimsonbrowser.com/v1/download'
OFFICIAL_RELEASE_CATALOG_ORIGIN = 'https://license.crimsonbrowser.com'
FONTS_CACHE_DIR_NAME = 'fonts-cache'
FONT_FILE_SUFFIXES = ('.ttf', '.otf', '.ttc', '.woff', '.woff2', '.pfb')
LOCK_FILENAME = '.crimson-download.lock'

_SHA256_RE = re.compile(r'^[0-9a-fA-F]{64}$')
_HEAVY_ASSET_MARKERS = ('-full', '-debug', '-symbols', '-pdb', '-bundle', '-fat')

_PROCESS_LOCKS_GUARD = threading.Lock()
_PROCESS_LOCKS: Dict[Path, threading.RLock] = {}
_LOCK_DEPTH = threading.local()


def get_download_base_url() -> Optional[str]:
    """Optional commercial CDN / custom release base or direct archive URL."""
    raw = os.environ.get(DOWNLOAD_URL_ENV, '').strip()
    return raw or None


def _read_license_key_file(path: Path) -> Optional[str]:
    try:
        if not path.is_file():
            return None
        for line in path.read_text(encoding='utf-8').splitlines():
            clean = line.strip()
            if clean and not clean.startswith('#'):
                return clean
    except OSError:
        return None
    return None


def get_license_key() -> Optional[str]:
    """Optional commercial license key sent as Bearer auth to API/custom CDN hosts."""
    raw = os.environ.get(LICENSE_KEY_ENV, '').strip()
    if raw:
        return raw
    for candidate in (Path('license.key'), Path.home() / '.crimson' / 'license.key'):
        found = _read_license_key_file(candidate)
        if found:
            return found
    return None


def is_auto_download_enabled(auto_download: Optional[bool] = None) -> bool:
    """Whether automatic first-launch binary downloads are enabled."""
    if auto_download is not None:
        return bool(auto_download)
    raw = os.environ.get(AUTO_DOWNLOAD_ENV, '').strip().lower()
    return raw not in ('0', 'false', 'no', 'off')


def _is_direct_archive_url(url: str) -> bool:
    return urlsplit(url).path.lower().endswith('.zip')


def resolve_api_url(path: str, base_url: Optional[str] = None) -> str:
    """Resolve a GitHub-style API path against ``CRIMSON_DOWNLOAD_URL`` when set."""
    base = base_url if base_url is not None else get_download_base_url()
    clean_path = path.lstrip('/')
    if not base:
        return f'https://api.github.com/{clean_path}'
    clean_base = base.rstrip('/')
    if clean_base.endswith('/releases'):
        if clean_path.endswith('/releases'):
            return clean_base
        if '/releases/tags/' in clean_path:
            tag = clean_path.split('/releases/tags/', 1)[1]
            return f'{clean_base}/tags/{tag}'
    return f'{clean_base}/{clean_path}'


def resolve_asset_url(url: str, base_url: Optional[str] = None) -> str:
    """Resolve relative asset URLs returned by a custom CDN release manifest."""
    if not url:
        return url
    parsed = urlsplit(url)
    if parsed.scheme:
        return url
    base = base_url if base_url is not None else get_download_base_url()
    if not base:
        return url
    return urljoin(base.rstrip('/') + '/', url)


def _origin_for_auth(url: str) -> Tuple[str, str, Optional[int]]:
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or '').lower()
    port = parsed.port
    if port is None:
        if scheme == 'https':
            port = 443
        elif scheme == 'http':
            port = 80
    return scheme, host, port


def _same_origin_for_auth(url_a: str, url_b: str) -> bool:
    return _origin_for_auth(url_a) == _origin_for_auth(url_b)


def _release_manifest_pubkey(catalog_url: Optional[str] = None, *, required: bool = False) -> Optional[str]:
    """Resolve release trust from explicit config or the packaged official root."""
    override = os.environ.get('CRIMSON_MANIFEST_PUBKEY', '').strip()
    if override:
        return override

    source = (catalog_url or get_download_base_url() or DEFAULT_RELEASES_URL).strip()
    if _same_origin_for_auth(source, OFFICIAL_RELEASE_CATALOG_ORIGIN):
        trust_path = LOCAL_DATA / 'data' / 'release-trust.json'
        try:
            trust = orjson.loads(trust_path.read_bytes())
            key = str(trust.get('public_key_hex') or '').strip().lower()
            if (trust.get('schema') != 1
                    or trust.get('catalog_origin') != OFFICIAL_RELEASE_CATALOG_ORIGIN
                    or trust.get('algorithm') != 'ed25519'
                    or not re.fullmatch(r'[0-9a-f]{64}', key)):
                raise ValueError('unsupported trust-root schema')
            return key
        except (OSError, orjson.JSONDecodeError, AttributeError, ValueError) as exc:
            raise UnsupportedVersion(
                'The packaged release verification key is missing or invalid'
            ) from exc

    if required:
        raise UnsupportedVersion(
            'Set CRIMSON_MANIFEST_PUBKEY to the trusted Ed25519 release key for this catalog.'
        )
    return None


def auth_headers(
    url: str,
    *,
    license_key: Optional[str] = None,
    github_token: Optional[str] = None,
) -> Dict[str, str]:
    """Build Authorization headers for API and commercial CDN requests."""
    key = license_key if license_key is not None else get_license_key()
    token = (
        github_token
        if github_token is not None
        else (os.environ.get('GITHUB_TOKEN') or GITHUB_TOKEN)
    )
    parsed = urlsplit(url)
    host = (parsed.hostname or '').lower()
    local = parsed.scheme == 'http' and host in ('127.0.0.1', '::1', 'localhost')
    if (not host or (parsed.scheme != 'https' and not local)
            or parsed.username is not None or parsed.password is not None):
        return {}

    if _same_origin_for_auth(url, 'https://api.github.com'):
        return {'Authorization': f'Bearer {token}'} if token else {}

    if not key and license_key is None:
        from .licensing import DEFAULT_LICENSE_URL, load_activated_license
        saved = load_activated_license(install_dir=INSTALL_DIR) or {}
        if saved.get('license_key') and _same_origin_for_auth(url, saved.get('license_url') or DEFAULT_LICENSE_URL):
            return {'Authorization': f"Bearer {saved['license_key']}"}

    origins = (get_download_base_url(), os.environ.get('CRIMSON_LICENSE_URL'), DEFAULT_DOWNLOAD_BASE_URL)
    if key and any(origin and _same_origin_for_auth(url, origin) for origin in origins):
        return {'Authorization': f'Bearer {key}'}
    return {}


def _strip_auth_header(headers: Dict[str, str]) -> Dict[str, str]:
    return {k: v for k, v in headers.items() if k.lower() != 'authorization'}


def http_get(
    url: str,
    *,
    stream: bool = False,
    timeout: int = 20,
    headers: Optional[Dict[str, str]] = None,
    max_redirects: int = 10,
) -> requests.Response:
    """GET a URL with manual redirect handling that strips Authorization cross-host.

    Prevents leaking ``CRIMSON_LICENSE_KEY`` or ``GITHUB_TOKEN`` when an API or
    commercial CDN issues a 301/302/307/308 redirect to S3, Azure Blob Storage,
    or GitHub release object storage.
    """
    req_headers = dict(auth_headers(url) if headers is None else headers)
    current_url = url
    for _ in range(max_redirects + 1):
        resp = requests.get(
            current_url,
            stream=stream,
            timeout=timeout,
            headers=req_headers,
            allow_redirects=False,
            verify=requests.certs.where(),
        )
        status = getattr(resp, 'status_code', None)
        if status in (301, 302, 303, 307, 308):
            resp_headers = getattr(resp, 'headers', None) or {}
            location = None
            for hk, hv in resp_headers.items():
                if hk.lower() == 'location':
                    location = hv
                    break
            if not location:
                return resp
            next_url = urljoin(current_url, location)
            if not _same_origin_for_auth(current_url, next_url):
                req_headers = _strip_auth_header(req_headers)
            close_fn = getattr(resp, 'close', None)
            if callable(close_fn):
                close_fn()
            current_url = next_url
            continue
        return resp
    raise requests.TooManyRedirects(f'Exceeded {max_redirects} redirects for {url}')


def _parse_version_tuple(version: str) -> Tuple[int, ...]:
    """Parse a numeric Chromium version like '159.0.8154.112' into a comparable tuple."""
    raw = str(version or '').strip().split('-', 1)[0]
    parts: List[int] = []
    for part in raw.split('.'):
        if part.isdigit():
            parts.append(int(part))
        else:
            break
    return tuple(parts)


def verify_release_manifest(
    manifest: Dict[str, Any],
    *,
    pubkey_hex: Optional[str] = None,
    sig_override: Optional[str] = None,
) -> Dict[str, Any]:
    """Verify Ed25519 signature on a release ``manifest.json``.

    Fails closed when ``manifest_sig`` is present and invalid, or when a
    ``pubkey_hex`` (explicit or ``CRIMSON_MANIFEST_PUBKEY``) is configured and
    no signature is provided.
    """
    import json

    if not isinstance(manifest, dict):
        raise UnsupportedVersion('Release manifest must be a JSON object')

    effective_pub = (
        pubkey_hex if pubkey_hex is not None else
        os.environ.get('CRIMSON_MANIFEST_PUBKEY', '')
    ).strip().lower()
    sig_b64 = (sig_override if sig_override is not None else str(manifest.get('manifest_sig') or '')).strip()

    if not sig_b64:
        if effective_pub:
            raise UnsupportedVersion(
                'Release manifest is unsigned (missing manifest_sig) with a configured verification key'
            )
        return manifest

    if not effective_pub:
        # Signature present without configured pubkey: verify only format sanity.
        if len(sig_b64) < 64:
            raise UnsupportedVersion('Release manifest carries a malformed manifest_sig')
        return manifest

    from .licensing import LicenseError, b64url_decode, ed25519_verify

    try:
        pub_bytes = bytes.fromhex(effective_pub)
        sig_bytes = b64url_decode(sig_b64)
    except (ValueError, LicenseError) as exc:
        raise UnsupportedVersion(f'Invalid manifest signature or public key: {exc}') from exc

    unsigned = {k: v for k, v in manifest.items() if k != 'manifest_sig'}
    canonical = json.dumps(unsigned, sort_keys=True, separators=(',', ':')).encode('utf-8')
    if len(pub_bytes) != 32 or len(sig_bytes) != 64 or not ed25519_verify(pub_bytes, canonical, sig_bytes):
        raise UnsupportedVersion('Release manifest Ed25519 signature verification failed')
    return manifest


def enforce_min_safe_version(
    version: str,
    build: str = '',
    *,
    min_safe_version: Optional[str] = None,
    approved_versions: Optional[List[str]] = None,
) -> None:
    """Enforce anti-downgrade floor against ``min_safe_version``.

    Allows authenticated rollback to versions explicitly listed in
    ``approved_versions`` (from a verified release manifest).
    """
    floor = (min_safe_version if min_safe_version is not None else os.environ.get('CRIMSON_MIN_SAFE_VERSION', '')).strip()
    if not floor:
        return
    target_t = _parse_version_tuple(version)
    floor_t = _parse_version_tuple(floor)
    if not target_t or not floor_t:
        return
    if target_t >= floor_t:
        return
    approved = {str(v).strip() for v in (approved_versions or []) if str(v).strip()}
    full = f'{version}-{build}' if build else version
    if version in approved or full in approved:
        return
    raise UnsupportedVersion(
        f'Refusing downgrade to Crimson {full}: below min_safe_version {floor} '
        '(not in approved_versions rollback allowlist).'
    )


def download_asset(
    url: str,
    buffer: DownloadBuffer,
    *,
    desc: Optional[str] = None,
    bar: bool = True,
    resume_path: Optional[Union[str, Path]] = None,
) -> DownloadBuffer:
    """Stream an asset into ``buffer`` using commercial CDN auth + safe redirects.

    When ``resume_path`` is supplied and already contains partial bytes from an
    interrupted download, sends ``Range: bytes=<offset>-`` and resumes safely.
    """
    from rich.progress import (
        BarColumn,
        DownloadColumn,
        Progress,
        SpinnerColumn,
        TextColumn,
        TimeRemainingColumn,
        TransferSpeedColumn,
    )

    offset = 0
    part_file = Path(resume_path) if resume_path is not None else None
    if part_file is not None and part_file.is_file():
        offset = part_file.stat().st_size

    headers = dict(auth_headers(url))
    if offset > 0:
        headers['Range'] = f'bytes={offset}-'

    response = http_get(url, stream=True, timeout=60, headers=headers)
    status = getattr(response, 'status_code', 200)

    if offset > 0 and status == 416:
        # Corrupt/oversized partial file: truncate safely and restart from byte 0.
        # (On Windows, an open handle to part_file prevents unlinking it in place.)
        close_fn = getattr(response, 'close', None)
        if callable(close_fn):
            close_fn()
        offset = 0
        buffer.seek(0)
        if hasattr(buffer, 'truncate'):
            buffer.truncate(0)
        if part_file is not None:
            try:
                buf_name = getattr(buffer, 'name', None)
                if not buf_name or Path(str(buf_name)).resolve() != part_file.resolve():
                    part_file.unlink(missing_ok=True)
            except OSError:
                pass
        headers = _strip_range_header(headers)
        response = http_get(url, stream=True, timeout=60, headers=headers)
        status = getattr(response, 'status_code', 200)

    response.raise_for_status()

    if offset > 0 and status == 206:
        buffer.seek(offset)
    else:
        offset = 0
        buffer.seek(0)
        if hasattr(buffer, 'truncate'):
            buffer.truncate(0)

    content_len = int((getattr(response, 'headers', None) or {}).get('content-length', 0) or 0)
    total_size = (offset + content_len) if content_len else 0
    block_size = 8192

    if bar:
        with Progress(
            SpinnerColumn(),
            TextColumn('[progress.description]{task.description}'),
            BarColumn(),
            DownloadColumn(),
            TransferSpeedColumn(),
            TimeRemainingColumn(),
            console=console,
        ) as progress:
            task = progress.add_task(desc or 'Downloading', total=total_size or None, completed=offset)
            for data in response.iter_content(block_size):
                if data:
                    size = buffer.write(data)
                    progress.update(task, advance=size)
    else:
        for data in response.iter_content(block_size):
            if data:
                buffer.write(data)

    buffer.seek(0)
    return buffer


def _strip_range_header(headers: Dict[str, str]) -> Dict[str, str]:
    return {k: v for k, v in headers.items() if k.lower() != 'range'}


def _asset_preference_key(name: str) -> Tuple[int, str]:
    """Sort key that prefers standalone slim ``crimson-*.zip`` assets."""
    lower = name.lower()
    is_crimson_zip = lower.startswith('crimson-') and lower.endswith('.zip')
    is_heavy = any(marker in lower for marker in _HEAVY_ASSET_MARKERS)
    if is_crimson_zip and '-slim' in lower:
        tier = 0
    elif is_crimson_zip and not is_heavy:
        tier = 1
    elif is_crimson_zip:
        tier = 2
    else:
        tier = 3
    return (tier, lower)


def parse_sha256_sidecar(text: str, asset_name: Optional[str] = None) -> Optional[str]:
    """Extract a 64-hex SHA256 digest from a ``.sha256`` sidecar or ``SHA256SUMS``."""
    lines = [line.strip() for line in text.splitlines() if line.strip() and not line.strip().startswith('#')]
    if not lines:
        return None
    if len(lines) == 1:
        token = lines[0].split()[0]
        return token.lower() if _SHA256_RE.match(token) else None
    if asset_name:
        target = asset_name.lower()
        for line in lines:
            parts = line.split(None, 1)
            if len(parts) == 2 and _SHA256_RE.match(parts[0]):
                fname = parts[1].lstrip('*').strip()
                if os.path.basename(fname).lower() == target:
                    return parts[0].lower()
    return None


def find_sidecar_sha256_url(asset: Dict[str, Any], release: Optional[Dict[str, Any]]) -> Optional[str]:
    """Locate a ``<asset>.sha256`` (or ``SHA256SUMS``) sidecar URL in a release."""
    if not release:
        return None
    asset_name = str(asset.get('name') or '')
    if not asset_name:
        return None
    exact_name = f'{asset_name}.sha256'.lower()
    fallback_url: Optional[str] = None
    for candidate in release.get('assets') or []:
        cname = str(candidate.get('name') or '').lower()
        url = candidate.get('browser_download_url')
        if not url:
            continue
        if cname == exact_name:
            return resolve_asset_url(url)
        if cname in ('sha256sums', 'sha256sums.txt', 'checksums.sha256') and fallback_url is None:
            fallback_url = resolve_asset_url(url)
    return fallback_url


def fetch_sha256_sidecar(url: str, asset_name: Optional[str] = None) -> Optional[str]:
    """Download and parse a ``.sha256`` sidecar file; returns None on 404."""
    resp = http_get(url, timeout=20)
    if getattr(resp, 'status_code', None) == 404:
        return None
    resp.raise_for_status()
    return parse_sha256_sidecar(getattr(resp, 'text', '') or '', asset_name=asset_name)


def _pid_is_alive(pid: int) -> bool:
    """Return True if a process with ``pid`` currently exists on this host."""
    if pid <= 0:
        return False
    if sys.platform == 'win32':
        import ctypes

        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        STILL_ACTIVE = 259
        ERROR_ACCESS_DENIED = 5
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
        if not handle:
            return ctypes.get_last_error() == ERROR_ACCESS_DENIED or kernel32.GetLastError() == ERROR_ACCESS_DENIED
        try:
            exit_code = ctypes.c_ulong()
            if not kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                return False
            return exit_code.value == STILL_ACTIVE
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def _is_lock_stale(lock_path: Path, stale_after: float) -> bool:
    """Determine whether an existing download lock belongs to a dead or timed-out owner."""
    try:
        stat = lock_path.stat()
    except FileNotFoundError:
        return False

    now = time.time()
    raw = b''
    try:
        raw = lock_path.read_bytes()
    except FileNotFoundError:
        return False
    except OSError:
        return (now - stat.st_mtime) >= stale_after

    if not raw.strip():
        # Give a brand-new creator a short window to finish writing its metadata.
        return (now - stat.st_mtime) >= 5.0

    try:
        payload = orjson.loads(raw)
    except orjson.JSONDecodeError:
        return (now - stat.st_mtime) >= 5.0

    created_at = payload.get('created_at')
    if isinstance(created_at, (int, float)) and (now - float(created_at)) >= stale_after:
        return True

    pid = payload.get('pid')
    owner_host = payload.get('hostname')
    if isinstance(pid, int) and pid > 0:
        if not owner_host or owner_host == socket.gethostname():
            if not _pid_is_alive(pid):
                return True

    return (now - stat.st_mtime) >= stale_after


def _get_process_rlock(lock_path: Path) -> threading.RLock:
    with _PROCESS_LOCKS_GUARD:
        rlock = _PROCESS_LOCKS.get(lock_path)
        if rlock is None:
            rlock = threading.RLock()
            _PROCESS_LOCKS[lock_path] = rlock
        return rlock


@contextlib.contextmanager
def download_lock(
    install_dir: Optional[Path] = None,
    *,
    timeout: float = 600.0,
    stale_after: float = 600.0,
    poll_interval: float = 0.1,
) -> Iterator[Path]:
    """Cross-process and cross-thread re-entrant lock at ``<install_dir>/.crimson-download.lock``.

    Serializes concurrent first-launch downloads across workers on the same host
    and automatically recovers stale locks left behind by crashed processes.
    """
    root = Path(install_dir) if install_dir is not None else INSTALL_DIR
    root.mkdir(parents=True, exist_ok=True)
    lock_path = (root / LOCK_FILENAME).resolve()

    rlock = _get_process_rlock(lock_path)
    depths: Dict[Path, int] = getattr(_LOCK_DEPTH, 'counts', None)
    if depths is None:
        depths = {}
        _LOCK_DEPTH.counts = depths

    rlock.acquire()
    try:
        current_depth = depths.get(lock_path, 0)
        if current_depth > 0:
            depths[lock_path] = current_depth + 1
            try:
                yield lock_path
            finally:
                depths[lock_path] = current_depth
            return

        deadline = time.monotonic() + timeout
        acquired = False
        while not acquired:
            try:
                fd = os.open(
                    str(lock_path),
                    os.O_CREAT | os.O_EXCL | os.O_WRONLY,
                    0o600,
                )
            except FileExistsError:
                if _is_lock_stale(lock_path, stale_after):
                    try:
                        lock_path.unlink()
                    except FileNotFoundError:
                        pass
                    continue
                if time.monotonic() >= deadline:
                    raise TimeoutError(
                        f'Timed out after {timeout:.1f}s waiting for download lock {lock_path}'
                    )
                time.sleep(poll_interval)
            else:
                try:
                    payload = orjson.dumps({
                        'pid': os.getpid(),
                        'created_at': time.time(),
                        'hostname': socket.gethostname(),
                    })
                    os.write(fd, payload)
                    os.fsync(fd)
                finally:
                    os.close(fd)
                acquired = True

        depths[lock_path] = 1
        try:
            yield lock_path
        finally:
            depths.pop(lock_path, None)
            try:
                lock_path.unlink()
            except FileNotFoundError:
                pass
    finally:
        rlock.release()


def _find_version_constraints(versions: List[Dict], library_version: str) -> Optional[Dict]:
    """
    Find the browser build constraint for the current library version
    """
    lib_parts = _parse_semver(library_version)
    newest: Optional[Dict] = None
    newest_min: Optional[Tuple[int, ...]] = None
    for entry in versions:
        py_lib = entry.get('python_library', {})
        lib_min = _parse_semver(py_lib.get('min', '0'))
        lib_max = _parse_semver(py_lib.get('max', '999'))
        if lib_min <= lib_parts < lib_max:
            return entry.get('browser')
        if newest_min is None or lib_min > newest_min:
            newest_min, newest = lib_min, entry.get('browser')
    return newest


def _channel_bounds(
    browser: Optional[Dict], channel: str
) -> Tuple[Optional[str], Optional[str]]:
    """
    Get the min and max build bounds for a channel
    """
    if not browser:
        return None, None
    if 'stable' in browser or 'prerelease' in browser:
        section = browser.get(channel) or {}
        return section.get('min'), section.get('max')
    return browser.get('min'), browser.get('max')


@dataclass
class RepoConfig:
    """
    Configuration for a Crimson repository
    """

    repos: List[str]  # Primary + fallback GitHub repos
    name: str
    pattern: str
    os_map: Dict[str, str]
    arch_map: Dict[str, str]
    stable_min: Optional[str] = None
    stable_max: Optional[str] = None
    prerelease_min: Optional[str] = None
    prerelease_max: Optional[str] = None

    @property
    def repo(self) -> str:
        """
        Primary GitHub repo
        """
        return self.repos[0]

    @staticmethod
    def load_repos(spoof_library_version: Optional[str] = None) -> List['RepoConfig']:
        """
        Load repository configurations from repos.yml
        """
        data = load_yaml('repos.yml')
        return [RepoConfig.from_dict(r, spoof_library_version) for r in data.get('browsers', [])]

    @staticmethod
    def get_default_name() -> str:
        """
        Get the default repo name from repos.yml
        """
        data = load_yaml('repos.yml')
        return data.get('default', {}).get('browser', 'Official')

    @staticmethod
    def from_dict(d: Dict, spoof_library_version: Optional[str] = None) -> 'RepoConfig':
        """
        Create RepoConfig from dictionary
        """
        if 'pattern' not in d:
            raise ValueError(f"Repo '{d.get('name', 'unknown')}' missing required pattern")

        browser: Optional[Dict] = None
        if d.get('versions'):
            library_version = spoof_library_version or _get_library_version()
            browser = _find_version_constraints(d['versions'], library_version)
        stable_min, stable_max = _channel_bounds(browser, 'stable')
        prerelease_min, prerelease_max = _channel_bounds(browser, 'prerelease')

        # Parse comma separated repos list (primary + fallbacks)
        raw_repo = d['repo']
        repos = [r.strip() for r in raw_repo.split(',')] if isinstance(raw_repo, str) else raw_repo

        return RepoConfig(
            repos=repos,
            name=d['name'],
            pattern=d['pattern'],
            os_map=OS_MAP,
            arch_map=ARCH_MAP,
            stable_min=stable_min,
            stable_max=stable_max,
            prerelease_min=prerelease_min,
            prerelease_max=prerelease_max,
        )

    @staticmethod
    def get_default() -> 'RepoConfig':
        """
        Get the default repository config
        """
        default_name = RepoConfig.get_default_name()
        repo = RepoConfig.find_by_name(default_name)
        if repo:
            return repo
        return RepoConfig.load_repos()[0]

    @staticmethod
    def find_by_name(name: str) -> Optional['RepoConfig']:
        """
        Find a repo config by name (case-insensitive)
        """
        name_lower = name.lower()
        for repo in RepoConfig.load_repos():
            if repo.name.lower() == name_lower:
                return repo
        return None

    def get_os_name(self, spoof_os: Optional[str] = None) -> str:
        """
        Get the mapped OS name
        """
        if spoof_os:
            return spoof_os
        os_name = self.os_map.get(sys.platform)
        if not os_name:
            raise UnsupportedOS(f"OS {sys.platform} is not supported")
        return os_name

    def get_arch(self, spoof_arch: Optional[str] = None) -> str:
        """
        Get the mapped architecture
        """
        if spoof_arch:
            return spoof_arch
        plat_arch = platform.machine().lower()
        arch = self.arch_map.get(plat_arch)
        if not arch:
            raise UnsupportedArchitecture(f"Architecture {plat_arch} is not supported")
        return arch

    def build_pattern(
        self, spoof_os: Optional[str] = None, spoof_arch: Optional[str] = None
    ) -> re.Pattern:
        """
        Build asset regex from the config pattern string
        """
        replacements = {
            'name': r'(?P<name>\w+)',
            'version': r'(?P<version>[^-]+)',
            'build': r'(?P<build>[^-]+)',
            'os': re.escape(self.get_os_name(spoof_os)),
            'arch': re.escape(self.get_arch(spoof_arch)),
        }
        pattern = self.pattern.replace('.', r'\.')
        regex = re.sub(r'\{(\w+)\}', lambda m: replacements.get(m[1], m[0]), pattern)
        return re.compile(f'{regex}$')

    def is_version_supported(self, version: 'Version', is_prerelease: bool = False) -> bool:
        """
        Check if a build is within the supported range for its channel
        """
        if is_prerelease:
            build_min, build_max = self.prerelease_min, self.prerelease_max
        else:
            build_min, build_max = self.stable_min, self.stable_max
        if build_min is None or build_max is None:
            return True
        return Version(build=build_min) <= version <= Version(build=build_max)


@total_ordering
@dataclass
class Version:
    """
    A comparable version string (up to 5 parts)
    """

    build: str
    version: Optional[str] = None

    def __post_init__(self) -> None:
        self.sorted_rel = tuple(
            [
                *(int(x) if x.isdigit() else ord(x[0]) - 1024 for x in self.build.split('.')),
                *(0 for _ in range(5 - self.build.count('.'))),
            ]
        )

    @property
    def full_string(self) -> str:
        return f"{self.version}-{self.build}"

    @property
    def is_alpha(self) -> bool:
        """
        Whether the build channel is alpha (like 'alpha.26')
        """
        return self.build.split('.')[0].lower() == 'alpha'

    def __eq__(self, other) -> bool:
        return self.sorted_rel == other.sorted_rel

    def __lt__(self, other) -> bool:
        return self.sorted_rel < other.sorted_rel

    def is_supported(self) -> bool:
        return effective_version_min() <= self < VERSION_MAX

    @staticmethod
    def from_path(path: Optional[Path] = None) -> 'Version':
        """
        Get the version from version.json at the given path
        """
        version_path = (path or INSTALL_DIR) / 'version.json'
        if not os.path.exists(version_path):
            raise FileNotFoundError(
                f"Version information not found at {version_path}. "
                "Please run `crimson fetch` to install."
            )
        with open(version_path, 'rb') as f:
            version_data = orjson.loads(f.read())
            if 'release' in version_data:
                version_data['build'] = version_data.pop('release')
            elif 'tag' in version_data:
                version_data['build'] = version_data.pop('tag')
            return Version(
                build=version_data['build'],
                version=version_data.get('version'),
            )

    @staticmethod
    def build_minmax() -> Tuple['Version', 'Version']:
        return Version(build=CONSTRAINTS.MIN_VERSION), Version(build=CONSTRAINTS.MAX_VERSION)


VERSION_MIN, VERSION_MAX = Version.build_minmax()


def _resolved_playwright_version() -> Optional[Tuple[int, ...]]:
    """The installed Playwright version, or None if it cannot be determined."""
    from importlib.metadata import version

    try:
        return _parse_semver(version('playwright'))
    except Exception:
        return None


def effective_version_min() -> 'Version':
    """The lowest browser build this install can actually talk to.

    VERSION_MIN, raised by whatever the resolved Playwright requires. When the
    Playwright version cannot be read we fall back to VERSION_MIN rather than
    assuming the worst: a spurious forced re-download is worse than leaving a
    working install alone, and pyproject caps Playwright anyway.
    """
    floor = VERSION_MIN
    playwright_version = _resolved_playwright_version()
    if playwright_version is None:
        return floor
    for required_playwright, build in CONSTRAINTS.PLAYWRIGHT_BROWSER_FLOORS:
        if playwright_version >= required_playwright and floor < Version(build=build):
            floor = Version(build=build)
    return floor


def interface_supported(interface: int) -> bool:
    """Whether this library speaks a browser's declared interface."""
    return CONSTRAINTS.MIN_INTERFACE <= interface <= CONSTRAINTS.INTERFACE


_release_manifests: Dict[Any, Dict[str, Any]] = {}


def fetch_release_manifest(
    release: Dict,
    *,
    require_signature: bool = False,
    catalog_url: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """Fetch and verify ``manifest.json`` (including Ed25519 ``manifest_sig``) for a release."""
    pubkey = (
        _release_manifest_pubkey(catalog_url, required=True)
        if require_signature else os.environ.get('CRIMSON_MANIFEST_PUBKEY', '').strip() or None
    )
    manifest_asset = next((a for a in release.get('assets', []) if a.get('name') == 'manifest.json'), None)
    if manifest_asset is None:
        if require_signature or pubkey:
            raise UnsupportedVersion('The release feed must include a signed manifest')
        return None
    key = resolve_asset_url(manifest_asset['browser_download_url'])
    if key not in _release_manifests:
        resp = http_get(resolve_asset_url(manifest_asset['browser_download_url']), timeout=20)
        resp.raise_for_status()
        manifest = resp.json()
        sig_override: Optional[str] = None
        if isinstance(manifest, dict) and not manifest.get('manifest_sig'):
            sig_asset = next((a for a in release.get('assets', []) if a.get('name') == 'manifest.json.sig'), None)
            if sig_asset and sig_asset.get('browser_download_url'):
                sig_resp = http_get(resolve_asset_url(sig_asset['browser_download_url']), timeout=20)
                if getattr(sig_resp, 'status_code', 0) == 200:
                    sig_override = (getattr(sig_resp, 'text', '') or '').strip()
        verify_release_manifest(manifest, pubkey_hex=pubkey, sig_override=sig_override)
        if sig_override:
            manifest = {**manifest, 'manifest_sig': sig_override}
        _release_manifests[key] = manifest
    # Recheck cached bytes against current trust, including after key rotation.
    return verify_release_manifest(_release_manifests[key], pubkey_hex=pubkey)


def _release_sha256(
    asset: Dict, release: Optional[Dict], *, require_signature: bool = False
) -> Optional[str]:
    if require_signature or os.environ.get('CRIMSON_MANIFEST_PUBKEY'):
        manifest = fetch_release_manifest(release or {}, require_signature=require_signature) or {}
        entry = manifest.get('assets', {}).get(asset['name'], {})
        digest = entry.get('sha256')
        if not isinstance(digest, str) or not re.fullmatch(r'[0-9a-fA-F]{64}', digest):
            raise UnsupportedVersion('Missing signed SHA-256 for the requested release asset')
        return digest.lower()
    digest = asset.get('digest') or ''
    return digest.split(':', 1)[1] if digest.startswith('sha256:') else None


def release_interface(release: Dict, *, require_signature: bool = False) -> int:
    """
    The browser interface a GitHub release declares in its manifest.json. A
    release without a manifest, or a manifest without the field, predates the
    field and is interface 1.
    """
    manifest = fetch_release_manifest(release, require_signature=require_signature)
    return int((manifest or {}).get('interface', 1))


def installed_interface(path: Path) -> int:
    """The interface recorded in an install's version.json at install time."""
    with open(path / 'version.json', 'rb') as f:
        return int(orjson.loads(f.read()).get('interface', 1))


def upgrade_message(version: 'Version', interface: int) -> str:
    """Why a browser needs a newer package, and the command that gets one."""
    return (
        f"Crimson v{version.full_string} needs a newer crimson package: it uses browser interface "
        f"{interface}, and this package supports {CONSTRAINTS.MIN_INTERFACE}-"
        f"{CONSTRAINTS.INTERFACE}. Upgrade with `pip install -U crimson`."
    )


def incompatible_message(version: 'Version', interface: int) -> str:
    return (
        f"{upgrade_message(version, interface)} "
        f"Or run `crimson fetch` to install a browser this package supports."
    )


_outdated_warned = False


def warn_if_package_outdated() -> None:
    """
    Warn once when the last `crimson sync` found a browser release that needs
    a newer package. Reads the sync cache, so a launch makes no request.
    """
    global _outdated_warned
    from .multiversion import load_repo_cache

    if _outdated_warned:
        return
    newer = load_repo_cache().get('incompatible') or []
    if not newer:
        return
    _outdated_warned = True
    newest = max(newer, key=lambda v: Version(build=v['build'], version=v['version']))
    import warnings

    warnings.warn(
        upgrade_message(Version(build=newest['build'], version=newest['version']), newest['interface']),
        RuntimeWarning,
        stacklevel=3,
    )


@dataclass
class AvailableVersion:
    """
    Information about an available Crimson version from GitHub
    """

    version: Version
    url: str
    is_prerelease: bool
    # GitHub metadata for tracking changes
    asset_id: Optional[int] = None
    asset_size: Optional[int] = None
    asset_updated_at: Optional[str] = None
    sha256: Optional[str] = None
    asset_created_at: Optional[str] = None
    interface: int = 1
    sha256_url: Optional[str] = None
    asset_name: Optional[str] = None
    release: Optional[Dict[str, Any]] = None

    @property
    def sha8(self) -> str:
        """
        First 8 hex chars of the sha256, or empty when unknown
        """
        return (self.sha256 or "")[:8]

    @property
    def display(self) -> str:
        """
        Display string for the version
        """
        pre = " (prerelease)" if self.is_prerelease else ""
        return f"v{self.version.full_string}{pre}"

    def to_metadata(self) -> Dict[str, Any]:
        """
        Return metadata dict for storing in version.json
        """
        return {
            'version': self.version.version,
            'build': self.version.build,
            'prerelease': self.is_prerelease,
            'asset_id': self.asset_id,
            'asset_size': self.asset_size,
            'asset_updated_at': self.asset_updated_at,
            'sha256': self.sha256,
            'created_at': self.asset_created_at,
            'interface': self.interface,
        }


class CrimsonFetcher:
    """
    Handles fetching and installing Crimson
    """

    def __init__(
        self,
        repo_config: Optional[RepoConfig] = None,
        selected_version: Optional[AvailableVersion] = None,
    ) -> None:
        self.repo_config = repo_config or RepoConfig.get_default()
        self.github_repos: List[str] = self.repo_config.repos
        self.github_repo = self.github_repos[0]
        self.is_prerelease: bool = False

        self.arch = self.get_platform_arch()
        self._version_obj: Optional[Version] = None
        self._selected_version: Optional[AvailableVersion] = None
        self.pattern: re.Pattern = self.repo_config.build_pattern()
        self.installed_sha256: Optional[str] = None
        self.installed_sha256_url: Optional[str] = None
        self.installed_asset_name: Optional[str] = None
        self.installed_created_at: Optional[str] = None
        self.installed_interface: int = 1
        self.release = selected_version.release if selected_version else None

        if selected_version:
            self._selected_version = selected_version
            self._version_obj = selected_version.version
            self._url = selected_version.url
            self.is_prerelease = selected_version.is_prerelease
            self.installed_sha256 = selected_version.sha256
            self.installed_sha256_url = selected_version.sha256_url
            self.installed_asset_name = selected_version.asset_name
            self.installed_created_at = selected_version.asset_created_at
            self.installed_interface = selected_version.interface
        else:
            self.fetch_latest()

    @property
    def installed_sha8(self) -> str:
        """
        First 8 hex chars of the installed asset sha, or empty
        """
        return (self.installed_sha256 or "")[:8]

    def check_asset(
        self, asset: Dict, release: Optional[Dict] = None
    ) -> Optional[Tuple[Version, str]]:
        """
        Match a release asset against version constraints, OS, and arch
        """
        match = self.pattern.match(asset['name'])
        if not match:
            return None

        version = Version(build=match['build'], version=match['version'])
        # A released library installs exactly the browser it was released with
        # (browser_pin.py), unless the user explicitly chose something else.
        from .browser_pin import effective_pin, matches

        pin = effective_pin()
        if pin and not matches(pin, self.repo_config.name, match['version'], match['build']):
            return None
        is_prerelease = bool(release and release.get('prerelease')) or version.is_alpha
        if not pin and not self.repo_config.is_version_supported(version, is_prerelease):
            return None
        interface = release_interface(release, require_signature=True) if release else 1
        if not interface_supported(interface):
            rprint(incompatible_message(version, interface), fg="yellow")
            return None
        if release:
            manifest = fetch_release_manifest(release, require_signature=True)
            if isinstance(manifest, dict):
                enforce_min_safe_version(
                    match['version'],
                    match['build'],
                    min_safe_version=manifest.get('min_safe_version'),
                    approved_versions=manifest.get('approved_versions'),
                )
        self.installed_interface = interface

        self.installed_sha256 = _release_sha256(asset, release, require_signature=bool(release))
        self.release = release
        self.installed_sha256_url = find_sidecar_sha256_url(asset, release)
        self.installed_asset_name = asset.get('name')
        self.installed_created_at = asset.get('created_at')

        return version, resolve_asset_url(asset['browser_download_url'])

    def missing_asset_error(self) -> None:
        raise MissingRelease(
            f"No matching release found for {OS_NAME} {self.arch} in the "
            f"supported range. Please update the Python library."
        )

    def _get_releases(self, github_repo: str) -> List[Dict]:
        """
        Fetch releases from a single GitHub repo
        """
        return github_api(f"repos/{github_repo}/releases")

    def get_asset(self) -> Tuple[Version, str]:
        """
        Fetch the first matching release asset, trying fallback repos on failure.
        Honors ``CRIMSON_DOWNLOAD_URL`` (direct archive URL or custom CDN release API)
        and prefers standalone slim ``crimson-*.zip`` assets when available.
        """
        direct_url = get_download_base_url()
        if direct_url and _is_direct_archive_url(direct_url):
            if os.environ.get('CRIMSON_MANIFEST_PUBKEY'):
                raise UnsupportedVersion('Use the signed release feed instead of a direct archive URL')
            parsed = urlsplit(direct_url)
            filename = os.path.basename(parsed.path)
            match = self.pattern.match(filename)
            if match:
                version = Version(build=match['build'], version=match['version'])
            else:
                version = Version(build='custom', version='custom')
            self.installed_asset_name = filename
            sidecar_path = f'{parsed.path}.sha256'
            self.installed_sha256_url = parsed._replace(path=sidecar_path).geturl()
            self.is_prerelease = version.is_alpha
            return version, direct_url

        last_error = None
        for repo in self.github_repos:
            try:
                releases = self._get_releases(repo)
                for release in releases:
                    assets = sorted(
                        release.get('assets') or [],
                        key=lambda a: _asset_preference_key(str(a.get('name') or '')),
                    )
                    for asset in assets:
                        if data := self.check_asset(asset, release):
                            self.github_repo = repo
                            self.is_prerelease = release.get('prerelease', False)
                            return data
            except Exception as e:
                last_error = e
                continue

        if last_error:
            raise last_error
        self.missing_asset_error()

    def get_platform_arch(self) -> str:
        """
        Get the current platform architecture
        """
        arch = self.repo_config.get_arch()
        if arch not in OS_ARCH_MATRIX[OS_NAME]:
            raise UnsupportedArchitecture(f"Architecture {arch} is not supported for {OS_NAME}")

        return arch

    def fetch_latest(self) -> None:
        """
        Fetch the latest crimson release for the current platform
        """
        self._version_obj, self._url = self.get_asset()

    @staticmethod
    def download_file(
        file: DownloadBuffer,
        url: str,
        *,
        resume_path: Optional[Union[str, Path]] = None,
    ) -> DownloadBuffer:
        """
        Download a file from the given URL (supporting HTTP Range resume via ``resume_path``)
        """
        rprint(f'Downloading package: {url}')
        return download_asset(url, buffer=file, resume_path=resume_path)

    def install(self, replace: bool = False) -> None:
        """
        Download and install crimson to a versioned subdirectory
        """
        from .multiversion import install_versioned
        from .widevine import _resolve_default_executable, maybe_ensure_widevine_for_launch

        if self._selected_version:
            self._revalidate_selected_version()
        install_versioned(self, replace=replace)
        ensure_browser_profile_dir()
        maybe_ensure_widevine_for_launch(_resolve_default_executable(INSTALL_DIR))

    def _revalidate_selected_version(self) -> None:
        """Replace sync-cache metadata with the corresponding signed release asset."""
        selected = self._selected_version
        if selected is None:
            return

        release = selected.release
        if release is None:
            tag = f"v{selected.version.full_string}"
            for repo in self.github_repos:
                try:
                    release = github_api(f"repos/{repo}/releases/tags/{tag}")
                    break
                except requests.HTTPError as exc:
                    if exc.response is None or exc.response.status_code != 404:
                        raise
            if release is None:
                raise MissingRelease(f"No signed release found for {tag}")

        manifest = fetch_release_manifest(release, require_signature=True) or {}
        if (manifest.get("version"), manifest.get("release")) != (
            selected.version.version, selected.version.build
        ):
            raise UnsupportedVersion("The signed release does not match the selected build")

        asset = next((
            item for item in release.get("assets", [])
            if item.get("name") == selected.asset_name
        ), None) if selected.asset_name else None
        if asset is None:
            asset = next((
                item for item in release.get("assets", [])
                if (match := self.pattern.match(str(item.get("name") or "")))
                and match["version"] == selected.version.version
                and match["build"] == selected.version.build
            ), None)
        if asset is None or not asset.get("browser_download_url"):
            raise MissingRelease(f"The signed release does not contain {selected.version.full_string}")

        digest = _release_sha256(asset, release, require_signature=True)
        if selected.sha256 and selected.sha256.lower() != (digest or "").lower():
            raise UnsupportedVersion("The cached release digest does not match the signed release")
        selected.release = release
        selected.asset_name = asset.get("name")
        selected.sha256 = digest
        selected.sha256_url = find_sidecar_sha256_url(asset, release)
        selected.url = resolve_asset_url(asset["browser_download_url"])
        self.release = release
        self._url = selected.url
        self.installed_asset_name = selected.asset_name
        self.installed_sha256 = digest
        self.installed_sha256_url = selected.sha256_url
        self.installed_interface = int(manifest.get("interface", 1))

    @property
    def url(self) -> str:
        if self._url is None:
            raise ValueError("Url is not available. Make sure to run fetch_latest first.")
        return self._url

    @property
    def version(self) -> str:
        if self._version_obj is None or not self._version_obj.version:
            raise ValueError("Version is not available. Make sure to run the fetch_latest first.")

        return self._version_obj.version

    @property
    def build(self) -> str:
        if self._version_obj is None:
            raise ValueError(
                "Build information is not available. Make sure to run the installation first."
            )

        return self._version_obj.build

    @property
    def verstr(self) -> str:
        if self._version_obj is None:
            raise ValueError("Version is not available. Make sure to run the installation first.")
        return self._version_obj.full_string


def _resolve_default_download_base(base_url: Optional[str] = None) -> str:
    """Base URL for downloading split font packs and sidecars."""
    base = (base_url if base_url is not None else get_download_base_url()) or ''
    clean = base.rstrip('/')
    if not clean:
        return DEFAULT_DOWNLOAD_BASE_URL
    if clean.endswith('/releases'):
        return clean[:-len('/releases')] + '/download'
    if _is_direct_archive_url(clean):
        return clean.rsplit('/', 1)[0]
    return clean


def _dir_has_font_files(directory: Path) -> bool:
    if not directory.is_dir():
        return False
    for _root, _dirs, files in os.walk(directory):
        if any(name.lower().endswith(FONT_FILE_SUFFIXES) for name in files):
            return True
    return False


def _browser_resources_dir(install_dir: Path) -> Path:
    mac_res = install_dir / 'Crimson.app' / 'Contents' / 'Resources'
    if mac_res.is_dir():
        return mac_res
    return install_dir


def _fonts_cache_dir(os_short: Optional[str] = None) -> Path:
    key = os_short or OS_NAME
    return INSTALL_DIR / FONTS_CACHE_DIR_NAME / key


def _link_or_copy_fonts_dir(src_fonts: Path, dst_fonts: Path) -> None:
    """Expose cached fonts beside the browser binary without duplicating ~1 GB when possible."""
    if dst_fonts.exists() or dst_fonts.is_symlink():
        return
    try:
        os.symlink(src_fonts, dst_fonts, target_is_directory=True)
        return
    except OSError:
        pass
    if sys.platform == 'win32':
        try:
            subprocess.run(
                ['cmd', '/c', 'mklink', '/J', str(dst_fonts), str(src_fonts)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=True,
            )
            return
        except (OSError, subprocess.CalledProcessError):
            pass
    import shutil

    shutil.copytree(src_fonts, dst_fonts)


def ensure_fonts_installed(
    install_dir: Path,
    *,
    os_short: Optional[str] = None,
    release: Optional[Dict[str, Any]] = None,
    base_url: Optional[str] = None,
    bar: bool = True,
) -> Optional[Path]:
    """Ensure the matching per-OS font pack is cached once and exposed for a split install.

    Monolithic archives that already bundle ``fonts/`` return immediately with no network call.
    On macOS, signed ``Crimson.app`` bundles are never mutated after signing; fonts are cached
    under ``<INSTALL_DIR>/fonts-cache/mac/fonts`` instead.
    """
    if os.environ.get(SKIP_FONTS_ENV, '').strip().lower() in ('1', 'true', 'yes', 'on'):
        return None
    res_dir = _browser_resources_dir(install_dir)
    dst_fonts = res_dir / 'fonts'
    if _dir_has_font_files(dst_fonts):
        return dst_fonts

    meta: Dict[str, Any] = {}
    version_json = install_dir / 'version.json'
    if version_json.is_file():
        try:
            meta = orjson.loads(version_json.read_bytes())
        except orjson.JSONDecodeError:
            meta = {}
    target_os = os_short or OS_NAME
    asset_name = str(meta.get('fonts_asset') or f'crimson-fonts-{target_os}.zip')
    expected_bundle_sha = str(meta.get('fonts_bundle_sha256') or '').strip()

    cache_root = _fonts_cache_dir(target_os)
    cached_fonts = cache_root / 'fonts'
    cached_stamp = cached_fonts / '.bundle-sha256'
    cache_valid = _dir_has_font_files(cached_fonts) and (
        not expected_bundle_sha
        or (cached_stamp.is_file() and cached_stamp.read_text(encoding='utf-8').strip() == expected_bundle_sha)
    )

    if not cache_valid:
        import shutil
        import tempfile

        font_url: Optional[str] = None
        expected_zip_sha: Optional[str] = None
        sha256_url: Optional[str] = None
        if release:
            for candidate in release.get('assets') or []:
                if str(candidate.get('name') or '').lower() == asset_name.lower():
                    raw_url = candidate.get('browser_download_url')
                    if raw_url:
                        font_url = resolve_asset_url(str(raw_url), base_url=base_url)
                    expected_zip_sha = _release_sha256(candidate, release, require_signature=True)
                    sha256_url = find_sidecar_sha256_url(candidate, release)
                    break
        if not font_url:
            if release is not None or os.environ.get('CRIMSON_MANIFEST_PUBKEY'):
                raise UnsupportedVersion('The signed release feed must include the requested font pack')
            dl_base = _resolve_default_download_base(base_url)
            font_url = f'{dl_base}/{asset_name}'
            sha256_url = f'{font_url}.sha256'

        cache_root.parent.mkdir(parents=True, exist_ok=True)
        with download_lock(cache_root.parent):
            cache_valid = _dir_has_font_files(cached_fonts) and (
                not expected_bundle_sha
                or (cached_stamp.is_file() and cached_stamp.read_text(encoding='utf-8').strip() == expected_bundle_sha)
            )
            if not cache_valid:
                staging = Path(tempfile.mkdtemp(prefix=f'.{target_os}.staging-', dir=cache_root.parent))
                try:
                    with tempfile.NamedTemporaryFile(dir=cache_root.parent) as temp_file:
                        rprint(f'Downloading font pack ({target_os}): {font_url}')
                        download_asset(font_url, buffer=temp_file, desc=f'Fonts ({target_os})', bar=bar)
                        if not expected_zip_sha and sha256_url:
                            expected_zip_sha = fetch_sha256_sidecar(sha256_url, asset_name=asset_name)
                        verify_sha256(temp_file, expected_zip_sha, desc=f'Crimson fonts ({target_os})')
                        unzip(temp_file, str(staging))
                        flatten_single_root(staging)
                        if (staging / 'groups.json').is_file() and not (staging / 'fonts').is_dir():
                            wrapped = staging / 'fonts'
                            wrapped.mkdir()
                            for item in list(staging.iterdir()):
                                if item != wrapped:
                                    item.rename(wrapped / item.name)
                    if cache_root.exists():
                        backup = cache_root.parent / f'.{target_os}.old-{os.getpid()}'
                        if backup.exists():
                            shutil.rmtree(backup)
                        os.replace(cache_root, backup)
                        os.replace(staging, cache_root)
                        shutil.rmtree(backup, ignore_errors=True)
                    else:
                        os.replace(staging, cache_root)
                finally:
                    if staging.exists():
                        shutil.rmtree(staging, ignore_errors=True)

    if res_dir != install_dir and (install_dir / 'Crimson.app' / 'Contents' / '_CodeSignature').is_dir():
        # Preserve macOS bundle code signature; leave fonts in shared cache.
        return cached_fonts
    _link_or_copy_fonts_dir(cached_fonts, dst_fonts)
    return dst_fonts


def github_api(path: str) -> Any:
    """
    GET releases from ``CRIMSON_DOWNLOAD_URL`` when set, else the Cloudflare R2
    mirror (``DEFAULT_RELEASES_URL``) with seamless fallback to ``api.github.com``.
    """
    explicit_base = get_download_base_url()
    if explicit_base:
        url = resolve_api_url(path, base_url=explicit_base)
        resp = http_get(url, timeout=20)
        resp.raise_for_status()
        return resp.json()

    r2_url = resolve_api_url(path, base_url=DEFAULT_RELEASES_URL)
    try:
        resp = http_get(r2_url, timeout=20)
        status = getattr(resp, 'status_code', 0)
        if status and status < 400:
            return resp.json()
        if status not in (404, 502, 503, 504):
            resp.raise_for_status()
    except requests.RequestException:
        pass

    fallback_url = resolve_api_url(path, base_url='')
    resp = http_get(fallback_url, timeout=20)
    resp.raise_for_status()
    return resp.json()


def list_available_versions(
    repo_config: Optional[RepoConfig] = None,
    include_prerelease: bool = True,
    spoof_os: Optional[str] = None,
    spoof_arch: Optional[str] = None,
    include_incompatible: bool = False,
) -> List[AvailableVersion]:
    """
    Fetch all supported versions from GitHub for the current platform. With
    include_incompatible, builds that need a newer package are returned too
    (check `interface_supported(v.interface)`) instead of being reported.
    """
    config = repo_config or RepoConfig.get_default()
    pattern = config.build_pattern(spoof_os=spoof_os, spoof_arch=spoof_arch)

    os_name = spoof_os or OS_NAME
    arch = config.get_arch(spoof_arch)
    if arch not in OS_ARCH_MATRIX.get(os_name, []):
        raise UnsupportedArchitecture(f"Architecture {arch} is not supported for {os_name}")

    releases = []
    last_error = None
    for repo in config.repos:
        try:
            releases = github_api(f"repos/{repo}/releases")
            break
        except Exception as e:
            last_error = e
            continue
    if not releases and last_error:
        raise last_error

    versions = [
        v
        for release in releases
        for v in release_versions(release, config, pattern, include_prerelease, include_incompatible)
    ]
    versions.sort(key=lambda x: (x.version, x.asset_created_at or ""), reverse=True)
    return versions


def tagged_versions(
    repo_config: RepoConfig, tag: str, os_short: Optional[str] = None, arch: Optional[str] = None
) -> List[AvailableVersion]:
    """
    The supported builds the release tagged `tag` holds for this platform, read
    with one API call per repo of the source. Empty when no repo has the tag.
    """
    for repo in repo_config.repos:
        try:
            release = github_api(f"repos/{repo}/releases/tags/{tag}")
        except requests.HTTPError as e:
            if e.response is not None and e.response.status_code == 404:
                continue
            raise
        return release_versions(release, repo_config, repo_config.build_pattern(os_short, arch))
    return []


def download_archives(os_short: str, arch: str, destination: Path, core_only: bool) -> None:
    """Export the SDK's paired archives without executing or activating a foreign browser."""
    import tempfile

    from .browser_pin import load_pin

    pin = load_pin()
    config = RepoConfig.find_by_name(pin.repo_name) if pin else RepoConfig.get_default()
    if config is None:
        raise UnsupportedVersion("Unknown browser repository in SDK pin")
    versions = (tagged_versions(config, pin.tag, os_short, arch) if pin else
                list_available_versions(config, spoof_os=os_short, spoof_arch=arch))
    selected = next((v for v in versions if not pin or v.version.full_string == pin.spec), None)
    if not selected or not selected.release:
        raise MissingRelease(f"No compatible release for {os_short}/{arch}")
    release = selected.release
    manifest = fetch_release_manifest(release, require_signature=True) or {}
    version = selected.version
    if (manifest.get("version"), manifest.get("release")) != (version.version, version.build):
        raise UnsupportedVersion("The signed release does not match the selected build")
    enforce_min_safe_version(version.version or "", version.build,
                             min_safe_version=manifest.get("min_safe_version"),
                             approved_versions=manifest.get("approved_versions"))
    if not re.fullmatch(r"[0-9.]+-[A-Za-z0-9.]+", version.full_string):
        raise UnsupportedVersion("Invalid release version")
    names = [f"crimson-{version.full_string}-{os_short}.{arch}.zip"]
    if not core_only:
        names.append(f"crimson-fonts-{os_short}.zip")
    assets = {a["name"]: a for a in release["assets"]}
    archives = []
    for name in names:
        if name not in assets:
            raise MissingRelease(f"Missing archive: {name}")
        entry = assets[name]
        archives.append((name, resolve_asset_url(entry["browser_download_url"]),
                         _release_sha256(entry, release, require_signature=True)))
    dest = destination.resolve()
    dest.mkdir(parents=True, exist_ok=True)
    with download_lock(dest):
        for name, url, expected in archives:
            target = dest / name
            if target.is_symlink() or (target.exists() and not target.is_file()):
                raise ValueError(f"Refusing non-file: {name}")
            if target.exists():
                with target.open("rb") as cached:
                    verify_sha256(cached, expected, desc=name)
            else:
                with tempfile.TemporaryDirectory(dir=dest) as temp:
                    partial = Path(temp) / name
                    with partial.open("w+b") as stream:
                        download_asset(url, stream, desc=name)
                        verify_sha256(stream, expected, desc=name)
                    os.link(partial, target)
            rprint(f"Verified {target}")


def release_versions(
    release: Dict,
    config: RepoConfig,
    pattern: re.Pattern,
    include_prerelease: bool = True,
    include_incompatible: bool = False,
) -> List[AvailableVersion]:
    """
    The release's assets that match `pattern` and the source's version range
    """
    is_prerelease = release.get('prerelease', False)
    if is_prerelease and not include_prerelease:
        return []

    versions: List[AvailableVersion] = []
    assets = sorted(
        release.get('assets') or [],
        key=lambda a: _asset_preference_key(str(a.get('name') or '')),
    )
    for asset in assets:
        match = pattern.match(asset['name'])
        if not match:
            continue

        version = Version(build=match['build'], version=match['version'])
        asset_prerelease = is_prerelease or version.is_alpha
        if asset_prerelease and not include_prerelease:
            continue
        if not config.is_version_supported(version, asset_prerelease):
            continue
        interface = release_interface(release)
        if not interface_supported(interface) and not include_incompatible:
            rprint(incompatible_message(version, interface), fg="yellow")
            continue

        sha256 = _release_sha256(asset, release)
        sha256_url = find_sidecar_sha256_url(asset, release)

        versions.append(
            AvailableVersion(
                version=version,
                url=resolve_asset_url(asset['browser_download_url']),
                is_prerelease=asset_prerelease,
                asset_id=asset.get('id'),
                asset_size=asset.get('size'),
                asset_updated_at=asset.get('updated_at'),
                sha256=sha256,
                asset_created_at=asset.get('created_at'),
                interface=interface,
                sha256_url=sha256_url,
                asset_name=asset.get('name'),
                release=release,
            )
        )
    return versions


def _not_installed_message() -> str:
    """What is missing -- the paired build, a pin, or a channel -- and how to get it."""
    from .browser_pin import effective_pin
    from .multiversion import get_default_channel, load_config

    config = load_config()
    pin = effective_pin(config)
    pinned = config.get("pinned")
    channel = config.get("channel") or get_default_channel()
    if pin:
        missing = f"{pin.repo_name} {pin.spec}, the browser this crimson release pairs with,"
    else:
        missing = f"{channel}/{pinned}" if pinned else channel
    return f"{missing} is not installed. Please run `crimson fetch` to install."


def installed_verstr() -> str:
    """
    Get the full version string of the active install
    """
    from .multiversion import get_active_path

    active = get_active_path()
    if active is None:
        raise CrimsonNotInstalled(_not_installed_message())
    version = Version.from_path(active)
    if active.parent.parent.name == "browsers":
        from .browser_pin import warn_if_unpaired

        warn_if_unpaired(active.parent.name, version.version or "", version.build)
    return version.full_string


def _root_install_supported() -> bool:
    """
    Whether INSTALL_DIR's root holds a supported build.

    Only the pre-multiversion flat layout wrote version.json at the root; the
    versioned layout keeps it under browsers/<repo>/<version>/. A missing root
    version.json means "no legacy install here", so the caller should fall
    through to a fetch rather than raise. The alpha.1 floor masked this: no
    install was ever unsupported, so this branch was never reached.
    """
    try:
        return Version.from_path().is_supported()
    except FileNotFoundError:
        return False


def _resolve_existing_install(download_if_missing: bool) -> Optional[Path]:
    """Return an active supported install, or None when a download should run."""
    from .multiversion import get_active_path

    active = get_active_path()
    if active:
        installed = Version.from_path(active)
        interface = installed_interface(active)
        if not interface_supported(interface):
            raise UnsupportedVersion(incompatible_message(installed, interface))
        if installed.is_supported():
            return active

    entries = (
        [e for e in os.listdir(INSTALL_DIR) if e != LOCK_FILENAME]
        if os.path.exists(INSTALL_DIR)
        else []
    )
    if not entries:
        if not download_if_missing:
            raise CrimsonNotInstalled(_not_installed_message())
        return None

    if os.path.exists(INSTALL_DIR) and _root_install_supported():
        return INSTALL_DIR

    if not download_if_missing:
        from .browser_pin import effective_pin

        # Other builds are installed, but not the one this release pairs with.
        if effective_pin():
            raise CrimsonNotInstalled(_not_installed_message())
        raise UnsupportedVersion("Crimson executable is outdated.")
    return None


def crimson_path(
    download_if_missing: bool = True,
    *,
    lock_timeout: float = 600.0,
) -> Path:
    """
    Full path to the active crimson folder.

    When no supported binary is installed and auto-download is enabled, acquires
    a cross-process lock at ``<INSTALL_DIR>/.crimson-download.lock`` so
    concurrent workers wait for a single download instead of racing.
    """
    from .multiversion import get_active_path

    can_download = download_if_missing and is_auto_download_enabled()
    found = _resolve_existing_install(can_download)
    if found is not None:
        return found

    with download_lock(INSTALL_DIR, timeout=lock_timeout):
        # Another worker may have finished installing while we waited for the lock.
        found = _resolve_existing_install(True)
        if found is not None:
            return found

        CrimsonFetcher().install()

        # Re-check rather than recurse.
        #
        # If the newest published build is still below the floor -- a library
        # published ahead of its browser release, or a repos.yml source that does
        # not carry it -- install() is a no-op ("already installed") and recursing
        # here spun ~1000 fetch attempts into a RecursionError, having hammered the
        # GitHub API into a rate limit on the way. Say what is actually wrong.
        active = get_active_path()
        if active and Version.from_path(active).is_supported():
            return active
        if os.path.exists(INSTALL_DIR) and _root_install_supported():
            return INSTALL_DIR
        raise UnsupportedVersion(
            f"No available Crimson build satisfies this library's minimum "
            f"({CONSTRAINTS.MIN_VERSION}). The matching browser release may not be "
            f"published yet; wait for it, or install an older crimson release."
        )


def ensure_crimson_installed(
    auto_download: Optional[bool] = None,
    *,
    lock_timeout: float = 600.0,
) -> Path:
    """Resolve the active Crimson installation, downloading if missing and allowed."""
    return crimson_path(
        download_if_missing=is_auto_download_enabled(auto_download),
        lock_timeout=lock_timeout,
    )


def get_path(file: str) -> str:
    """
    Get the path to a file in the crimson directory
    """
    if OS_NAME == 'mac':
        return os.path.abspath(crimson_path() / 'Crimson.app' / 'Contents' / 'Resources' / file)
    return str(crimson_path() / file)


def build_file(executable_path: Union[str, Path], name: str) -> Path:
    """A file the build ships, found from its executable: beside it, or in
    Contents/Resources when the executable is a macOS app bundle's Contents/MacOS/."""
    directory = Path(executable_path).parent
    if directory.name == 'MacOS':
        directory = directory.parent / 'Resources'
    return directory / name


def launch_path(browser_path: Optional[Path] = None) -> str:
    """
    Get the path to the crimson executable
    """
    if browser_path:
        if OS_NAME == 'mac':
            exec_path = os.path.abspath(
                browser_path / 'Crimson.app' / 'Contents' / 'Resources' / LAUNCH_FILE[OS_NAME]
            )
        else:
            exec_path = str(browser_path / LAUNCH_FILE[OS_NAME])
    else:
        exec_path = get_path(LAUNCH_FILE[OS_NAME])

    if not os.path.exists(exec_path):
        raise CrimsonNotInstalled(
            f"Crimson is not installed at {browser_path or crimson_path()}. Please run `crimson fetch` to install."
        )
    return exec_path


def selected_launch_path(specifier: str) -> str:
    """
    The executable of the installed build `specifier` names (the `browser`
    launch option). Like `crimson set`, it overrides the pairing: it never
    downloads, and it warns when the build is not the paired one.
    """
    from .browser_pin import warn_if_unpaired
    from .multiversion import find_installed_version

    path = find_installed_version(specifier)
    if path is None:
        raise ValueError(
            f"Browser version '{specifier}' not found. Run `crimson list` to see installed versions."
        )
    version = Version.from_path(path)
    interface = installed_interface(path)
    if not interface_supported(interface):
        raise UnsupportedVersion(incompatible_message(version, interface))
    warn_if_unpaired(path.parent.name, version.version or "", version.build)
    return launch_path(path)


def load_yaml(file: str) -> Dict[str, Any]:
    """
    Load one of this package's YAML files as a dictionary
    """
    return _load_yaml(LOCAL_DATA / file)


def format_asset_date(iso: Optional[str], now: Optional[Any] = None) -> str:
    """
    Format an asset timestamp as Mon D, or Mon D, YYYY when the year differs
    """
    if not iso:
        return ""
    from datetime import datetime

    try:
        dt = datetime.fromisoformat(iso.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        return ""
    current_year = (now or datetime.now()).year
    month = dt.strftime("%b")
    if dt.year == current_year:
        return f"{month} {dt.day}"
    return f"{month} {dt.day}, {dt.year}"
