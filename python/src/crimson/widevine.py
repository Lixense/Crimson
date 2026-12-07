"""Automatic Widevine CDM discovery and verified official Component provisioning.

Provisions a genuine Google Widevine CDM directory (``WidevineCdm/``) beside the
Crimson executable (and optionally into ``<user_data_dir>/WidevineCdm/<version>/``)
so ``navigator.requestMediaKeySystemAccess("com.widevine.alpha", ...)`` and
``MediaKeySystemAccess.createMediaKeys()`` work out of the box with zero manual
downloads by end users:

1. Instant fast path if ``<exe_dir>/WidevineCdm`` already holds a valid manifest
   and matching platform native library.
2. Shared local cache under ``<INSTALL_DIR>/widevine/<os>-<arch>/WidevineCdm``.
3. Local host Google Chrome / Component Updater discovery on matching OS/arch.
4. Official Google Chrome Component ``.crx3`` download (pinned in
   ``data/widevine.json`` with Mozilla GMP manifest fallback), mandatory
   cryptographic SHA-512 verification, CRX3 envelope validation, safe ZIP
   extraction, and quarantine/MOTW cleanup.
"""

from __future__ import annotations

import hashlib
import io
import os
import platform
import re
import shutil
import struct
import time
import warnings
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple, Union
from urllib.parse import urlsplit

import orjson

from .exceptions import CorruptedDownload
from .pkgman import (
    ARCH_MAP,
    INSTALL_DIR,
    LAUNCH_FILE,
    LOCAL_DATA,
    OS_NAME,
    clear_quarantine_and_motw,
    download_lock,
    http_get,
    is_auto_download_enabled,
    rprint,
    write_atomic,
)

AUTO_WIDEVINE_ENV = "CRIMSON_AUTO_WIDEVINE"
WIDEVINE_METADATA_FILE = ".crimson-widevine.json"
_MIN_REAL_BROWSER_BYTES = 65536
_SHA512_RE = re.compile(r"^[0-9a-fA-F]{128}$")
_CRX3_MAGIC = b"Cr24"
_ZIP_LOCAL_MAGIC = b"PK\x03\x04"
_MACHO_MAGICS = (
    b"\xfe\xed\xfa\xce",
    b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf",
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
    b"\xbe\xba\xfe\xca",
)

_OS_ALIASES: Dict[str, str] = {
    "win": "win",
    "win32": "win",
    "windows": "win",
    "mac": "mac",
    "macos": "mac",
    "darwin": "mac",
    "lin": "lin",
    "linux": "lin",
}

_ARCH_ALIASES: Dict[str, str] = {
    "x86_64": "x86_64",
    "amd64": "x86_64",
    "x64": "x86_64",
    "arm64": "arm64",
    "aarch64": "arm64",
    "i686": "i686",
    "i386": "i686",
    "x86": "i686",
    "ia32": "i686",
}


@dataclass(frozen=True)
class WidevinePlatformSpec:
    platform_key: str
    mozilla_key: str
    platform_subdir: str
    library_name: str
    version: str
    sha512: str
    urls: Tuple[str, ...]
    filesize: Optional[int] = None


def load_widevine_pins() -> Dict[str, Any]:
    """Load the pinned Widevine component table from ``data/widevine.json``."""
    return orjson.loads((LOCAL_DATA / "data" / "widevine.json").read_bytes())


def normalize_widevine_os(os_name: Optional[str] = None) -> str:
    if not os_name:
        return OS_NAME
    key = os_name.strip().lower()
    return _OS_ALIASES.get(key, key)


def normalize_widevine_arch(arch: Optional[str] = None) -> str:
    if not arch:
        raw = platform.machine().lower()
        mapped = ARCH_MAP.get(raw, raw)
        return _ARCH_ALIASES.get(mapped, mapped)
    key = arch.strip().lower()
    mapped = ARCH_MAP.get(key, key)
    return _ARCH_ALIASES.get(mapped, mapped)


def widevine_platform_key(
    os_name: Optional[str] = None,
    arch: Optional[str] = None,
) -> str:
    """Canonical ``<os>-<arch>`` key (e.g. ``win-x86_64``, ``mac-arm64``)."""
    return f"{normalize_widevine_os(os_name)}-{normalize_widevine_arch(arch)}"


def get_pinned_widevine_spec(
    os_name: Optional[str] = None,
    arch: Optional[str] = None,
) -> Optional[WidevinePlatformSpec]:
    """Return the pinned Widevine component metadata for ``(os_name, arch)``."""
    pins = load_widevine_pins()
    pkey = widevine_platform_key(os_name, arch)
    entry = (pins.get("platforms") or {}).get(pkey)
    if not entry:
        return None
    return WidevinePlatformSpec(
        platform_key=pkey,
        mozilla_key=str(entry["mozillaKey"]),
        platform_subdir=str(entry["platformSubdir"]),
        library_name=str(entry["libraryName"]),
        version=str(entry.get("version") or pins["version"]),
        sha512=str(entry["sha512"]).lower(),
        urls=tuple(str(u) for u in (entry.get("urls") or ()) if u),
        filesize=int(entry["filesize"]) if entry.get("filesize") is not None else None,
    )


def _expected_layout_for_platform(
    os_name: Optional[str] = None,
    arch: Optional[str] = None,
) -> Optional[Tuple[str, str]]:
    spec = get_pinned_widevine_spec(os_name, arch)
    if spec is not None:
        return spec.platform_subdir, spec.library_name
    norm_os = normalize_widevine_os(os_name)
    norm_arch = normalize_widevine_arch(arch)
    if norm_os == "lin" and norm_arch == "arm64":
        return "linux_arm64", "libwidevinecdm.so"
    if norm_os == "lin" and norm_arch == "i686":
        return "linux_x86", "libwidevinecdm.so"
    return None


def is_auto_widevine_enabled(
    auto_widevine: Optional[bool] = None,
    *,
    env: Optional[Mapping[str, Any]] = None,
) -> bool:
    """Whether automatic Widevine CDM provisioning is enabled."""
    if auto_widevine is not None:
        return bool(auto_widevine)
    environment = os.environ if env is None else env
    raw = str(environment.get(AUTO_WIDEVINE_ENV, "") or "").strip().lower()
    if raw:
        return raw not in ("0", "false", "no", "off")
    return is_auto_download_enabled()


def _version_tuple(version_str: str) -> Tuple[int, ...]:
    parts: List[int] = []
    for piece in version_str.strip().split("."):
        if piece.isdigit():
            parts.append(int(piece))
        else:
            return ()
    return tuple(parts)


def read_widevine_version(cdm_dir: Union[str, Path]) -> Optional[str]:
    """Return the CDM version string from ``<cdm_dir>/manifest.json``, or None."""
    manifest_path = Path(cdm_dir) / "manifest.json"
    if not manifest_path.is_file():
        return None
    try:
        data = orjson.loads(manifest_path.read_bytes())
    except (OSError, orjson.JSONDecodeError):
        return None
    if not isinstance(data, dict):
        return None
    version = data.get("version")
    if not isinstance(version, str) or not _version_tuple(version):
        return None
    return version.strip()


def widevine_library_path(
    cdm_dir: Union[str, Path],
    *,
    os_name: Optional[str] = None,
    arch: Optional[str] = None,
) -> Optional[Path]:
    """Expected ``_platform_specific/<subdir>/<library>`` path inside ``cdm_dir``."""
    layout = _expected_layout_for_platform(os_name, arch)
    if layout is None:
        return None
    subdir, lib_name = layout
    return Path(cdm_dir) / "_platform_specific" / subdir / lib_name


def is_widevine_installed(
    cdm_dir: Union[str, Path],
    *,
    os_name: Optional[str] = None,
    arch: Optional[str] = None,
) -> bool:
    """True when ``cdm_dir`` contains a valid manifest and non-empty native CDM binary."""
    base = Path(cdm_dir)
    if read_widevine_version(base) is None:
        return False
    lib_path = widevine_library_path(base, os_name=os_name, arch=arch)
    if lib_path is None:
        return False
    try:
        return lib_path.is_file() and lib_path.stat().st_size > 0
    except OSError:
        return False


def target_widevine_dir(executable_path: Union[str, Path]) -> Path:
    """Return ``<exe_dir>/WidevineCdm`` beside the resolved Crimson binary."""
    resolved_exe = Path(os.path.abspath(str(executable_path)))
    return resolved_exe.parent / "WidevineCdm"


def cached_widevine_dir(
    *,
    install_dir: Optional[Union[str, Path]] = None,
    os_name: Optional[str] = None,
    arch: Optional[str] = None,
) -> Path:
    """Shared cache location ``<install_dir>/widevine/<os>-<arch>/WidevineCdm``."""
    root = Path(install_dir) if install_dir is not None else INSTALL_DIR
    return root / "widevine" / widevine_platform_key(os_name, arch) / "WidevineCdm"


def discover_local_widevine(
    os_name: Optional[str] = None,
    arch: Optional[str] = None,
    *,
    env: Optional[Mapping[str, Any]] = None,
    extra_roots: Optional[Sequence[Union[str, Path]]] = None,
) -> Optional[Path]:
    """Scan local Google Chrome installations / Component Updater dirs for a valid CDM."""
    norm_os = normalize_widevine_os(os_name)
    norm_arch = normalize_widevine_arch(arch)
    environment = os.environ if env is None else env

    candidates: List[Path] = []
    if extra_roots:
        for root in extra_roots:
            rpath = Path(root)
            candidates.append(rpath)
            if rpath.is_dir():
                try:
                    for child in rpath.iterdir():
                        if child.is_dir():
                            candidates.append(child)
                            candidates.append(child / "WidevineCdm")
                except OSError:
                    pass
    elif norm_os == "win":
        local_app_data = str(environment.get("LOCALAPPDATA") or "").strip()
        if local_app_data:
            cu_dir = Path(local_app_data) / "Google" / "Chrome" / "User Data" / "WidevineCdm"
            if cu_dir.is_dir():
                try:
                    candidates.extend(p for p in cu_dir.iterdir() if p.is_dir())
                except OSError:
                    pass
        for env_key in ("ProgramFiles", "ProgramW6432", "ProgramFiles(x86)", "LOCALAPPDATA"):
            root_val = str(environment.get(env_key) or "").strip()
            if not root_val:
                continue
            app_dir = Path(root_val) / "Google" / "Chrome" / "Application"
            if app_dir.is_dir():
                try:
                    for entry in app_dir.iterdir():
                        if entry.is_dir():
                            candidates.append(entry / "WidevineCdm")
                except OSError:
                    pass
    elif norm_os == "mac":
        home_raw = str(environment.get("HOME") or "").strip()
        home_dir = Path(home_raw).expanduser() if home_raw else Path.home()
        cu_dir = (
            home_dir
            / "Library"
            / "Application Support"
            / "Google"
            / "Chrome"
            / "WidevineCdm"
        )
        if cu_dir.is_dir():
            try:
                candidates.extend(p for p in cu_dir.iterdir() if p.is_dir())
            except OSError:
                pass
        versions_dir = Path(
            "/Applications/Google Chrome.app/Contents/Frameworks/"
            "Google Chrome Framework.framework/Versions"
        )
        candidates.append(versions_dir / "Current" / "Libraries" / "WidevineCdm")
        if versions_dir.is_dir():
            try:
                for entry in versions_dir.iterdir():
                    if entry.is_dir():
                        candidates.append(entry / "Libraries" / "WidevineCdm")
            except OSError:
                pass
    elif norm_os == "lin":
        for sys_dir in (
            "/opt/google/chrome/WidevineCdm",
            "/opt/google/chrome-beta/WidevineCdm",
            "/opt/google/chrome-unstable/WidevineCdm",
        ):
            candidates.append(Path(sys_dir))
        home_raw = str(environment.get("HOME") or "").strip()
        home_dir = Path(home_raw).expanduser() if home_raw else Path.home()
        cu_dir = home_dir / ".config" / "google-chrome" / "WidevineCdm"
        if cu_dir.is_dir():
            try:
                candidates.extend(p for p in cu_dir.iterdir() if p.is_dir())
            except OSError:
                pass

    best_dir: Optional[Path] = None
    best_ver: Tuple[int, ...] = ()
    seen: set[Path] = set()
    for candidate in candidates:
        try:
            resolved = candidate.resolve()
        except OSError:
            continue
        if resolved in seen:
            continue
        seen.add(resolved)
        if not is_widevine_installed(resolved, os_name=norm_os, arch=norm_arch):
            continue
        ver_str = read_widevine_version(resolved)
        if not ver_str:
            continue
        ver_tuple = _version_tuple(ver_str)
        if best_dir is None or ver_tuple > best_ver:
            best_dir = resolved
            best_ver = ver_tuple

    return best_dir


def verify_sha512_bytes(data: bytes, expected_sha512: str, *, desc: str = "Widevine CDM") -> str:
    """Verify ``data`` against an expected 128-hex SHA-512 digest."""
    expected = expected_sha512.strip().lower()
    if not _SHA512_RE.match(expected):
        raise CorruptedDownload(f"Invalid expected SHA-512 digest for {desc}: {expected_sha512!r}")
    actual = hashlib.sha512(data).hexdigest().lower()
    if actual != expected:
        raise CorruptedDownload(
            f"SHA-512 mismatch for {desc}: expected {expected}, got {actual}"
        )
    return actual


def extract_crx3_zip_payload(raw_bytes: bytes) -> bytes:
    """Validate a Google CRX3 header and return its embedded ZIP archive slice."""
    if len(raw_bytes) < 16 or raw_bytes[:4] != _CRX3_MAGIC:
        raise CorruptedDownload("Invalid Widevine CRX3 archive: missing Cr24 header magic")
    version, header_len = struct.unpack_from("<II", raw_bytes, 4)
    if version != 3:
        raise CorruptedDownload(f"Unsupported Widevine CRX version {version} (expected 3)")
    zip_offset = 12 + header_len
    if header_len == 0 or zip_offset + 4 > len(raw_bytes):
        raise CorruptedDownload("Truncated Widevine CRX3 header")
    if raw_bytes[zip_offset : zip_offset + 4] != _ZIP_LOCAL_MAGIC:
        raise CorruptedDownload("Invalid Widevine CRX3 archive: embedded ZIP payload missing")
    return raw_bytes[zip_offset:]


def _validate_zip_member_path(member_name: str) -> Optional[Path]:
    normalized = member_name.replace("\\", "/")
    if not normalized or normalized.endswith("/"):
        return None
    if normalized.startswith("/") or ":" in normalized.split("/", 1)[0]:
        raise CorruptedDownload(f"Refusing unsafe absolute path in Widevine archive: {member_name!r}")
    parts = [p for p in normalized.split("/") if p and p != "."]
    if not parts or any(p == ".." for p in parts):
        raise CorruptedDownload(f"Refusing path-traversal entry in Widevine archive: {member_name!r}")
    return Path(*parts)


def _promote_staging_dir(staging: Path, dest: Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    backup: Optional[Path] = None
    if dest.exists():
        backup = dest.parent / f".{dest.name}.old.{os.getpid()}.{time.time_ns()}"
        shutil.rmtree(backup, ignore_errors=True)
        os.replace(dest, backup)
    try:
        os.replace(staging, dest)
    except Exception:
        if backup is not None and backup.exists() and not dest.exists():
            try:
                os.replace(backup, dest)
            except OSError:
                pass
        raise
    finally:
        if backup is not None and backup.exists():
            shutil.rmtree(backup, ignore_errors=True)


def _finalize_widevine_staging(
    staging: Path,
    dest: Path,
    *,
    os_name: str,
    arch: str,
    source: str,
    sha512: Optional[str] = None,
) -> Path:
    version = read_widevine_version(staging)
    if not version or not is_widevine_installed(staging, os_name=os_name, arch=arch):
        raise CorruptedDownload(
            f"Extracted Widevine CDM is missing manifest.json or {os_name}/{arch} native library"
        )
    lib_path = widevine_library_path(staging, os_name=os_name, arch=arch)
    if lib_path is not None and os.name != "nt":
        try:
            os.chmod(lib_path, 0o755)
        except OSError:
            pass
    meta: Dict[str, Any] = {
        "version": version,
        "platform": widevine_platform_key(os_name, arch),
        "source": source,
    }
    if sha512:
        meta["sha512"] = sha512
    (staging / WIDEVINE_METADATA_FILE).write_bytes(orjson.dumps(meta))
    clear_quarantine_and_motw(staging)
    _promote_staging_dir(staging, dest)
    return dest


def unpack_widevine_crx3(
    crx_bytes: bytes,
    dest_dir: Union[str, Path],
    *,
    expected_sha512: str,
    os_name: Optional[str] = None,
    arch: Optional[str] = None,
    source: str = "google-crx3",
) -> Path:
    """Verify SHA-512, unwrap CRX3, and atomically extract Widevine into ``dest_dir``."""
    norm_os = normalize_widevine_os(os_name)
    norm_arch = normalize_widevine_arch(arch)
    verified_sha = verify_sha512_bytes(crx_bytes, expected_sha512)
    zip_bytes = extract_crx3_zip_payload(crx_bytes)

    dest = Path(dest_dir)
    dest.parent.mkdir(parents=True, exist_ok=True)
    staging = dest.parent / f".{dest.name}.{os.getpid()}.{time.time_ns()}.tmp"
    shutil.rmtree(staging, ignore_errors=True)
    staging.mkdir(parents=True, exist_ok=True)
    try:
        try:
            with zipfile.ZipFile(io.BytesIO(zip_bytes)) as archive:
                for info in archive.infolist():
                    rel_path = _validate_zip_member_path(info.filename)
                    if rel_path is None:
                        continue
                    out_file = staging / rel_path
                    out_file.parent.mkdir(parents=True, exist_ok=True)
                    with archive.open(info, "r") as src_fh, open(out_file, "wb") as dst_fh:
                        shutil.copyfileobj(src_fh, dst_fh)
        except zipfile.BadZipFile as exc:
            raise CorruptedDownload(f"Corrupt ZIP payload inside Widevine CRX3: {exc}") from exc

        return _finalize_widevine_staging(
            staging,
            dest,
            os_name=norm_os,
            arch=norm_arch,
            source=source,
            sha512=verified_sha,
        )
    finally:
        if staging.exists():
            shutil.rmtree(staging, ignore_errors=True)


def _copy_widevine_tree_atomic(
    src_dir: Path,
    dest_dir: Path,
    *,
    os_name: str,
    arch: str,
    source: str,
) -> Path:
    dest_dir.parent.mkdir(parents=True, exist_ok=True)
    staging = dest_dir.parent / f".{dest_dir.name}.{os.getpid()}.{time.time_ns()}.tmp"
    shutil.rmtree(staging, ignore_errors=True)
    try:
        shutil.copytree(src_dir, staging, symlinks=False)
        return _finalize_widevine_staging(
            staging,
            dest_dir,
            os_name=os_name,
            arch=arch,
            source=source,
        )
    finally:
        if staging.exists():
            shutil.rmtree(staging, ignore_errors=True)


def _is_allowed_widevine_url(url: str, allowed_hosts: Sequence[str]) -> bool:
    parsed = urlsplit(url)
    if parsed.scheme.lower() != "https":
        return False
    host = (parsed.hostname or "").lower()
    return host in {h.lower() for h in allowed_hosts}


def fetch_remote_widevine_spec(
    os_name: Optional[str] = None,
    arch: Optional[str] = None,
    *,
    timeout: int = 10,
) -> Optional[WidevinePlatformSpec]:
    """Fetch Mozilla's official GMP Widevine manifest and validate Google CDN hosts + SHA-512."""
    pinned = get_pinned_widevine_spec(os_name, arch)
    if pinned is None:
        return None
    pins = load_widevine_pins()
    manifest_url = str(pins.get("manifestUrl") or "").strip()
    allowed_hosts = tuple(pins.get("allowedDownloadHosts") or ())
    if not manifest_url:
        return None

    resp = http_get(manifest_url, timeout=timeout, headers={})
    resp.raise_for_status()
    payload = orjson.loads(resp.content)
    vendor = ((payload.get("vendors") or {}).get("gmp-widevinecdm")) or {}
    version = str(vendor.get("version") or "").strip()
    hash_fn = str(vendor.get("hashFunction") or "").strip().lower()
    if not _version_tuple(version) or hash_fn != "sha512":
        return None

    platforms = vendor.get("platforms") or {}
    entry = platforms.get(pinned.mozilla_key)
    hops = 0
    while isinstance(entry, dict) and "alias" in entry and hops < 5:
        entry = platforms.get(entry["alias"])
        hops += 1
    if not isinstance(entry, dict):
        return None

    sha512 = str(entry.get("hashValue") or "").strip().lower()
    if not _SHA512_RE.match(sha512):
        return None

    raw_urls: List[str] = []
    for mirror in entry.get("mirrorUrls") or ():
        if isinstance(mirror, str) and _is_allowed_widevine_url(mirror, allowed_hosts):
            raw_urls.append(mirror)
    primary = entry.get("fileUrl")
    if isinstance(primary, str) and _is_allowed_widevine_url(primary, allowed_hosts):
        if primary not in raw_urls:
            raw_urls.append(primary)
    if not raw_urls:
        return None

    return WidevinePlatformSpec(
        platform_key=pinned.platform_key,
        mozilla_key=pinned.mozilla_key,
        platform_subdir=pinned.platform_subdir,
        library_name=pinned.library_name,
        version=version,
        sha512=sha512,
        urls=tuple(raw_urls),
        filesize=int(entry["filesize"]) if entry.get("filesize") is not None else None,
    )


def _download_crx3_bytes(urls: Sequence[str], *, timeout: int = 60) -> Tuple[bytes, str]:
    pins = load_widevine_pins()
    allowed_hosts = tuple(pins.get("allowedDownloadHosts") or ())
    last_exc: Optional[Exception] = None
    for url in urls:
        if not _is_allowed_widevine_url(url, allowed_hosts):
            last_exc = CorruptedDownload(f"Refusing untrusted Widevine download host: {url}")
            continue
        try:
            resp = http_get(url, stream=True, timeout=timeout, headers={})
            try:
                resp.raise_for_status()
                chunks: List[bytes] = []
                iter_content = getattr(resp, "iter_content", None)
                if callable(iter_content):
                    for chunk in iter_content(65536):
                        if chunk:
                            chunks.append(chunk)
                else:
                    raw = getattr(resp, "content", b"")
                    if raw:
                        chunks.append(bytes(raw))
                return b"".join(chunks), url
            finally:
                close_fn = getattr(resp, "close", None)
                if callable(close_fn):
                    close_fn()
        except Exception as exc:
            last_exc = exc
            continue
    if last_exc is not None:
        raise last_exc
    raise RuntimeError("No Widevine download URLs configured")


def seed_user_data_widevine(
    cdm_dir: Union[str, Path],
    user_data_dir: Union[str, Path],
    *,
    os_name: Optional[str] = None,
    arch: Optional[str] = None,
) -> Optional[Path]:
    """Populate ``<user_data_dir>/WidevineCdm/<version>/`` (plus Linux hint file)."""
    norm_os = normalize_widevine_os(os_name)
    norm_arch = normalize_widevine_arch(arch)
    src = Path(cdm_dir)
    version = read_widevine_version(src)
    if not version or not is_widevine_installed(src, os_name=norm_os, arch=norm_arch):
        return None

    cu_root = Path(user_data_dir) / "WidevineCdm"
    dest = cu_root / version
    try:
        if not is_widevine_installed(dest, os_name=norm_os, arch=norm_arch):
            _copy_widevine_tree_atomic(
                src,
                dest,
                os_name=norm_os,
                arch=norm_arch,
                source="user-data-seed",
            )
        if norm_os == "lin":
            hint_file = cu_root / "latest-component-updated-widevine-cdm"
            write_atomic(hint_file, orjson.dumps({"Path": str(dest.resolve())}))
        return dest
    except OSError:
        return None


def _resolve_default_executable(install_dir: Path) -> Optional[Path]:
    from .multiversion import get_active_path

    active = get_active_path()
    if active is None:
        return None
    if OS_NAME == "mac":
        candidate = (active / "Crimson.app" / "Contents" / "Resources" / LAUNCH_FILE[OS_NAME]).resolve()
    else:
        candidate = (active / LAUNCH_FILE[OS_NAME]).resolve()
    return candidate if candidate.exists() else None


def ensure_widevine_cdm(
    executable_path: Optional[Union[str, Path]] = None,
    *,
    os_name: Optional[str] = None,
    arch: Optional[str] = None,
    user_data_dir: Optional[Union[str, Path]] = None,
    install_dir: Optional[Union[str, Path]] = None,
    auto_download: Optional[bool] = None,
    allow_local_discovery: bool = True,
    refresh_manifest: bool = False,
    force: bool = False,
    quiet: bool = False,
    env: Optional[Mapping[str, Any]] = None,
) -> Optional[Path]:
    """Ensure a genuine Google Widevine CDM is provisioned beside Crimson (or in cache).

    Returns the path to the provisioned ``WidevineCdm`` directory, or ``None``
    when the target architecture has no desktop Widevine component (such as
    ``lin-arm64``) and no local Chrome copy is available, or when
    ``auto_download`` is disabled and no local/cached CDM exists.
    """
    norm_os = normalize_widevine_os(os_name)
    norm_arch = normalize_widevine_arch(arch)
    root = Path(install_dir) if install_dir is not None else INSTALL_DIR

    resolved_exe: Optional[Path] = None
    if executable_path is not None:
        resolved_exe = Path(os.path.abspath(str(executable_path)))
    else:
        resolved_exe = _resolve_default_executable(root)

    target_dir = target_widevine_dir(resolved_exe) if resolved_exe is not None else None
    cache_dir = cached_widevine_dir(install_dir=root, os_name=norm_os, arch=norm_arch)

    # Lock-free fast path when Widevine is already installed beside the binary.
    if not force and target_dir is not None and is_widevine_installed(
        target_dir, os_name=norm_os, arch=norm_arch
    ):
        if user_data_dir is not None:
            seed_user_data_widevine(
                target_dir, user_data_dir, os_name=norm_os, arch=norm_arch
            )
        return target_dir

    with download_lock(root):
        if not force and target_dir is not None and is_widevine_installed(
            target_dir, os_name=norm_os, arch=norm_arch
        ):
            if user_data_dir is not None:
                seed_user_data_widevine(
                    target_dir, user_data_dir, os_name=norm_os, arch=norm_arch
                )
            return target_dir

        if force or not is_widevine_installed(cache_dir, os_name=norm_os, arch=norm_arch):
            local_cdm = (
                discover_local_widevine(norm_os, norm_arch, env=env)
                if allow_local_discovery
                else None
            )
            if local_cdm is not None:
                _copy_widevine_tree_atomic(
                    local_cdm,
                    cache_dir,
                    os_name=norm_os,
                    arch=norm_arch,
                    source="local-chrome",
                )
            else:
                if not is_auto_widevine_enabled(auto_download, env=env):
                    return None
                pinned = get_pinned_widevine_spec(norm_os, norm_arch)
                if pinned is None:
                    return None

                specs_to_try: List[WidevinePlatformSpec] = []
                if refresh_manifest:
                    try:
                        remote = fetch_remote_widevine_spec(norm_os, norm_arch)
                        if remote is not None:
                            specs_to_try.append(remote)
                    except Exception:
                        pass
                specs_to_try.append(pinned)

                provisioned = False
                last_err: Optional[Exception] = None
                for idx, spec in enumerate(specs_to_try):
                    try:
                        if not quiet:
                            rprint(
                                f"Provisioning Widevine CDM v{spec.version} ({spec.platform_key})...",
                                fg="yellow",
                            )
                        crx_bytes, _used_url = _download_crx3_bytes(spec.urls)
                        unpack_widevine_crx3(
                            crx_bytes,
                            cache_dir,
                            expected_sha512=spec.sha512,
                            os_name=norm_os,
                            arch=norm_arch,
                            source="google-crx3",
                        )
                        provisioned = True
                        break
                    except CorruptedDownload:
                        raise
                    except Exception as exc:
                        last_err = exc
                        # If the pinned CDN URL rotated, try refreshing from Mozilla's official manifest once.
                        if not refresh_manifest and idx == len(specs_to_try) - 1:
                            try:
                                remote = fetch_remote_widevine_spec(norm_os, norm_arch)
                                if remote is not None and remote.urls != spec.urls:
                                    crx_bytes, _used_url = _download_crx3_bytes(remote.urls)
                                    unpack_widevine_crx3(
                                        crx_bytes,
                                        cache_dir,
                                        expected_sha512=remote.sha512,
                                        os_name=norm_os,
                                        arch=norm_arch,
                                        source="google-crx3",
                                    )
                                    provisioned = True
                                    break
                            except CorruptedDownload:
                                raise
                            except Exception as remote_exc:
                                last_err = remote_exc

                if not provisioned:
                    if last_err is not None:
                        raise last_err
                    return None

        active_cdm_dir = cache_dir
        if target_dir is not None and target_dir.resolve() != cache_dir.resolve():
            try:
                _copy_widevine_tree_atomic(
                    cache_dir,
                    target_dir,
                    os_name=norm_os,
                    arch=norm_arch,
                    source="crimson-cache",
                )
                active_cdm_dir = target_dir
            except OSError:
                # Executable directory may be read-only (e.g. /opt or container layer);
                # keep cache_dir and seed user_data_dir when available.
                active_cdm_dir = cache_dir

        if user_data_dir is not None:
            seed_user_data_widevine(
                active_cdm_dir, user_data_dir, os_name=norm_os, arch=norm_arch
            )
        return active_cdm_dir


def is_real_browser_binary(executable_path: Optional[Union[str, Path]]) -> bool:
    """True if ``executable_path`` is a real native PE/ELF/Mach-O browser binary (>= 64 KiB).

    Unit-test stubs (e.g. ``#!/bin/sh`` or 6-byte ``MZfake`` fixtures) return False
    so implicit pre-launch checks stay instant and offline during unit tests.
    """
    if not executable_path:
        return False
    path = Path(executable_path)
    try:
        st = path.stat()
        if st.st_size < _MIN_REAL_BROWSER_BYTES:
            return False
        with open(path, "rb") as fh:
            magic = fh.read(4)
    except OSError:
        return False
    return (
        magic.startswith(b"MZ")
        or magic.startswith(b"\x7fELF")
        or magic in _MACHO_MAGICS
    )


def maybe_ensure_widevine_for_launch(
    executable_path: Optional[Union[str, Path]],
    *,
    user_data_dir: Optional[Union[str, Path]] = None,
    env: Optional[Mapping[str, Any]] = None,
) -> Optional[Path]:
    """Best-effort automatic Widevine provisioning before spawning a real browser binary."""
    if not is_real_browser_binary(executable_path):
        return None
    try:
        return ensure_widevine_cdm(
            executable_path,
            user_data_dir=user_data_dir,
            quiet=True,
            env=env,
        )
    except Exception as exc:
        warnings.warn(
            f"Widevine CDM auto-provisioning skipped ({exc}); falling back to built-in capability responder.",
            RuntimeWarning,
            stacklevel=2,
        )
        return None
