"""Environment and installation diagnostics for ``crimson doctor``."""

from __future__ import annotations

import contextlib
import json
import os
import platform
import shutil
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
import getpass
from pathlib import Path
import re
from typing import Any, Dict, Iterable, List, Literal, Mapping, Optional, Tuple, Union
from urllib.parse import urlsplit

from .pkgman import (
    ARCH_MAP,
    INSTALL_DIR,
    LAUNCH_FILE,
    OS_ARCH_MATRIX,
    OS_MAP,
    OS_NAME,
    Version,
    _get_library_version,
    build_file,
    get_download_base_url,
    get_license_key,
    installed_interface,
    interface_supported,
    is_auto_download_enabled,
)

CheckStatus = Literal["ok", "warn", "fail"]

FONT_FILE_SUFFIXES = (".ttf", ".otf", ".ttc", ".woff", ".woff2", ".pfb")
_MACHO_MAGICS = (
    b"\xfe\xed\xfa\xce",
    b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf",
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
    b"\xbe\xba\xfe\xca",
)
_OS_TARGET_NAME = {
    "win": "windows",
    "lin": "linux",
    "mac": "macos",
}


@dataclass
class DoctorCheck:
    name: str
    status: CheckStatus
    message: str
    details: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "status": self.status,
            "message": self.message,
            "details": self.details,
        }


@dataclass
class DoctorReport:
    ok: bool
    package: str
    version: str
    platform: Dict[str, str]
    checks: List[DoctorCheck]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ok": self.ok,
            "package": self.package,
            "version": self.version,
            "platform": self.platform,
            "checks": [c.to_dict() for c in self.checks],
        }


def _redact_secret(secret: str) -> str:
    if len(secret) >= 8:
        return f"{secret[:4]}...({len(secret)} chars)"
    return f"***({len(secret)} chars)"


def _sanitize_url(url: str) -> str:
    parsed = urlsplit(url)
    if parsed.username or parsed.password:
        host = parsed.hostname or ""
        if parsed.port:
            host = f"{host}:{parsed.port}"
        return parsed._replace(netloc=host).geturl()
    return url


def _detect_binary_format(binary_path: Path) -> Optional[str]:
    try:
        with open(binary_path, "rb") as fh:
            magic = fh.read(4)
    except OSError:
        return None
    if magic.startswith(b"\x7fELF"):
        return "lin"
    if magic.startswith(b"MZ"):
        return "win"
    if magic in _MACHO_MAGICS:
        return "mac"
    return None


def _check_binary(executable_path: Optional[str]) -> Tuple[DoctorCheck, Optional[Path]]:
    from .multiversion import get_active_path

    env_exec = os.environ.get("CRIMSON_EXECUTABLE_PATH", "").strip() or None
    explicit = executable_path or env_exec

    if explicit:
        binary = Path(explicit).expanduser().resolve()
        if not binary.is_file():
            return (
                DoctorCheck(
                    name="binary",
                    status="fail",
                    message=f"Configured binary does not exist: {binary}",
                    details={"path": str(binary), "source": "explicit"},
                ),
                None,
            )
        ver_str: Optional[str] = None
        iface: Optional[int] = None
        version_dir = binary.parent
        if version_dir.name == "MacOS" and not (version_dir / "version.json").exists():
            version_dir = version_dir.parent.parent.parent
        if (version_dir / "version.json").exists():
            try:
                ver_str = Version.from_path(version_dir).full_string
                iface = installed_interface(version_dir)
            except Exception:
                ver_str = None
        if iface is not None and not interface_supported(iface):
            return (
                DoctorCheck(
                    name="binary",
                    status="fail",
                    message=f"Binary at {binary} uses unsupported interface {iface}",
                    details={"path": str(binary), "version": ver_str, "interface": iface},
                ),
                binary,
            )
        return (
            DoctorCheck(
                name="binary",
                status="ok",
                message=f"Using binary at {binary}" + (f" (v{ver_str})" if ver_str else ""),
                details={
                    "path": str(binary),
                    "version": ver_str,
                    "interface": iface,
                    "source": "explicit",
                },
            ),
            binary,
        )

    active = get_active_path()
    if active is None:
        auto_dl = is_auto_download_enabled()
        msg = (
            "No Crimson binary installed yet; first launch will auto-download or run `crimson fetch`."
            if auto_dl
            else "No Crimson binary installed and CRIMSON_AUTO_DOWNLOAD is disabled; run `crimson fetch`."
        )
        return (
            DoctorCheck(
                name="binary",
                status="warn",
                message=msg,
                details={
                    "installed": False,
                    "install_dir": str(INSTALL_DIR),
                    "auto_download": auto_dl,
                },
            ),
            None,
        )

    if OS_NAME == "mac":
        binary = (active / "Crimson.app" / "Contents" / "Resources" / LAUNCH_FILE[OS_NAME]).resolve()
    else:
        binary = (active / LAUNCH_FILE[OS_NAME]).resolve()

    if not binary.is_file():
        return (
            DoctorCheck(
                name="binary",
                status="fail",
                message=f"Active install directory exists ({active}) but executable is missing: {binary}",
                details={"install_path": str(active), "path": str(binary), "installed": False},
            ),
            None,
        )

    try:
        ver = Version.from_path(active)
        iface = installed_interface(active)
    except Exception as exc:
        return (
            DoctorCheck(
                name="binary",
                status="fail",
                message=f"Active install metadata at {active} is unreadable: {exc}",
                details={"install_path": str(active), "path": str(binary)},
            ),
            binary,
        )

    if not interface_supported(iface):
        return (
            DoctorCheck(
                name="binary",
                status="fail",
                message=f"Installed Crimson v{ver.full_string} requires unsupported interface {iface}.",
                details={
                    "path": str(binary),
                    "version": ver.full_string,
                    "interface": iface,
                },
            ),
            binary,
        )

    if not ver.is_supported():
        return (
            DoctorCheck(
                name="binary",
                status="warn",
                message=f"Installed Crimson v{ver.full_string} is below the minimum supported build.",
                details={
                    "path": str(binary),
                    "version": ver.full_string,
                    "interface": iface,
                    "supported": False,
                },
            ),
            binary,
        )

    return (
        DoctorCheck(
            name="binary",
            status="ok",
            message=f"Crimson v{ver.full_string} installed at {binary}",
            details={
                "path": str(binary),
                "install_path": str(active),
                "version": ver.full_string,
                "interface": iface,
                "installed": True,
            },
        ),
        binary,
    )


def _check_platform(binary_path: Optional[Path]) -> DoctorCheck:
    raw_sys = sys.platform
    raw_machine = platform.machine().lower()
    mapped_os = OS_MAP.get(raw_sys)
    mapped_arch = ARCH_MAP.get(raw_machine)

    if not mapped_os:
        return DoctorCheck(
            name="platform",
            status="fail",
            message=f"Unsupported OS: {raw_sys}",
            details={"system": raw_sys, "machine": raw_machine},
        )
    if not mapped_arch or mapped_arch not in OS_ARCH_MATRIX.get(mapped_os, []):
        return DoctorCheck(
            name="platform",
            status="fail",
            message=f"Unsupported architecture {raw_machine} for {mapped_os}",
            details={"os": mapped_os, "system": raw_sys, "machine": raw_machine, "arch": mapped_arch},
        )

    details: Dict[str, Any] = {
        "os": mapped_os,
        "arch": mapped_arch,
        "system": raw_sys,
        "machine": raw_machine,
    }
    if binary_path and binary_path.is_file():
        bin_os = _detect_binary_format(binary_path)
        if bin_os is not None:
            details["binary_format_os"] = bin_os
            if bin_os != mapped_os:
                return DoctorCheck(
                    name="platform",
                    status="fail",
                    message=f"Binary format ({bin_os}) does not match host OS ({mapped_os})",
                    details=details,
                )

    return DoctorCheck(
        name="platform",
        status="ok",
        message=f"Supported host platform: {mapped_os}/{mapped_arch}",
        details=details,
    )


def _check_fonts(binary_path: Optional[Path]) -> DoctorCheck:
    if binary_path is None or not binary_path.is_file():
        return DoctorCheck(
            name="fonts",
            status="warn",
            message="Skipped bundled font check (no Crimson binary installed yet).",
            details={"checked": False},
        )

    fonts_dir = build_file(binary_path, "fonts")
    fontconfig_dir = build_file(binary_path, "fontconfig")
    if not fonts_dir.is_dir():
        cached_fonts = INSTALL_DIR / "fonts-cache" / OS_NAME / "fonts"
        if cached_fonts.is_dir():
            fonts_dir = cached_fonts
    total_fonts = 0
    per_os: Dict[str, int] = {}

    if fonts_dir.is_dir():
        for root_dir, _dirs, files in os.walk(fonts_dir):
            count = sum(1 for f in files if f.lower().endswith(FONT_FILE_SUFFIXES))
            if count:
                total_fonts += count
                rel_parts = Path(root_dir).relative_to(fonts_dir).parts
                bucket = rel_parts[0] if rel_parts else "root"
                per_os[bucket] = per_os.get(bucket, 0) + count

    details = {
        "fonts_dir": str(fonts_dir),
        "fontconfig_dir": str(fontconfig_dir),
        "fontconfig_present": fontconfig_dir.is_dir(),
        "total_fonts": total_fonts,
        "by_group": per_os,
    }
    if total_fonts > 0:
        return DoctorCheck(
            name="fonts",
            status="ok",
            message=f"Found {total_fonts} bundled font file(s) in {fonts_dir}",
            details=details,
        )
    return DoctorCheck(
        name="fonts",
        status="warn",
        message=f"No bundled font files found under {fonts_dir}",
        details=details,
    )


def _check_display(*, platform_name: Optional[str] = None, env: Optional[Dict[str, str]] = None) -> DoctorCheck:
    plat = platform_name or sys.platform
    environ = os.environ if env is None else env
    if not plat.startswith("linux"):
        return DoctorCheck(
            name="display",
            status="ok",
            message=f"Native display server available ({plat}).",
            details={"platform": plat, "native": True},
        )

    display = environ.get("DISPLAY") or None
    wayland = environ.get("WAYLAND_DISPLAY") or None
    xvfb = shutil.which("Xvfb")
    details = {
        "platform": plat,
        "display": display,
        "wayland_display": wayland,
        "xvfb_path": xvfb,
    }
    if display or wayland or xvfb:
        parts = []
        if display:
            parts.append(f"DISPLAY={display}")
        if wayland:
            parts.append(f"WAYLAND_DISPLAY={wayland}")
        if xvfb:
            parts.append(f"Xvfb={xvfb}")
        return DoctorCheck(
            name="display",
            status="ok",
            message=f"Linux display ready ({', '.join(parts)}).",
            details=details,
        )
    return DoctorCheck(
        name="display",
        status="warn",
        message="No DISPLAY, WAYLAND_DISPLAY, or Xvfb found; install xvfb for headed/virtual mode.",
        details=details,
    )


def _check_commercial_config() -> DoctorCheck:
    license_key = get_license_key()
    download_url = get_download_base_url()
    auto_download = is_auto_download_enabled()

    details: Dict[str, Any] = {
        "license_key_configured": bool(license_key),
        "license_key_redacted": _redact_secret(license_key) if license_key else None,
        "download_url": _sanitize_url(download_url) if download_url else None,
        "auto_download": auto_download,
    }

    if download_url:
        parsed = urlsplit(download_url)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
            return DoctorCheck(
                name="commercial_config",
                status="fail",
                message=f"Invalid CRIMSON_DOWNLOAD_URL (expected http(s)://...): {details['download_url']}",
                details=details,
            )

    summary_parts = [
        f"license_key={'set' if license_key else 'not set'}",
        f"download_url={details['download_url'] or 'default (GitHub Releases)'}",
        f"auto_download={'enabled' if auto_download else 'disabled'}",
    ]
    return DoctorCheck(
        name="commercial_config",
        status="ok",
        message=", ".join(summary_parts),
        details=details,
    )


def _check_fpgen() -> DoctorCheck:
    started = time.perf_counter()
    target_os = _OS_TARGET_NAME.get(OS_NAME, "linux")
    try:
        from . import clienthints, coherence
        from .fingerprints import from_fpgen
        from .utils import draw_fingerprint

        # Keep stdout clean for `--json` even if fpgen prints a model download banner.
        with contextlib.redirect_stdout(sys.stderr):
            fp = draw_fingerprint(target_os, None, None, None)
            cfg = from_fpgen(fp, chrome_version=158)
            clienthints.fill_client_hints(cfg, OS_NAME, "158.0.0.0")
            violations = coherence.apply(cfg, OS_NAME)

        fatal = [v for v in violations if v.rule in coherence.FATAL_RULES]
        elapsed_ms = round((time.perf_counter() - started) * 1000, 1)
        details: Dict[str, Any] = {
            "os": target_os,
            "keys_generated": len(cfg),
            "webgl_renderer": cfg.get("webGl:renderer"),
            "screen": [cfg.get("screen.width"), cfg.get("screen.height")],
            "repaired_violations": len(violations),
            "fatal_violations": [v.rule for v in fatal],
            "elapsed_ms": elapsed_ms,
        }
        if fatal:
            return DoctorCheck(
                name="fpgen",
                status="fail",
                message=f"fpgen coherence check failed with {len(fatal)} fatal violation(s)",
                details=details,
            )
        return DoctorCheck(
            name="fpgen",
            status="ok",
            message=f"fpgen coherence OK ({target_os}, {len(cfg)} keys in {elapsed_ms}ms)",
            details=details,
        )
    except Exception as exc:
        elapsed_ms = round((time.perf_counter() - started) * 1000, 1)
        return DoctorCheck(
            name="fpgen",
            status="fail",
            message=f"fpgen smoke test failed: {exc}",
            details={"os": target_os, "elapsed_ms": elapsed_ms, "error": str(exc)},
        )


def _check_widevine(binary_path: Optional[Path]) -> DoctorCheck:
    from .widevine import (
        cached_widevine_dir,
        discover_local_widevine,
        get_pinned_widevine_spec,
        is_auto_widevine_enabled,
        is_widevine_installed,
        read_widevine_version,
        target_widevine_dir,
        widevine_platform_key,
    )

    pkey = widevine_platform_key()
    auto_wv = is_auto_widevine_enabled()

    if binary_path is not None:
        beside = target_widevine_dir(binary_path)
        if is_widevine_installed(beside):
            ver = read_widevine_version(beside)
            return DoctorCheck(
                name="widevine",
                status="ok",
                message=f"Widevine CDM v{ver} installed beside binary ({beside})",
                details={
                    "installed": True,
                    "source": "bundled",
                    "version": ver,
                    "path": str(beside),
                    "platform": pkey,
                },
            )

    cache_dir = cached_widevine_dir()
    if is_widevine_installed(cache_dir):
        ver = read_widevine_version(cache_dir)
        return DoctorCheck(
            name="widevine",
            status="ok",
            message=f"Widevine CDM v{ver} cached ({cache_dir})",
            details={
                "installed": True,
                "source": "cache",
                "version": ver,
                "path": str(cache_dir),
                "platform": pkey,
            },
        )

    local_cdm = discover_local_widevine()
    if local_cdm is not None:
        ver = read_widevine_version(local_cdm)
        return DoctorCheck(
            name="widevine",
            status="ok",
            message=f"Local Google Chrome Widevine CDM v{ver} available (auto-copies on launch)",
            details={
                "installed": True,
                "source": "local-chrome",
                "version": ver,
                "path": str(local_cdm),
                "platform": pkey,
            },
        )

    pinned = get_pinned_widevine_spec()
    if pinned is None:
        return DoctorCheck(
            name="widevine",
            status="warn",
            message=f"No desktop Widevine CDM binary published for {pkey}; built-in capability fallback active.",
            details={"installed": False, "platform": pkey, "auto_widevine": auto_wv},
        )

    msg = (
        f"Widevine CDM not yet cached; first launch or `crimson widevine` will auto-provision v{pinned.version}."
        if auto_wv
        else "Widevine CDM not installed and CRIMSON_AUTO_WIDEVINE is disabled; run `crimson widevine`."
    )
    return DoctorCheck(
        name="widevine",
        status="warn",
        message=msg,
        details={
            "installed": False,
            "platform": pkey,
            "pinned_version": pinned.version,
            "auto_widevine": auto_wv,
        },
    )


def run_doctor(
    *,
    executable_path: Optional[str] = None,
    skip_fpgen: bool = False,
) -> DoctorReport:
    """Run all Crimson environment and installation diagnostics."""
    binary_check, binary_path = _check_binary(executable_path)
    checks: List[DoctorCheck] = [
        binary_check,
        _check_platform(binary_path),
        _check_fonts(binary_path),
        _check_widevine(binary_path),
        _check_display(),
        _check_commercial_config(),
    ]
    if not skip_fpgen:
        checks.append(_check_fpgen())

    ok = all(check.status != "fail" for check in checks)
    return DoctorReport(
        ok=ok,
        package="crimsonbrowser",
        version=_get_library_version(),
        platform={
            "os": OS_MAP.get(sys.platform, sys.platform),
            "arch": ARCH_MAP.get(platform.machine().lower(), platform.machine().lower()),
            "system": sys.platform,
            "machine": platform.machine().lower(),
        },
        checks=checks,
    )


def format_doctor_report(report: DoctorReport) -> str:
    """Render a human-readable diagnostic summary."""
    icons = {"ok": "[OK]", "warn": "[WARN]", "fail": "[FAIL]"}
    lines = [
        f"Crimson Doctor ({report.package} v{report.version} on {report.platform['os']}/{report.platform['arch']})",
        "",
    ]
    for check in report.checks:
        lines.append(f"  {icons[check.status]:<6} {check.name:<18} {check.message}")
    lines.append("")
    lines.append("Status: OK" if report.ok else "Status: FAILED (one or more checks failed)")
    return "\n".join(lines)


def print_doctor_report(report: DoctorReport, *, as_json: bool = False) -> None:
    """Print the doctor report as JSON or colored human-readable text."""
    if as_json:
        print(json.dumps(report.to_dict(), indent=2))
        return
    print(format_doctor_report(report))


_URL_CRED_RE = re.compile(r'([A-Za-z][A-Za-z0-9+.-]*://)([^/@\s]+@)')
_LEASE_TOKEN_RE = re.compile(r'\b[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{64,}\b')
_UNIX_HOME_RE = re.compile(r'(/(?:Users|home)/)([^/\\\s"\':]+)')
_WIN_HOME_RE = re.compile(r'([A-Za-z]:[\\/]+Users[\\/]+)([^/\\\s"\':]+)', re.IGNORECASE)
_SEALED_KEY_NAME_RE = re.compile(r'^CRIMSON_CONFIG_SEALED_\d+$')
_SENSITIVE_DICT_KEYS = frozenset(
    {
        'license_key',
        'licenseKey',
        'lease',
        'sealed_key',
        'sealedKey',
        'nonce',
        'password',
        'secret',
        'token',
        'authorization',
    }
)


def _candidate_usernames(env: Mapping[str, Any]) -> List[str]:
    names: List[str] = []
    for key in ('USER', 'USERNAME', 'LOGNAME'):
        val = env.get(key)
        if isinstance(val, str) and val.strip():
            names.append(val.strip())
    try:
        gu = getpass.getuser()
        if gu:
            names.append(gu)
    except Exception:
        pass
    try:
        home_name = Path.home().name
        if home_name:
            names.append(home_name)
    except Exception:
        pass
    return sorted({n for n in names if n}, key=len, reverse=True)


def _candidate_home_dirs(env: Mapping[str, Any]) -> List[str]:
    homes: List[str] = []
    try:
        homes.append(str(Path.home()))
    except Exception:
        pass
    for key in ('HOME', 'USERPROFILE'):
        val = env.get(key)
        if isinstance(val, str) and val.strip():
            homes.append(val.strip())
    variants: set[str] = set()
    for h in homes:
        cleaned = h.rstrip('/\\')
        if len(cleaned) >= 4:
            variants.add(cleaned)
            variants.add(cleaned.replace('\\', '/'))
            variants.add(cleaned.replace('/', '\\'))
    return sorted(variants, key=len, reverse=True)


def redact_support_text(
    text: str,
    *,
    extra_secrets: Iterable[str] = (),
    home_dirs: Iterable[str] = (),
    usernames: Iterable[str] = (),
) -> str:
    """Redact credentials, leases, license keys, and home usernames from ``text``."""
    if not text:
        return text
    out = text
    for secret in sorted({s for s in extra_secrets if isinstance(s, str) and len(s) >= 4}, key=len, reverse=True):
        out = out.replace(secret, '[REDACTED]')

    out = _URL_CRED_RE.sub(r'\1[REDACTED]@', out)
    out = _LEASE_TOKEN_RE.sub('[REDACTED_LEASE]', out)

    for home in home_dirs:
        if sys.platform == 'win32':
            out = re.sub(re.escape(home), '~', out, flags=re.IGNORECASE)
        else:
            out = out.replace(home, '~')

    out = _WIN_HOME_RE.sub(r'\1[REDACTED]', out)
    out = _UNIX_HOME_RE.sub(r'\1[REDACTED]', out)

    for uname in usernames:
        if len(uname) >= 2:
            escaped = re.escape(uname)
            out = re.sub(
                rf'([\\/]){escaped}(?=[\\/]|$)',
                r'\1[REDACTED]',
                out,
                flags=re.IGNORECASE if sys.platform == 'win32' else 0,
            )
    return out


def redact_support_data(
    value: Any,
    *,
    extra_secrets: Iterable[str] = (),
    home_dirs: Iterable[str] = (),
    usernames: Iterable[str] = (),
) -> Any:
    """Recursively redact secrets, proxy credentials, sealed chunks, and usernames."""
    secrets_tuple = tuple(extra_secrets)
    homes_tuple = tuple(home_dirs)
    users_tuple = tuple(usernames)

    if isinstance(value, str):
        return redact_support_text(
            value,
            extra_secrets=secrets_tuple,
            home_dirs=homes_tuple,
            usernames=users_tuple,
        )
    if isinstance(value, Mapping):
        redacted_map: Dict[str, Any] = {}
        for k, v in value.items():
            key_str = str(k)
            if (
                _SEALED_KEY_NAME_RE.fullmatch(key_str)
                or key_str in ('CRIMSON_LICENSE_KEY', 'CRIMSON_LEASE')
                or (key_str in _SENSITIVE_DICT_KEYS and not isinstance(v, (Mapping, list, tuple)))
            ):
                redacted_map[key_str] = '[REDACTED]' if v not in (None, '', False) else v
            elif key_str == 'license_key_redacted' and v:
                redacted_map[key_str] = '[REDACTED]'
            elif key_str == 'proxy:socks5Credentials' and isinstance(v, Mapping):
                redacted_map[key_str] = {str(ep): '[REDACTED]' for ep in v}
            elif key_str == 'username' and v:
                redacted_map[key_str] = '[REDACTED]'
            else:
                redacted_map[key_str] = redact_support_data(
                    v,
                    extra_secrets=secrets_tuple,
                    home_dirs=homes_tuple,
                    usernames=users_tuple,
                )
        return redacted_map
    if isinstance(value, (list, tuple)):
        return [
            redact_support_data(
                item,
                extra_secrets=secrets_tuple,
                home_dirs=homes_tuple,
                usernames=users_tuple,
            )
            for item in value
        ]
    return value


def _inspect_lease_status(
    merged_env: Mapping[str, Any],
    *,
    now: Optional[float],
    extra_secrets: set[str],
) -> Dict[str, Any]:
    from .licensing import LicenseError, parse_lease, verify_lease_locally

    current_ts = time.time() if now is None else float(now)
    lic_key = str(merged_env.get('CRIMSON_LICENSE_KEY') or get_license_key() or '').strip()
    if lic_key:
        extra_secrets.add(lic_key)

    sealed_keys = [
        k for k, v in merged_env.items() if _SEALED_KEY_NAME_RE.fullmatch(str(k)) and v not in (None, '')
    ]
    for sk in sealed_keys:
        val = merged_env.get(sk)
        if isinstance(val, str) and val:
            extra_secrets.add(val)

    raw_lease = str(merged_env.get('CRIMSON_LEASE') or '').strip()
    lease_source: Optional[str] = 'env' if raw_lease else None
    lease_file = str(merged_env.get('CRIMSON_LEASE_FILE') or '').strip()
    if not raw_lease and lease_file:
        lf_path = Path(lease_file)
        if lf_path.is_file():
            try:
                raw_lease = lf_path.read_text(encoding='utf-8').strip()
                if raw_lease:
                    lease_source = 'file'
            except OSError:
                pass

    if raw_lease:
        extra_secrets.add(raw_lease)

    base: Dict[str, Any] = {
        'configured': bool(raw_lease or lic_key),
        'status': 'not_configured',
        'source': lease_source,
        'license_key_configured': bool(lic_key),
        'tier': None,
        'seats': None,
        'ttl_remaining_sec': None,
        'grace_remaining_sec': None,
        'in_grace': False,
        'expired': False,
        'signature_verified': None,
        'sealed_config_present': bool(sealed_keys),
        'sealed_chunks_count': len(sealed_keys),
    }

    if not raw_lease:
        if lic_key:
            base['status'] = 'key_only'
        return base

    try:
        payload, _, _ = parse_lease(raw_lease)
    except LicenseError as exc:
        base['status'] = 'invalid'
        base['error'] = str(exc)
        return base

    for secret_field in ('sealed_key', 'nonce', 'sub'):
        sval = payload.get(secret_field)
        if isinstance(sval, str) and sval:
            extra_secrets.add(sval)

    pubkey_hex = str(merged_env.get('CRIMSON_LICENSE_PUBKEY') or '').strip()
    if pubkey_hex:
        try:
            verify_lease_locally(raw_lease, pubkey_hex, now=current_ts, allow_grace=True)
            base['signature_verified'] = True
        except LicenseError as exc:
            if getattr(exc, 'code', None) == 'invalid_signature':
                base['signature_verified'] = False
                base['status'] = 'invalid'
                base['error'] = 'Lease Ed25519 signature verification failed'
                return base
            base['signature_verified'] = True

    exp = payload.get('exp')
    grace = payload.get('grace', 0)
    tier = payload.get('tier')
    seats = payload.get('seats')

    base['tier'] = str(tier) if tier is not None else None
    base['seats'] = int(seats) if isinstance(seats, int) and not isinstance(seats, bool) else None

    if isinstance(exp, (int, float)) and not isinstance(exp, bool):
        grace_sec = float(grace) if isinstance(grace, (int, float)) and not isinstance(grace, bool) else 0.0
        ttl_rem = int(round(float(exp) - current_ts))
        grace_deadline = float(exp) + max(0.0, grace_sec)
        grace_rem = int(round(grace_deadline - current_ts))

        base['ttl_remaining_sec'] = max(0, ttl_rem)
        base['grace_remaining_sec'] = max(0, grace_rem)
        if current_ts <= float(exp):
            base['status'] = 'active'
            base['in_grace'] = False
            base['expired'] = False
        elif current_ts <= grace_deadline:
            base['status'] = 'grace'
            base['in_grace'] = True
            base['expired'] = False
        else:
            base['status'] = 'expired'
            base['in_grace'] = False
            base['expired'] = True
    else:
        base['status'] = 'invalid'
        base['error'] = 'Lease missing numeric exp timestamp'

    return base


def _inspect_coherence_summary(
    report: DoctorReport,
    launch_opts: Optional[Mapping[str, Any]],
) -> Dict[str, Any]:
    from .utils import ALLOWED_OS_TARGETS, launch_config

    host_os = report.platform.get('os', OS_NAME)
    host_arch = report.platform.get('arch', '')
    allowed_targets = list(ALLOWED_OS_TARGETS.get(host_os, ()))

    fpgen_check = next((c for c in report.checks if c.name == 'fpgen'), None)
    status: CheckStatus = fpgen_check.status if fpgen_check else 'ok'
    webgl_renderer = fpgen_check.details.get('webgl_renderer') if fpgen_check else None
    repaired = int(fpgen_check.details.get('repaired_violations') or 0) if fpgen_check else 0
    fatal: List[str] = list(fpgen_check.details.get('fatal_violations') or []) if fpgen_check else []
    x86_on_arm_risk = False

    if isinstance(launch_opts, Mapping):
        cfg = launch_config(dict(launch_opts))
        if cfg:
            webgl_renderer = cfg.get('webGl:renderer') or webgl_renderer
            if cfg.get('cpu:identity') in ('intel', 'amd') and host_arch in ('arm64', 'aarch64'):
                x86_on_arm_risk = True
                if status == 'ok':
                    status = 'warn'

    return {
        'status': status,
        'host_os': host_os,
        'host_arch': host_arch,
        'allowed_target_oses': allowed_targets,
        'webgl_renderer': webgl_renderer,
        'repaired_violations': repaired,
        'fatal_violations': fatal,
        'x86_on_arm_risk': x86_on_arm_risk,
    }


def support_bundle(
    *,
    executable_path: Optional[str] = None,
    proxy: Optional[Any] = None,
    proxy_timeout: float = 10.0,
    expected_country: Optional[str] = None,
    launch_options: Optional[Mapping[str, Any]] = None,
    env: Optional[Mapping[str, Any]] = None,
    skip_fpgen: bool = False,
    now: Optional[float] = None,
) -> Dict[str, Any]:
    """Collect a strictly redacted customer-support diagnostic bundle.

    Safe to paste directly into public GitHub issues or support tickets:
    redacts ``license_key``, raw ``lease`` tokens, ``CRIMSON_CONFIG_SEALED_*``
    chunks, proxy credentials, and host OS home directory usernames.
    """
    from .multiversion import list_installed
    from .support import ProxyPreflightResult, preflight_proxy

    effective_env: Dict[str, Any] = dict(os.environ if env is None else env)
    if isinstance(launch_options, Mapping) and isinstance(launch_options.get('env'), Mapping):
        for k, v in launch_options['env'].items():
            effective_env.setdefault(str(k), v)

    effective_exec = executable_path
    if not effective_exec and isinstance(launch_options, Mapping):
        raw_exec = launch_options.get('executable_path') or launch_options.get('executablePath')
        if isinstance(raw_exec, (str, Path)):
            effective_exec = str(raw_exec)

    extra_secrets: set[str] = set()
    if isinstance(launch_options, Mapping):
        lo_proxy = launch_options.get('proxy')
        if isinstance(lo_proxy, Mapping):
            for cred_key in ('username', 'password'):
                cval = lo_proxy.get(cred_key)
                if isinstance(cval, str) and cval:
                    extra_secrets.add(cval)

    if isinstance(proxy, Mapping):
        for cred_key in ('username', 'password'):
            cval = proxy.get(cred_key)
            if isinstance(cval, str) and cval:
                extra_secrets.add(cval)
    elif isinstance(proxy, str) and '@' in proxy:
        parsed_p = urlsplit(proxy if '://' in proxy else f'http://{proxy}')
        if parsed_p.username:
            extra_secrets.add(parsed_p.username)
        if parsed_p.password:
            extra_secrets.add(parsed_p.password)

    report = run_doctor(executable_path=effective_exec, skip_fpgen=skip_fpgen)
    checks_by_name = {c.name: c for c in report.checks}

    binary_chk = checks_by_name.get('binary')
    wv_chk = checks_by_name.get('widevine')

    installed_summary: List[Dict[str, Any]] = []
    try:
        for inst in list_installed():
            installed_summary.append(
                {
                    'version': inst.version.full_string,
                    'channel': inst.channel_path,
                    'active': bool(inst.is_active),
                }
            )
    except Exception:
        pass

    lease_info = _inspect_lease_status(effective_env, now=now, extra_secrets=extra_secrets)
    coherence_info = _inspect_coherence_summary(report, launch_options)

    proxy_summary: Optional[Dict[str, Any]] = None
    if proxy is not None:
        if isinstance(proxy, ProxyPreflightResult):
            proxy_summary = proxy.to_dict()
        elif isinstance(proxy, Mapping) and 'exit_ip' in proxy and 'ok' in proxy:
            proxy_summary = dict(proxy)
        else:
            proxy_summary = preflight_proxy(
                proxy,
                timeout=proxy_timeout,
                expected_country=expected_country,
            ).to_dict()

    crimson_env_summary: Dict[str, Any] = {}
    for k in sorted(effective_env):
        ks = str(k)
        if not ks.startswith('CRIMSON_'):
            continue
        if re.fullmatch(r'CRIMSON_CONFIG_\d+', ks):
            crimson_env_summary[ks] = f'<unsealed chunk ({len(str(effective_env[k]))} chars)>'
        elif _SEALED_KEY_NAME_RE.fullmatch(ks) or ks in ('CRIMSON_LICENSE_KEY', 'CRIMSON_LEASE'):
            crimson_env_summary[ks] = '[REDACTED]'
        else:
            crimson_env_summary[ks] = str(effective_env[k])

    lease_ok = lease_info['status'] not in ('expired', 'invalid')
    proxy_ok = True if proxy_summary is None else bool(proxy_summary.get('ok'))
    overall_ok = bool(report.ok and lease_ok and proxy_ok)

    raw_bundle: Dict[str, Any] = {
        'schema_version': 1,
        'format': 'crimson-support-bundle-v1',
        'generated_at': datetime.now(timezone.utc).isoformat(),
        'ok': overall_ok,
        'sdk': {
            'package': report.package,
            'version': report.version,
            'runtime': 'python',
            'runtime_version': platform.python_version(),
        },
        'platform': {
            **report.platform,
            'release': platform.release(),
        },
        'browser': {
            'installed': bool(binary_chk and binary_chk.status == 'ok'),
            'status': binary_chk.status if binary_chk else 'warn',
            'version': binary_chk.details.get('version') if binary_chk else None,
            'interface': binary_chk.details.get('interface') if binary_chk else None,
            'path': binary_chk.details.get('path') if binary_chk else None,
            'installed_versions': installed_summary,
        },
        'widevine': {
            'ready': bool(wv_chk and wv_chk.details.get('installed')),
            'status': wv_chk.status if wv_chk else 'warn',
            'version': wv_chk.details.get('version') if wv_chk else None,
            'source': wv_chk.details.get('source') if wv_chk else None,
            'platform': wv_chk.details.get('platform') if wv_chk else None,
            'path': wv_chk.details.get('path') if wv_chk else None,
            'message': wv_chk.message if wv_chk else '',
        },
        'lease': lease_info,
        'coherence': coherence_info,
        'proxy_preflight': proxy_summary,
        'environment': crimson_env_summary,
        'checks': [c.to_dict() for c in report.checks],
    }

    homes = _candidate_home_dirs(effective_env)
    users = _candidate_usernames(effective_env)
    return redact_support_data(
        raw_bundle,
        extra_secrets=extra_secrets,
        home_dirs=homes,
        usernames=users,
    )


def format_support_bundle(bundle: Mapping[str, Any]) -> str:
    """Format a redacted support bundle as indented JSON for ticket pasting."""
    return json.dumps(dict(bundle), indent=2, sort_keys=False)


def print_support_bundle(bundle: Mapping[str, Any], *, as_json: bool = True) -> None:
    """Print the redacted support bundle to stdout."""
    del as_json
    print(format_support_bundle(bundle))
