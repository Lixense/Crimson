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
from pathlib import Path
from typing import Any, Dict, List, Literal, Optional, Tuple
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
