"""Tests for automatic Widevine CDM discovery, CRX3 SHA-512 verification, and CLI/doctor integration."""

from __future__ import annotations

import hashlib
import io
import json
import struct
import threading
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Dict, List, Optional

import pytest
from click.testing import CliRunner

import crimson
import crimsonbrowser
from crimson import __main__ as cli_mod
from crimson import doctor, pkgman, widevine
from crimson.exceptions import CorruptedDownload


def _make_crx3_bytes(
    entries: Dict[str, bytes],
    *,
    crx_version: int = 3,
    header_bytes: bytes = b"\x0a\x04test",
    magic: bytes = b"Cr24",
) -> bytes:
    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    zip_payload = zbuf.getvalue()
    return magic + struct.pack("<II", crx_version, len(header_bytes)) + header_bytes + zip_payload


def _valid_cdm_entries(
    subdir: str = "win_x64",
    lib_name: str = "widevinecdm.dll",
    version: str = "4.10.3112.0",
) -> Dict[str, bytes]:
    manifest = {
        "manifest_version": 2,
        "name": "WidevineCdm",
        "version": version,
        "x-cdm-codecs": "vp8,vp09,avc1,av01",
    }
    return {
        "manifest.json": json.dumps(manifest).encode("utf-8"),
        "LICENSE": b"Widevine License",
        f"_platform_specific/{subdir}/{lib_name}": b"MZ\x90\x00FAKE_WIDEVINE_BINARY",
        f"_platform_specific/{subdir}/{lib_name}.sig": b"FAKE_GOOGLE_SIG",
    }


def _write_local_cdm(
    cdm_dir: Path,
    *,
    subdir: str = "win_x64",
    lib_name: str = "widevinecdm.dll",
    version: str = "4.10.3112.0",
) -> Path:
    for rel, content in _valid_cdm_entries(subdir=subdir, lib_name=lib_name, version=version).items():
        target = cdm_dir / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
    return cdm_dir


def test_pinned_widevine_json_covers_all_desktop_targets_with_sha512() -> None:
    pins = widevine.load_widevine_pins()
    assert pins["version"] == "4.10.3112.0"
    allowed = set(pins["allowedDownloadHosts"])
    assert {"www.google.com", "edgedl.me.gvt1.com"} <= allowed

    expected_targets = {
        "win-x86_64": ("win_x64", "widevinecdm.dll"),
        "win-i686": ("win_x86", "widevinecdm.dll"),
        "win-arm64": ("win_arm64", "widevinecdm.dll"),
        "mac-arm64": ("mac_arm64", "libwidevinecdm.dylib"),
        "mac-x86_64": ("mac_x64", "libwidevinecdm.dylib"),
        "lin-x86_64": ("linux_x64", "libwidevinecdm.so"),
    }
    assert set(pins["platforms"].keys()) == set(expected_targets.keys())
    for key, (subdir, lib) in expected_targets.items():
        os_part, arch_part = key.split("-")
        spec = widevine.get_pinned_widevine_spec(os_part, arch_part)
        assert spec is not None
        assert spec.platform_subdir == subdir
        assert spec.library_name == lib
        assert len(spec.sha512) == 128
        int(spec.sha512, 16)
        assert len(spec.urls) >= 1
        assert all(u.startswith("https://") for u in spec.urls)

    assert crimson.ensure_widevine_cdm is crimsonbrowser.ensure_widevine_cdm


def test_crx3_unpack_verifies_sha512_and_rejects_tampering_or_zip_slip(tmp_path: Path) -> None:
    crx = _make_crx3_bytes(_valid_cdm_entries("linux_x64", "libwidevinecdm.so"))
    good_sha = hashlib.sha512(crx).hexdigest()
    bad_sha = "f" * 128

    dest = tmp_path / "out" / "WidevineCdm"
    with pytest.raises(CorruptedDownload, match="SHA-512 mismatch"):
        widevine.unpack_widevine_crx3(
            crx,
            dest,
            expected_sha512=bad_sha,
            os_name="lin",
            arch="x86_64",
        )
    assert not dest.exists()

    # Zip-slip archive even with matching SHA-512 must be rejected cleanly.
    slip_entries = _valid_cdm_entries("linux_x64", "libwidevinecdm.so")
    slip_entries["../../escaped.so"] = b"evil"
    slip_crx = _make_crx3_bytes(slip_entries)
    slip_sha = hashlib.sha512(slip_crx).hexdigest()
    with pytest.raises(CorruptedDownload, match="path-traversal"):
        widevine.unpack_widevine_crx3(
            slip_crx,
            dest,
            expected_sha512=slip_sha,
            os_name="lin",
            arch="x86_64",
        )
    assert not dest.exists()
    assert not (tmp_path / "escaped.so").exists()

    # Invalid CRX version rejected.
    v2_crx = _make_crx3_bytes(_valid_cdm_entries("linux_x64", "libwidevinecdm.so"), crx_version=2)
    v2_sha = hashlib.sha512(v2_crx).hexdigest()
    with pytest.raises(CorruptedDownload, match="CRX version"):
        widevine.unpack_widevine_crx3(
            v2_crx,
            dest,
            expected_sha512=v2_sha,
            os_name="lin",
            arch="x86_64",
        )

    # Valid CRX3 unpacks atomically and stamps metadata.
    out = widevine.unpack_widevine_crx3(
        crx,
        dest,
        expected_sha512=good_sha,
        os_name="lin",
        arch="x86_64",
    )
    assert out == dest
    assert widevine.is_widevine_installed(dest, os_name="lin", arch="x86_64")
    assert widevine.read_widevine_version(dest) == "4.10.3112.0"
    meta = json.loads((dest / widevine.WIDEVINE_METADATA_FILE).read_text(encoding="utf-8"))
    assert meta["sha512"] == good_sha
    assert meta["platform"] == "lin-x86_64"


def test_local_chrome_discovery_picks_newest_matching_arch_without_network(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    local_app_data = tmp_path / "LocalAppData"
    prog_files = tmp_path / "ProgramFiles"

    # Older valid x64 CDM
    _write_local_cdm(
        prog_files / "Google" / "Chrome" / "Application" / "156.0.0.0" / "WidevineCdm",
        subdir="win_x64",
        lib_name="widevinecdm.dll",
        version="4.10.2891.0",
    )
    # Newer wrong-arch x86 CDM (must be ignored for x86_64!)
    _write_local_cdm(
        local_app_data / "Google" / "Chrome" / "User Data" / "WidevineCdm" / "4.10.9999.0",
        subdir="win_x86",
        lib_name="widevinecdm.dll",
        version="4.10.9999.0",
    )
    # Newer valid x64 CDM in Component Updater dir
    newest = _write_local_cdm(
        local_app_data / "Google" / "Chrome" / "User Data" / "WidevineCdm" / "4.10.3112.0",
        subdir="win_x64",
        lib_name="widevinecdm.dll",
        version="4.10.3112.0",
    )

    fake_env = {
        "LOCALAPPDATA": str(local_app_data),
        "ProgramFiles": str(prog_files),
        "ProgramW6432": "",
        "ProgramFiles(x86)": "",
    }
    found = widevine.discover_local_widevine("win", "x86_64", env=fake_env)
    assert found == newest.resolve()

    # ensure_widevine_cdm copies local Chrome CDM beside binary & seeds user_data_dir with zero HTTP calls.
    def _no_network(*_a: object, **_kw: object) -> None:
        raise AssertionError("network should not be called when local Chrome CDM exists")

    monkeypatch.setattr(widevine, "http_get", _no_network)
    install_root = tmp_path / "cache"
    exe = tmp_path / "browser" / "crimson.exe"
    exe.parent.mkdir(parents=True)
    exe.write_bytes(b"MZ" + b"\x00" * 70000)
    profile_dir = tmp_path / "profile"

    provisioned = widevine.ensure_widevine_cdm(
        exe,
        os_name="win",
        arch="x86_64",
        install_dir=install_root,
        user_data_dir=profile_dir,
        env=fake_env,
        quiet=True,
    )
    assert provisioned == exe.parent / "WidevineCdm"
    assert widevine.is_widevine_installed(provisioned, os_name="win", arch="x86_64")
    assert widevine.is_widevine_installed(
        profile_dir / "WidevineCdm" / "4.10.3112.0", os_name="win", arch="x86_64"
    )


def test_concurrent_workers_download_crx3_once_without_leaking_license_headers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    crx = _make_crx3_bytes(_valid_cdm_entries("linux_x64", "libwidevinecdm.so"))
    crx_sha = hashlib.sha512(crx).hexdigest()

    fake_pins = {
        "manifestUrl": "https://raw.githubusercontent.com/mozilla-firefox/firefox/main/toolkit/content/gmp-sources/widevinecdm.json",
        "version": "4.10.3112.0",
        "allowedDownloadHosts": ["www.google.com", "edgedl.me.gvt1.com"],
        "platforms": {
            "lin-x86_64": {
                "mozillaKey": "Linux_x86_64-gcc3",
                "platformSubdir": "linux_x64",
                "libraryName": "libwidevinecdm.so",
                "sha512": crx_sha,
                "urls": [
                    "https://www.google.com/dl/release2/chrome_component/test/widevine_linux64.crx3"
                ],
            }
        },
    }
    monkeypatch.setattr(widevine, "load_widevine_pins", lambda: fake_pins)
    monkeypatch.setenv("CRIMSON_LICENSE_KEY", "crm_secret_never_send_to_google")

    calls: List[Dict[str, object]] = []
    guard = threading.Lock()

    class FakeCrxResp:
        status_code = 200
        headers: Dict[str, str] = {}

        def raise_for_status(self) -> None:
            pass

        def iter_content(self, _chunk_size: int = 65536):
            yield crx

        def close(self) -> None:
            pass

    def _fake_http_get(url: str, **kwargs: object) -> FakeCrxResp:
        # Assert Authorization header is never leaked to Google CDN.
        hdrs = kwargs.get("headers")
        assert hdrs == {}, f"expected empty headers for Google CDN, got {hdrs!r}"
        with guard:
            calls.append({"url": url})
        time.sleep(0.08)
        return FakeCrxResp()

    monkeypatch.setattr(widevine, "http_get", _fake_http_get)

    install_root = tmp_path / "cache"
    exe = tmp_path / "bin" / "crimson"
    exe.parent.mkdir(parents=True)
    exe.write_bytes(b"\x7fELF" + b"\x00" * 70000)
    profile_dir = tmp_path / "lin-profile"

    def _worker(_i: int) -> Optional[Path]:
        return widevine.ensure_widevine_cdm(
            exe,
            os_name="lin",
            arch="x86_64",
            install_dir=install_root,
            user_data_dir=profile_dir,
            allow_local_discovery=False,
            quiet=True,
        )

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(_worker, range(8)))

    assert len(calls) == 1
    expected_dir = exe.parent / "WidevineCdm"
    assert all(r == expected_dir for r in results)
    assert widevine.is_widevine_installed(expected_dir, os_name="lin", arch="x86_64")
    hint_path = profile_dir / "WidevineCdm" / "latest-component-updated-widevine-cdm"
    assert hint_path.is_file()
    hint_payload = json.loads(hint_path.read_text(encoding="utf-8"))
    assert Path(hint_payload["Path"]) == (profile_dir / "WidevineCdm" / "4.10.3112.0").resolve()


def test_unsupported_arch_stub_binary_and_cli_widevine_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Linux arm64 has no desktop Google Widevine CRX3 -> returns None gracefully.
    assert (
        widevine.ensure_widevine_cdm(
            os_name="lin",
            arch="arm64",
            install_dir=tmp_path / "cache",
            allow_local_discovery=False,
            quiet=True,
        )
        is None
    )

    # 2. Tiny test stub (< 64 KiB) is ignored by implicit pre-launch helper.
    tiny_stub = tmp_path / "stub_crimson"
    tiny_stub.write_bytes(b"#!/bin/sh\nexit 0\n")
    assert widevine.is_real_browser_binary(tiny_stub) is False
    assert widevine.maybe_ensure_widevine_for_launch(tiny_stub) is None

    # 3. Real >= 64 KiB native magic binary is recognized.
    real_bin = tmp_path / "real_bin" / ("crimson.exe" if pkgman.OS_NAME == "win" else "crimson")
    real_bin.parent.mkdir(parents=True)
    magic = b"MZ" if pkgman.OS_NAME == "win" else b"\x7fELF"
    real_bin.write_bytes(magic + b"\x00" * 70000)
    assert widevine.is_real_browser_binary(real_bin) is True

    # Pre-seed Widevine beside real_bin and verify `crimson widevine --json` + `doctor`.
    subdir, lib_name = (
        ("win_x64", "widevinecdm.dll")
        if pkgman.OS_NAME == "win"
        else ("mac_arm64", "libwidevinecdm.dylib")
        if pkgman.OS_NAME == "mac"
        else ("linux_x64", "libwidevinecdm.so")
    )
    _write_local_cdm(real_bin.parent / "WidevineCdm", subdir=subdir, lib_name=lib_name)

    res = CliRunner().invoke(
        cli_mod.cli, ["widevine", "--executable-path", str(real_bin), "--json"]
    )
    assert res.exit_code == 0, res.output
    payload = json.loads(res.stdout)
    assert payload["ok"] is True
    assert payload["installed"] is True
    assert payload["version"] == "4.10.3112.0"

    rep = doctor.run_doctor(executable_path=str(real_bin), skip_fpgen=True)
    wv_check = next(c for c in rep.checks if c.name == "widevine")
    assert wv_check.status == "ok"
    assert wv_check.details["source"] == "bundled"
