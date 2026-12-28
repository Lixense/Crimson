"""Tests for crimsonbrowser packaging, commercial auto-downloader, locking, and doctor CLI."""

from __future__ import annotations

import hashlib
import io
import json
import os
import stat
import threading
import time
import tomllib
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Dict, List

import pytest
from click.testing import CliRunner

import crimson
import crimsonbrowser
from crimson import __main__ as cli_mod
from crimson import doctor, multiversion, pkgman
from crimson.exceptions import CorruptedDownload, CrimsonNotInstalled
from crimsonbrowser import __main__ as cb_cli_mod


def _make_zip_bytes(entries: Dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _isolate_install_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = tmp_path / "cache"
    root.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(pkgman, "INSTALL_DIR", root)
    monkeypatch.setattr(multiversion, "INSTALL_DIR", root)
    monkeypatch.setattr(multiversion, "BROWSERS_DIR", root / "browsers")
    monkeypatch.setattr(multiversion, "CONFIG_FILE", root / "config.json")
    monkeypatch.setattr(multiversion, "REPO_CACHE_FILE", root / "repo_cache.json")
    monkeypatch.setattr(multiversion, "COMPAT_FLAG", root / ".0.5_FLAG")
    monkeypatch.setattr("crimson.browser_pin.effective_pin", lambda *a, **k: None)
    return root


# ---------------------------------------------------------------------------
# 1. crimsonbrowser package naming, re-exports, and PEP 561 py.typed markers
# ---------------------------------------------------------------------------


def test_pyproject_and_crimsonbrowser_shim_and_py_typed() -> None:
    py_root = Path(__file__).resolve().parents[1]
    pyproject = tomllib.loads((py_root / "pyproject.toml").read_text(encoding="utf-8"))
    poetry = pyproject["tool"]["poetry"]

    assert poetry["name"] == "crimsonbrowser"
    assert {"include": "crimson", "from": "src"} in poetry["packages"]
    assert {"include": "crimsonbrowser", "from": "src"} in poetry["packages"]
    assert poetry["scripts"]["crimson"] == "crimson.__main__:cli"
    assert poetry["scripts"]["crimsonbrowser"] == "crimsonbrowser.__main__:cli"

    assert (py_root / "src" / "crimson" / "py.typed").is_file()
    assert (py_root / "src" / "crimsonbrowser" / "py.typed").is_file()

    assert set(crimson.__all__).issubset(set(crimsonbrowser.__all__))
    from crimson.humanize import neuromotor as humanize_neuromotor

    for name in crimson.__all__:
        if name == "neuromotor":
            # Importing the `crimson.neuromotor` submodule shadows `crimson.neuromotor`
            # with the module object; `crimsonbrowser.neuromotor` always exposes the function.
            assert crimsonbrowser.neuromotor is humanize_neuromotor
        else:
            assert getattr(crimsonbrowser, name) is getattr(crimson, name)
    assert cb_cli_mod.cli is cli_mod.cli


# ---------------------------------------------------------------------------
# 2. Cross-process / concurrent file locking & stale-lock recovery
# ---------------------------------------------------------------------------


def test_download_lock_serializes_concurrent_auto_installs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _isolate_install_dir(tmp_path, monkeypatch)
    downloads: List[int] = []
    lock = threading.Lock()

    class SlowStubFetcher:
        def install(self) -> None:
            with lock:
                downloads.append(1)
            time.sleep(0.15)
            rel = "browsers/official/158.0.1-beta.1"
            vdir = root / rel
            vdir.mkdir(parents=True, exist_ok=True)
            (vdir / "version.json").write_text(
                json.dumps({"version": "158.0.1", "build": "beta.1", "interface": 2})
            )
            (root / ".0.5_FLAG").write_text("")
            (root / "config.json").write_text(json.dumps({"active_version": rel}))

    monkeypatch.setattr(pkgman, "CrimsonFetcher", SlowStubFetcher)

    with ThreadPoolExecutor(max_workers=10) as pool:
        results = list(pool.map(lambda _: pkgman.ensure_crimson_installed(), range(10)))

    assert len(downloads) == 1, f"expected single download across 10 workers, got {len(downloads)}"
    expected = root / "browsers/official/158.0.1-beta.1"
    assert all(p == expected for p in results)
    assert not (root / pkgman.LOCK_FILENAME).exists()


def test_download_lock_reentrant_and_recovers_stale_lock(tmp_path: Path) -> None:
    lock_file = tmp_path / pkgman.LOCK_FILENAME
    # Dead PID lock should be recovered automatically.
    lock_file.write_text(
        json.dumps({"pid": 99999999, "created_at": time.time(), "hostname": "unknown-dead-check"}),
        encoding="utf-8",
    )
    # Also test dead PID on current host:
    import socket

    lock_file.write_text(
        json.dumps({"pid": 99999999, "created_at": time.time(), "hostname": socket.gethostname()}),
        encoding="utf-8",
    )

    with pkgman.download_lock(tmp_path, timeout=5.0, poll_interval=0.02) as lp:
        assert lp.is_file()
        meta = json.loads(lp.read_text(encoding="utf-8"))
        assert meta["pid"] == os.getpid()
        # Re-entering on the same thread succeeds without deadlocking.
        with pkgman.download_lock(tmp_path, timeout=1.0) as lp2:
            assert lp2 == lp

    assert not lock_file.exists()


def test_download_lock_recovers_expired_timestamp(tmp_path: Path) -> None:
    lock_file = tmp_path / pkgman.LOCK_FILENAME
    lock_file.write_text(
        json.dumps({"pid": os.getpid(), "created_at": time.time() - 3600, "hostname": "remote-host"}),
        encoding="utf-8",
    )
    with pkgman.download_lock(tmp_path, timeout=2.0, stale_after=60.0, poll_interval=0.02):
        meta = json.loads(lock_file.read_text(encoding="utf-8"))
        assert meta["pid"] == os.getpid()
    assert not lock_file.exists()


def test_auto_download_disabled_raises_instead_of_downloading(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _isolate_install_dir(tmp_path, monkeypatch)
    monkeypatch.setenv("CRIMSON_AUTO_DOWNLOAD", "false")

    with pytest.raises(CrimsonNotInstalled):
        pkgman.ensure_crimson_installed()

    monkeypatch.delenv("CRIMSON_AUTO_DOWNLOAD", raising=False)
    with pytest.raises(CrimsonNotInstalled):
        pkgman.ensure_crimson_installed(auto_download=False)


# ---------------------------------------------------------------------------
# 3. Commercial CDN, license key Bearer auth, and cross-host redirect stripping
# ---------------------------------------------------------------------------


def test_commercial_cdn_auth_and_cross_host_redirect_strips_authorization(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("CRIMSON_DOWNLOAD_URL", "https://cdn.crimsonbrowser.com/v1")
    monkeypatch.setenv("CRIMSON_LICENSE_KEY", "crm_live_supersecret_123456")

    assert (
        pkgman.resolve_api_url("repos/Lixense/Crimson/releases")
        == "https://cdn.crimsonbrowser.com/v1/repos/Lixense/Crimson/releases"
    )
    assert pkgman.auth_headers("https://cdn.crimsonbrowser.com/v1/releases") == {
        "Authorization": "Bearer crm_live_supersecret_123456"
    }

    calls: List[tuple[str, Dict[str, str]]] = []

    class FakeResp:
        def __init__(self, status_code: int, headers: Dict[str, str], body: bytes = b"ok") -> None:
            self.status_code = status_code
            self.headers = headers
            self._body = body

        def close(self) -> None:
            pass

        def raise_for_status(self) -> None:
            pass

        def iter_content(self, _chunk: int):
            yield self._body

    def fake_get(url: str, **kwargs: Any) -> FakeResp:
        hdrs = dict(kwargs.get("headers") or {})
        calls.append((url, hdrs))
        if url == "https://cdn.crimsonbrowser.com/v1/assets/crimson.zip":
            # Same-host redirect keeps Authorization
            return FakeResp(302, {"Location": "/v1/signed/crimson.zip"})
        if url == "https://cdn.crimsonbrowser.com/v1/signed/crimson.zip":
            # Cross-host redirect to S3 MUST strip Authorization
            return FakeResp(
                302,
                {"Location": "https://crimson-releases.s3.amazonaws.com/crimson.zip?X-Amz-Sig=abc"},
            )
        return FakeResp(200, {"content-length": "2"}, b"PK")

    monkeypatch.setattr(pkgman.requests, "get", fake_get)

    resp = pkgman.http_get("https://cdn.crimsonbrowser.com/v1/assets/crimson.zip")
    assert resp.status_code == 200
    assert len(calls) == 3
    assert calls[0][1].get("Authorization") == "Bearer crm_live_supersecret_123456"
    assert calls[1][1].get("Authorization") == "Bearer crm_live_supersecret_123456"
    assert "Authorization" not in calls[2][1]


def test_cross_host_redirect_to_azure_blob_strips_authorization(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("CRIMSON_DOWNLOAD_URL", "https://cdn.crimsonbrowser.com/releases")
    monkeypatch.setenv("CRIMSON_LICENSE_KEY", "crm_live_azure_999")

    calls: List[tuple[str, Dict[str, str]]] = []

    class FakeResp:
        def __init__(self, status_code: int, headers: Dict[str, str]) -> None:
            self.status_code = status_code
            self.headers = headers

        def close(self) -> None:
            pass

    def fake_get(url: str, **kwargs: Any) -> FakeResp:
        calls.append((url, dict(kwargs.get("headers") or {})))
        if "cdn.crimsonbrowser.com" in url:
            return FakeResp(
                307,
                {"Location": "https://crimsoncdn.blob.core.windows.net/builds/crimson.zip?sv=2024"},
            )
        return FakeResp(200, {})

    monkeypatch.setattr(pkgman.requests, "get", fake_get)
    resp = pkgman.http_get("https://cdn.crimsonbrowser.com/releases/crimson.zip")
    assert resp.status_code == 200
    assert calls[0][1].get("Authorization") == "Bearer crm_live_azure_999"
    assert "Authorization" not in calls[1][1]


# ---------------------------------------------------------------------------
# 4. Slim asset preference, .sha256 sidecar verification, and atomic staging
# ---------------------------------------------------------------------------


def test_prefers_standalone_slim_zip_and_ignores_sha256_sidecar_as_asset(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("crimson.browser_pin.effective_pin", lambda *a, **k: None)
    config = pkgman.RepoConfig.get_default()
    pattern = config.build_pattern(spoof_os="lin", spoof_arch="x86_64")

    # Sidecar must NOT match the zip asset pattern
    assert pattern.match("crimson-158.0.1-beta.2-lin.x86_64.zip.sha256") is None
    assert pattern.match("crimson-158.0.1-beta.2-lin.x86_64.zip") is not None

    release = {
        "prerelease": False,
        "assets": [
            {
                "name": "crimson-158.0.1-beta.2-lin.x86_64.zip.sha256",
                "browser_download_url": "https://example.invalid/crimson.zip.sha256",
            },
            {
                "name": "other-158.0.1-beta.2-lin.x86_64.zip",
                "browser_download_url": "https://example.invalid/other.zip",
            },
            {
                "name": "crimson-158.0.1-beta.2-lin.x86_64.zip",
                "browser_download_url": "https://example.invalid/crimson.zip",
            },
        ],
    }

    versions = pkgman.release_versions(release, config, pattern)
    assert len(versions) == 2
    assert versions[0].url == "https://example.invalid/crimson.zip"
    assert versions[0].sha256_url == "https://example.invalid/crimson.zip.sha256"


def _mac_zip(entries: dict[str, tuple[int, bytes]]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        for name, (mode, data) in entries.items():
            entry = zipfile.ZipInfo("crimson-158.0.1-beta.5/Crimson.app/Contents/" + name)
            entry.create_system = 3
            entry.external_attr = mode << 16
            archive.writestr(entry, data)
    return buf.getvalue()


@pytest.mark.parametrize("arch", ["arm64", "x86_64"])
def test_mac_install_preserves_framework_links_and_modes(tmp_path, monkeypatch, arch):
    root = _isolate_install_dir(tmp_path, monkeypatch)
    monkeypatch.setattr(multiversion, "OS_NAME", "mac")
    framework = "C.framework/"
    metadata = json.dumps({"arch": arch}).encode()
    data = _mac_zip({
        "MacOS/crimson": (0o100755, b"launcher"),
        "Resources/version.json": (0o100644, metadata),
        "_CodeSignature/CodeResources": (0o100644, b"signed"),
        framework + "Helpers": (0o120777, b"Versions/Current/Helpers"),
        framework + "Versions/Current": (0o120777, b"159"),
        framework + "Versions/159/Helpers/": (0o40750, b""),
        framework + "Versions/159/Helpers/helper": (0o100751, b"helper"),
    })
    selected = pkgman.AvailableVersion(
        version=pkgman.Version(build="beta.5", version="158.0.1"),
        url=f"https://example.invalid/crimson-158.0.1-beta.5-mac.{arch}.zip",
        is_prerelease=True, sha256=hashlib.sha256(data).hexdigest(),
    )
    fetcher = pkgman.CrimsonFetcher(repo_config=pkgman.RepoConfig.get_default(), selected_version=selected)
    monkeypatch.setattr(fetcher, "download_file", lambda buf, *args, **kw: buf.write(data))
    monkeypatch.setattr(os, "system", lambda *_: pytest.fail("recursive chmod mutates signed resources"))
    links, modes = {}, {}
    if os.name == "nt":
        # Windows lacks Unix modes and can require administrator rights to create links.
        monkeypatch.setattr(os, "symlink", lambda src, dst, **kw: links.update({Path(dst).name: src}))
        monkeypatch.setattr(os, "chmod", lambda path, mode, **kw: modes.update({Path(path).name: mode}))
    assert multiversion.install_versioned(fetcher)
    contents = root / multiversion.load_config()["active_version"] / "Crimson.app/Contents"
    assert (contents / "Resources/version.json").read_bytes() == metadata
    assert (contents / "_CodeSignature/CodeResources").read_bytes() == b"signed"
    if os.name != "nt":
        assert (contents / framework / "Helpers/helper").read_bytes() == b"helper"
        links = {p.name: os.readlink(p) for p in contents.rglob("*") if p.is_symlink()}
        modes = {p.name: stat.S_IMODE(p.stat().st_mode) for p in contents.rglob("*") if not p.is_symlink()}
    assert links == {"Helpers": "Versions/Current/Helpers", "Current": "159"}
    assert modes["crimson"] == 0o755 and modes["helper"] == 0o751
    assert modes["Helpers"] == 0o750 and modes["CodeResources"] == 0o644


@pytest.mark.parametrize("entries", [
    {"MacOS/crimson": (0o100644, b"launcher")},
    {"MacOS/crimson": (0o120777, b"helper"), "MacOS/helper": (0o100755, b"helper")},
    {"../../outside": (0o100644, b"bad")},
    {"alias": (0o120777, b"../../outside")},
    {"alias": (0o120777, b"/tmp/other")},
    {"alias": (0o120777, b"missing")},
    {"alias": (0o120777, b"alias")},
    {"alias": (0o120777, b"MacOS"), "alias/extra": (0o100644, b"bad")},
    {"alias": (0o120777, b".."), "other": (0o120777, b"alias/../outside")},
    {"special": (stat.S_IFIFO | 0o644, b"")},
])
def test_mac_archive_rejects_unsafe_entries(tmp_path, entries):
    data = _mac_zip({"MacOS/crimson": (0o100755, b"launcher"), **entries})
    with pytest.raises(ValueError):
        multiversion._extract_mac_app(io.BytesIO(data), tmp_path, "158.0.1-beta.5")
    assert not list(tmp_path.rglob("outside"))


def test_mac_archive_requires_launcher(tmp_path):
    data = _mac_zip({"Resources/version.json": (0o100644, b"{}")})
    with pytest.raises(ValueError, match="launcher"):
        multiversion._extract_mac_app(io.BytesIO(data), tmp_path, "158.0.1-beta.5")


def test_install_versioned_verifies_sha256_sidecar_and_stages_atomically(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _isolate_install_dir(tmp_path, monkeypatch)
    if multiversion.OS_NAME == "mac":
        archive_bytes = _mac_zip({"MacOS/crimson": (0o100755, b"launcher")})
    else:
        archive_bytes = _make_zip_bytes({
            "crimson-158.0.1-beta.5/crimson": b"\x7fELFfake",
            "crimson-158.0.1-beta.5/crimson.exe": b"MZfake",
        })
    good_sha = hashlib.sha256(archive_bytes).hexdigest()
    bad_sha = "0" * 64

    class FakeSidecarResp:
        def __init__(self, text: str) -> None:
            self.status_code = 200
            self.text = text
            self.headers: Dict[str, str] = {}

        def raise_for_status(self) -> None:
            pass

    def _make_fetcher(sha_url: str) -> pkgman.CrimsonFetcher:
        sel = pkgman.AvailableVersion(
            version=pkgman.Version(build="beta.5", version="158.0.1"),
            url="https://example.invalid/crimson-158.0.1-beta.5-lin.x86_64.zip",
            is_prerelease=False,
            sha256=None,
            sha256_url=sha_url,
            asset_name="crimson-158.0.1-beta.5-lin.x86_64.zip",
            interface=2,
        )
        fetcher = pkgman.CrimsonFetcher(
            repo_config=pkgman.RepoConfig.get_default(),
            selected_version=sel,
        )
        fetcher.download_file = lambda buf, _url: (buf.write(archive_bytes), buf.seek(0), buf)[2]  # type: ignore[method-assign]
        return fetcher

    # 1. Corrupt sidecar digest -> fails cleanly with CorruptedDownload and leaves NO install/staging dir
    monkeypatch.setattr(
        pkgman.requests,
        "get",
        lambda _url, **_kw: FakeSidecarResp(f"{bad_sha}  crimson-158.0.1-beta.5-lin.x86_64.zip\n"),
    )
    with pytest.raises(CorruptedDownload):
        multiversion.install_versioned(_make_fetcher("https://example.invalid/bad.sha256"))

    repo_dir = root / "browsers" / "official"
    assert not (repo_dir / "158.0.1-beta.5").exists()
    assert not any(p.name.startswith(".") for p in repo_dir.iterdir()) if repo_dir.exists() else True

    # 2. Valid sidecar digest -> atomic staging promote succeeds and writes verified sha256 to version.json
    monkeypatch.setattr(
        pkgman.requests,
        "get",
        lambda _url, **_kw: FakeSidecarResp(f"{good_sha}  crimson-158.0.1-beta.5-lin.x86_64.zip\n"),
    )
    assert multiversion.install_versioned(_make_fetcher("https://example.invalid/good.sha256")) is True

    install_dir = repo_dir / "158.0.1-beta.5"
    assert install_dir.is_dir()
    meta = json.loads((install_dir / "version.json").read_text(encoding="utf-8"))
    assert meta["sha256"] == good_sha
    assert not any(p.name.startswith(".") for p in repo_dir.iterdir())
    assert not (root / pkgman.LOCK_FILENAME).exists()


# ---------------------------------------------------------------------------
# 5. crimson doctor / crimsonbrowser doctor diagnostics
# ---------------------------------------------------------------------------


def test_doctor_reports_installed_binary_fonts_redacted_license_and_json_cli(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _isolate_install_dir(tmp_path, monkeypatch)
    rel = "browsers/official/158.0.1-beta.5"
    vdir = root / rel
    (vdir / "fonts" / "windows").mkdir(parents=True)
    (vdir / "fontconfig" / "windows").mkdir(parents=True)
    (vdir / "fonts" / "windows" / "arial.ttf").write_bytes(b"TTF")
    (vdir / "version.json").write_text(
        json.dumps({"version": "158.0.1", "build": "beta.5", "interface": 2})
    )
    (root / ".0.5_FLAG").write_text("")
    (root / "config.json").write_text(json.dumps({"active_version": rel}))

    # Write a host-matching executable stub
    if pkgman.OS_NAME == "win":
        bin_path = vdir / "crimson.exe"
        bin_path.write_bytes(b"MZfakepe")
    elif pkgman.OS_NAME == "mac":
        bin_path = vdir / "Crimson.app" / "Contents" / "MacOS" / "crimson"
        bin_path.parent.mkdir(parents=True)
        bin_path.write_bytes(b"\xcf\xfa\xed\xfefakemacho")
    else:
        bin_path = vdir / "crimson"
        bin_path.write_bytes(b"\x7fELFfakeelf")

    monkeypatch.setenv("CRIMSON_LICENSE_KEY", "crm_secret_do_not_leak_987654")
    monkeypatch.setenv("CRIMSON_DOWNLOAD_URL", "https://cdn.crimsonbrowser.com/releases")

    report = doctor.run_doctor(skip_fpgen=True)
    assert report.ok is True
    by_name = {c.name: c for c in report.checks}
    assert by_name["binary"].status == "ok"
    assert by_name["platform"].status == "ok"
    assert by_name["fonts"].status == "ok"
    assert by_name["fonts"].details["total_fonts"] == 1
    assert by_name["commercial_config"].status == "ok"
    assert by_name["commercial_config"].details["license_key_configured"] is True

    # Ensure raw secret is never leaked in JSON or formatted output.
    serialized = json.dumps(report.to_dict()) + doctor.format_doctor_report(report)
    assert "crm_secret_do_not_leak_987654" not in serialized

    # Linux display diagnostic check
    monkeypatch.setattr(doctor.shutil, "which", lambda _cmd: None)
    no_disp = doctor._check_display(platform_name="linux", env={})
    assert no_disp.status == "warn"
    has_disp = doctor._check_display(platform_name="linux", env={"DISPLAY": ":99"})
    assert has_disp.status == "ok"

    # Invalid CRIMSON_DOWNLOAD_URL must fail
    monkeypatch.setenv("CRIMSON_DOWNLOAD_URL", "not-a-valid-url")
    bad_report = doctor.run_doctor(skip_fpgen=True)
    assert bad_report.ok is False
    assert {c.name: c for c in bad_report.checks}["commercial_config"].status == "fail"

    # CLI `--json` smoke test (with valid URL)
    monkeypatch.setenv("CRIMSON_DOWNLOAD_URL", "https://cdn.crimsonbrowser.com/releases")
    res = CliRunner().invoke(cb_cli_mod.cli, ["doctor", "--json"])
    assert res.exit_code == 0, res.output
    parsed = json.loads(res.stdout)
    assert parsed["ok"] is True
    assert parsed["package"] == "crimsonbrowser"
    check_names = {c["name"] for c in parsed["checks"]}
    assert {"binary", "platform", "fonts", "display", "commercial_config", "fpgen"} <= check_names
