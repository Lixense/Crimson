"""Tests for ci/source_cache.py — pre-synced Chromium source snapshots and SDK licensing guards."""

from __future__ import annotations

import hashlib
import io
import json
import subprocess
import sys
import tarfile
from pathlib import Path
from typing import Dict

import pytest
import yaml

from ci import source_cache
from ci._util import REPO_ROOT

# Tiny stdlib zlib stream compressor/decompressor used when `zstd` binary is
# absent (e.g. Windows developer boxes) so unit tests still exercise real `tar`,
# streaming chunk splitting, SHA-256 verification, and streaming extraction.
_ZLIB_PACK = [
    sys.executable,
    "-c",
    "import sys, zlib; sys.stdout.buffer.write(zlib.compress(sys.stdin.buffer.read(), 1))",
]
_ZLIB_UNPACK = [
    sys.executable,
    "-c",
    "import sys, zlib; sys.stdout.buffer.write(zlib.decompress(sys.stdin.buffer.read()))",
]


def _make_clean_work(root: Path) -> Path:
    """Create a minimal clean post-sync `$CRIMSON_BUILD_DIR` layout."""
    work = root / "work"
    (work / "depot_tools").mkdir(parents=True)
    (work / "depot_tools" / "python3_bin_reldir.txt").write_text("bootstrap/python3/bin\n", encoding="utf-8")
    (work / "chromium" / "src" / "base").mkdir(parents=True)
    (work / "chromium" / ".gclient").write_text("solutions = [{'name': 'src'}]\n", encoding="utf-8")
    (work / "chromium" / "src" / "DEPS").write_text("vars = {}\n", encoding="utf-8")
    (work / "chromium" / "src" / "base" / "hello.cc").write_text("int hello() { return 42; }\n" * 200, encoding="utf-8")
    return work


@pytest.mark.parametrize(
    "rel_path",
    [
        "depot_tools/win_toolchain/vs_files/3bfcb536c8/VC/cl.exe",
        "depot_tools/win_toolchain/vs_files.ciopfs/3bfcb536c8/Windows Kits/10/Include/windows.h",
        "chromium/src/third_party/depot_tools/win_toolchain/vs_files/3bfcb536c8/sdk.h",
        "chromium/src/third_party/depot_tools/win_toolchain/vs_files.ciopfs/3bfcb536c8/sdk.h",
        "chromium/src/build/win_toolchain.json",
        "chromium/src/build/mac_files/xcode_binaries/Contents/version.plist",
        "chromium/src/build/mac_files/MacOSX26.5.sdk/SDKSettings.json",
        "macsdk/Contents/version.plist",
        "toolchain-enc/3bfcb536c8.zip.enc",
        "3bfcb536c8.zip.enc",
    ],
)
def test_proprietary_sdk_audit_blocks_windows_and_macos_sdks(tmp_path: Path, rel_path: str) -> None:
    work = _make_clean_work(tmp_path)
    target_file = work / rel_path
    target_file.parent.mkdir(parents=True, exist_ok=True)
    target_file.write_text("proprietary sdk content\n", encoding="utf-8")

    violations = source_cache.find_proprietary_sdk_paths(work)
    assert violations, f"expected violation for {rel_path}"

    with pytest.raises(RuntimeError, match="REFUSING TO PACK"):
        source_cache.pack_source_snapshot(work, tmp_path / "out", "windows", "x86_64", version="158.0.8127.36")


def test_pack_refuses_patched_tree(tmp_path: Path) -> None:
    work = _make_clean_work(tmp_path)
    (work / "chromium" / "src" / ".crimson-patched").write_text("2026-12-05T00:00:00Z\n", encoding="utf-8")
    with pytest.raises(RuntimeError, match="patched tree"):
        source_cache.pack_source_snapshot(work, tmp_path / "out", "linux", "x86_64", version="158.0.8127.36")


def test_pack_refuses_incomplete_tree(tmp_path: Path) -> None:
    work = _make_clean_work(tmp_path)
    (work / "depot_tools" / "python3_bin_reldir.txt").unlink()
    with pytest.raises(RuntimeError, match="python3_bin_reldir.txt"):
        source_cache.pack_source_snapshot(work, tmp_path / "out", "linux", "x86_64", version="158.0.8127.36")


def test_tar_pack_command_excludes_every_sdk_and_transient_path(tmp_path: Path) -> None:
    """Prove the tar exclude list itself blocks every SDK & transient path even if present."""
    work = _make_clean_work(tmp_path)
    excluded_samples = [
        "depot_tools/win_toolchain/vs_files/hash/vc.h",
        "depot_tools/win_toolchain/vs_files.ciopfs/hash/vc.h",
        "chromium/src/third_party/depot_tools/win_toolchain/vs_files/hash/vc.h",
        "chromium/src/third_party/depot_tools/win_toolchain/vs_files.ciopfs/hash/vc.h",
        "chromium/src/build/win_toolchain.json",
        "chromium/src/build/mac_files/xcode_binaries/Contents/version.plist",
        "chromium/src/build/mac_files/MacOSX26.5.sdk/SDKSettings.json",
        "chromium/src/out/Crimson/chrome",
        "chromium/src/.crimson-patched",
        "chromium/src/.crimson-patched-files",
        "chromium/src/.crimson-created-files",
        "macsdk/Contents/version.plist",
        "tmp/junk.tmp",
        "toolchain-enc/secret.enc",
        "top-level-secret.enc",
    ]
    for rel in excluded_samples:
        p = work / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("must-not-enter-tarball\n", encoding="utf-8")

    cmd = source_cache.build_tar_pack_command(work)
    proc = subprocess.run(cmd, capture_output=True, check=True)
    with tarfile.open(fileobj=io.BytesIO(proc.stdout), mode="r:") as tf:
        members = [m.name.replace("\\", "/").lstrip("./") for m in tf.getmembers()]

    for m in members:
        assert not source_cache.is_forbidden_tar_member(m), f"proprietary member leaked into tar: {m}"
        assert "out/Crimson" not in m
        assert ".crimson-patched" not in m
        assert not m.startswith("tmp/")

    assert "depot_tools/python3_bin_reldir.txt" in members
    assert "chromium/.gclient" in members
    assert "chromium/src/DEPS" in members
    assert "chromium/src/base/hello.cc" in members


def test_write_split_stream_splits_and_enforces_max_part_bytes(tmp_path: Path) -> None:
    payload = b"Crimson-Source-Cache-" * 500  # 10500 bytes
    prefix = source_cache.asset_prefix("158.0.8127.36", "linux", "x86_64")
    parts = source_cache.write_split_stream(io.BytesIO(payload), tmp_path, prefix, part_max_bytes=4096)

    assert len(parts) == 3
    assert [p["name"] for p in parts] == [
        f"{prefix}.tar.zst.part00",
        f"{prefix}.tar.zst.part01",
        f"{prefix}.tar.zst.part02",
    ]
    assert all(int(p["size"]) <= 4096 for p in parts)

    reassembled = b"".join((tmp_path / str(p["name"])).read_bytes() for p in parts)
    assert reassembled == payload
    for p in parts:
        raw = (tmp_path / str(p["name"])).read_bytes()
        assert hashlib.sha256(raw).hexdigest() == p["sha256"]

    with pytest.raises(ValueError, match="part_max_bytes"):
        source_cache.write_split_stream(
            io.BytesIO(b"x"), tmp_path / "bad", prefix, part_max_bytes=source_cache.MAX_PART_BYTES + 1
        )


def test_parse_sha256sums_and_metadata_validation() -> None:
    ver = "158.0.8127.36"
    prefix = source_cache.asset_prefix(ver, "macos", "arm64")
    p0 = f"{prefix}.tar.zst.part00"
    h0 = "a" * 64
    meta = {
        "schema": source_cache.SCHEMA_VERSION,
        "version": ver,
        "target": "macos",
        "arch": "arm64",
        "parts": [{"name": p0, "size": 1234, "sha256": h0}],
    }
    sums = source_cache.parse_sha256sums(f"{h0}  {p0}\n")
    assets = {p0: {"name": p0, "size": 1234, "browser_download_url": "https://example.invalid/p0"}}

    validated = source_cache.validate_snapshot_metadata(
        meta, sums, version=ver, target="macos", arch="arm64", release_assets=assets
    )
    assert validated == [{"name": p0, "size": 1234, "sha256": h0}]

    # Path traversal rejected in SHA256SUMS.
    with pytest.raises(ValueError, match="unsafe filename"):
        source_cache.parse_sha256sums(f"{h0}  ../{p0}\n")

    # Checksum mismatch rejected.
    with pytest.raises(ValueError, match="SHA256SUMS mismatch"):
        source_cache.validate_snapshot_metadata(
            meta, {p0: "b" * 64}, version=ver, target="macos", arch="arm64", release_assets=assets
        )

    # Extra entry in SHA256SUMS rejected.
    with pytest.raises(ValueError, match="unexpected entries"):
        source_cache.validate_snapshot_metadata(
            meta, {p0: h0, "extra.part01": h0}, version=ver, target="macos", arch="arm64"
        )

    # Target mismatch rejected.
    with pytest.raises(ValueError, match="metadata mismatch"):
        source_cache.validate_snapshot_metadata(meta, sums, version=ver, target="linux", arch="arm64")

    # Size mismatch against GitHub release asset rejected.
    with pytest.raises(ValueError, match="size"):
        source_cache.validate_snapshot_metadata(
            meta, sums, version=ver, target="macos", arch="arm64", release_assets={p0: {"name": p0, "size": 999}}
        )


def test_pack_verify_and_restore_end_to_end(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(source_cache, "_zstd_pack_cmd", lambda _lvl: _ZLIB_PACK)
    monkeypatch.setattr(source_cache, "_zstd_unpack_cmd", lambda: _ZLIB_UNPACK)

    work_src = _make_clean_work(tmp_path / "src_build")
    # Add incompressible data so the compressed stream reliably spans multiple parts.
    (work_src / "chromium" / "src" / "base" / "blob.bin").write_bytes(
        bytes((i * 73 + (i >> 3) * 19) & 0xFF for i in range(4096))
    )
    pack_dir = tmp_path / "packed"
    ver = "158.0.8127.36"

    # Pack with tiny split size by overriding write_split_stream part limit.
    orig_split = source_cache.write_split_stream

    def small_split(stream, out_dir, prefix, _part_max_bytes):
        return orig_split(stream, out_dir, prefix, part_max_bytes=256)

    monkeypatch.setattr(source_cache, "write_split_stream", small_split)
    meta = source_cache.pack_source_snapshot(work_src, pack_dir, "linux", "x86_64", version=ver)
    assert len(meta["parts"]) >= 2

    # Verify packed directory on disk.
    verified = source_cache.verify_local_snapshot(pack_dir, "linux", "x86_64", version=ver)
    assert verified["version"] == ver

    # Wire mock GitHub Release API backed by `pack_dir`.
    assets_list = [
        {"name": f.name, "size": f.stat().st_size, "browser_download_url": str(f)}
        for f in sorted(pack_dir.iterdir())
    ]
    monkeypatch.setattr(
        source_cache,
        "fetch_release_by_tag",
        lambda _repo, _tag, token="": {"tag_name": f"src-cache-{ver}", "assets": assets_list},
    )
    monkeypatch.setattr(
        source_cache,
        "_download_asset_text",
        lambda asset, token="": Path(str(asset["browser_download_url"])).read_text(encoding="utf-8"),
    )

    def fake_dl(asset: Dict[str, object], dest: Path, token: str = "") -> None:
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(Path(str(asset["browser_download_url"])).read_bytes())

    monkeypatch.setattr(source_cache, "_download_asset_to_file", fake_dl)

    work_dst = tmp_path / "restored"
    cache_dir = tmp_path / "dl_cache"
    ok = source_cache.restore_source_snapshot(
        work_dst,
        "linux",
        "x86_64",
        repo="Lixense/Crimson",
        version=ver,
        cache_dir=cache_dir,
        workers=2,
    )
    assert ok is True
    assert (work_dst / "depot_tools" / "python3_bin_reldir.txt").is_file()
    assert (work_dst / "chromium" / ".gclient").is_file()
    assert (work_dst / "chromium" / "src" / "base" / "hello.cc").read_text(encoding="utf-8") == (
        work_src / "chromium" / "src" / "base" / "hello.cc"
    ).read_text(encoding="utf-8")
    # Every downloaded part must have been deleted during streaming extraction to free disk space.
    assert list(cache_dir.glob("*.part*")) == []


def test_restore_falls_back_cleanly_on_missing_release_and_corrupt_chunk(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ver = "158.0.8127.36"
    work_dst = tmp_path / "restored"

    # Case 1: release does not exist yet (404).
    monkeypatch.setattr(source_cache, "fetch_release_by_tag", lambda _repo, _tag, token="": None)
    assert (
        source_cache.restore_source_snapshot(work_dst, "linux", "x86_64", repo="Lixense/Crimson", version=ver)
        is False
    )

    # Case 2: downloaded chunk has corrupt byte -> SHA-256 fails BEFORE extraction and cleans up parts.
    prefix = source_cache.asset_prefix(ver, "linux", "x86_64")
    p0 = f"{prefix}.tar.zst.part00"
    p1 = f"{prefix}.tar.zst.part01"
    good_bytes = b"good-part-bytes"
    h_good = hashlib.sha256(good_bytes).hexdigest()
    meta = {
        "schema": 1,
        "version": ver,
        "target": "linux",
        "arch": "x86_64",
        "parts": [
            {"name": p0, "size": len(good_bytes), "sha256": h_good},
            {"name": p1, "size": len(good_bytes), "sha256": h_good},
        ],
    }
    sums_text = f"{h_good}  {p0}\n{h_good}  {p1}\n"
    assets_list = [
        {"name": f"{prefix}.meta.json", "size": 10, "browser_download_url": "meta"},
        {"name": f"{prefix}.SHA256SUMS", "size": 10, "browser_download_url": "sums"},
        {"name": p0, "size": len(good_bytes), "browser_download_url": "p0"},
        {"name": p1, "size": len(good_bytes), "browser_download_url": "p1"},
    ]
    monkeypatch.setattr(
        source_cache, "fetch_release_by_tag", lambda _repo, _tag, token="": {"assets": assets_list}
    )
    monkeypatch.setattr(
        source_cache,
        "_download_asset_text",
        lambda asset, token="": json.dumps(meta) if asset["browser_download_url"] == "meta" else sums_text,
    )

    def corrupt_dl(asset: Dict[str, object], dest: Path, token: str = "") -> None:
        dest.parent.mkdir(parents=True, exist_ok=True)
        if asset["browser_download_url"] == "p1":
            dest.write_bytes(b"CORRUPT-BYTES!!")  # same length, wrong SHA-256
        else:
            dest.write_bytes(good_bytes)

    monkeypatch.setattr(source_cache, "_download_asset_to_file", corrupt_dl)
    cache_dir = tmp_path / "dl_cache"
    ok = source_cache.restore_source_snapshot(
        work_dst, "linux", "x86_64", repo="Lixense/Crimson", version=ver, cache_dir=cache_dir
    )
    assert ok is False
    assert not (work_dst / "chromium").exists()
    assert list(cache_dir.glob("*.part*")) == []


def test_windows_setup_win_toolchain_runs_vs_toolchain_hook(tmp_path: Path) -> None:
    work = _make_clean_work(tmp_path)
    src = work / "chromium" / "src"
    (src / "build").mkdir(parents=True)
    # Minimal fake vs_toolchain.py that verifies the exact env contract and writes win_toolchain.json.
    (src / "build" / "vs_toolchain.py").write_text(
        "import json, os, sys\n"
        "from pathlib import Path\n"
        "TOOLCHAIN_HASH = '3bfcb536c8'\n"
        "assert sys.argv[1:] == ['update', '--force'], sys.argv\n"
        "assert os.environ['DEPOT_TOOLS_WIN_TOOLCHAIN'] == '1'\n"
        "assert os.environ['DEPOT_TOOLS_UPDATE'] == '0'\n"
        "assert os.environ['GYP_MSVS_HASH_3bfcb536c8'] == 'deadbeef01'\n"
        "Path('build/win_toolchain.json').write_text(\n"
        "    json.dumps({'base': os.environ['DEPOT_TOOLS_WIN_TOOLCHAIN_BASE_URL']}), encoding='utf-8'\n"
        ")\n",
        encoding="utf-8",
    )
    tc_zip = tmp_path / "tc" / "deadbeef01.zip"
    tc_zip.parent.mkdir(parents=True)
    tc_zip.write_bytes(b"PK\x05\x06" + b"\x00" * 18)

    out_json = source_cache.setup_win_toolchain(work, tc_zip)
    assert out_json == src / "build" / "win_toolchain.json"
    data = json.loads(out_json.read_text(encoding="utf-8"))
    assert Path(data["base"]).resolve() == tc_zip.parent.resolve()


def test_cache_chromium_source_workflow_security_and_permissions() -> None:
    wf_path = REPO_ROOT / ".github" / "workflows" / "cache-chromium-source.yml"
    raw = wf_path.read_text(encoding="utf-8")
    doc = yaml.safe_load(raw)

    # Top-level least privilege
    assert doc["permissions"] == {}
    # Only snapshot job gets contents: write
    assert doc["jobs"]["plan"]["permissions"] == {"contents": "read"}
    assert doc["jobs"]["snapshot"]["permissions"] == {"contents": "write"}
    for job_name, job in doc["jobs"].items():
        assert job["runs-on"] == "ubuntu-24.04", f"{job_name} must use hosted ubuntu-24.04"

    # Proprietary toolchain secrets must NEVER be referenced in any job of the public source snapshot workflow
    jobs_dump = json.dumps(doc["jobs"])
    assert "TOOLCHAIN_KEY" not in jobs_dump
    assert "toolchain_key" not in jobs_dump
    assert "secrets." not in jobs_dump
    assert "CRIMSON_SKIP_WIN_TOOLCHAIN" in jobs_dump
    assert "DEPOT_TOOLS_WIN_TOOLCHAIN" in jobs_dump
    # Chromium's build/mac_toolchain.py treats any non-empty FORCE_MAC_TOOLCHAIN (even "0") as truthy.
    assert "FORCE_MAC_TOOLCHAIN" not in jobs_dump


def test_download_asset_text_strips_authorization_on_cross_origin_redirect() -> None:
    """Verify Authorization and Accept are stripped on cross-origin 302 (GitHub API -> Azure Blob)."""
    import http.server
    import threading

    seen: Dict[str, object] = {}

    class BlobHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            seen["blob_auth"] = self.headers.get("Authorization")
            seen["blob_accept"] = self.headers.get("Accept")
            if seen["blob_auth"] is not None:
                self.send_response(400)
                self.end_headers()
                self.wfile.write(b"InvalidAuthenticationInfo")
                return
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"schema": 1}')

        def log_message(self, *args: object) -> None:
            pass

    blob_server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), BlobHandler)

    class ApiHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            seen["api_auth"] = self.headers.get("Authorization")
            seen["api_accept"] = self.headers.get("Accept")
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{blob_server.server_port}/blob?sig=sas")
            self.end_headers()

        def log_message(self, *args: object) -> None:
            pass

    api_server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), ApiHandler)
    threading.Thread(target=blob_server.serve_forever, daemon=True).start()
    threading.Thread(target=api_server.serve_forever, daemon=True).start()
    try:
        body = source_cache._download_asset_text(
            {"url": f"http://127.0.0.1:{api_server.server_port}/repos/x/y/releases/assets/1"},
            token="ghs_test_secret_token",
        )
        assert body == '{"schema": 1}'
        assert seen["api_auth"] == "Bearer ghs_test_secret_token"
        assert seen["api_accept"] == "application/octet-stream"
        assert seen["blob_auth"] is None
        assert seen["blob_accept"] is None
    finally:
        api_server.shutdown()
        blob_server.shutdown()


def test_pack_and_extract_handle_large_stderr_without_deadlock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Over 128 KiB of stderr warnings from zstd/tar must not deadlock the pipeline."""
    noisy_pack = [
        sys.executable,
        "-c",
        "import sys, zlib; sys.stderr.write('W' * 150000); sys.stderr.flush(); "
        "sys.stdout.buffer.write(zlib.compress(sys.stdin.buffer.read(), 1))",
    ]
    noisy_unpack = [
        sys.executable,
        "-c",
        "import sys, zlib; sys.stderr.write('W' * 150000); sys.stderr.flush(); "
        "sys.stdout.buffer.write(zlib.decompress(sys.stdin.buffer.read()))",
    ]
    monkeypatch.setattr(source_cache, "_zstd_pack_cmd", lambda _lvl: noisy_pack)
    monkeypatch.setattr(source_cache, "_zstd_unpack_cmd", lambda: noisy_unpack)

    work_src = _make_clean_work(tmp_path / "src")
    pack_dir = tmp_path / "pack"
    meta = source_cache.pack_source_snapshot(work_src, pack_dir, "linux", "x86_64", version="158.0.8127.36")
    parts = [pack_dir / str(p["name"]) for p in meta["parts"]]

    work_dst = tmp_path / "dst"
    source_cache.extract_verified_parts(parts, work_dst, delete_parts_as_streamed=False)
    assert (work_dst / "chromium" / "src" / "DEPS").is_file()
