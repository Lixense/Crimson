"""Tests for ci/warm_cache.py — warm out/ reuse and fast_link isolation on GitHub Actions."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest
import yaml

from ci import warm_cache
from ci._util import REPO_ROOT


def test_dirty_paths_detects_changed_added_and_reverted() -> None:
    old = {"a.cc": "111", "b.cc": "222", "removed.cc": "333"}
    new = {"a.cc": "111", "b.cc": "999", "added.cc": "444"}
    assert warm_cache.dirty_paths_from_manifests(old, new) == {"b.cc", "removed.cc", "added.cc"}


def test_artifact_name_isolates_fast_link_from_official(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("CRIMSON_FAST_LINK", raising=False)
    assert warm_cache.artifact_name("linux", "x86_64") == "out-linux-x86_64"
    assert warm_cache.artifact_name("windows", "x86_64", fast_link=False) == "out-windows-x86_64"
    assert warm_cache.artifact_name("windows", "x86_64", fast_link=True) == "out-fast-windows-x86_64"
    monkeypatch.setenv("CRIMSON_FAST_LINK", "1")
    assert warm_cache.artifact_name("macos", "arm64") == "out-fast-macos-arm64"
    assert warm_cache.artifact_name("macos", "arm64", fast_link=False) == "out-macos-arm64"


def test_gn_args_sh_appends_use_thin_lto_false_only_when_fast_link() -> None:
    script = REPO_ROOT / "browser" / "scripts" / "gn-args.sh"
    base_env = {**os.environ, "CRIMSON_FAST_LINK": "0"}
    fast_env = {**os.environ, "CRIMSON_FAST_LINK": "1"}

    official = subprocess.run(
        ["bash", str(script), "linux", "x86_64"],
        cwd=REPO_ROOT,
        env=base_env,
        capture_output=True,
        text=True,
        check=True,
    )
    fast = subprocess.run(
        ["bash", str(script), "linux", "x86_64"],
        cwd=REPO_ROOT,
        env=fast_env,
        capture_output=True,
        text=True,
        check=True,
    )
    assert "use_thin_lto = false" not in official.stdout
    assert "is_cfi = false" not in official.stdout
    assert "use_thin_lto = false" in fast.stdout
    assert "is_cfi = false" in fast.stdout

    h_official = warm_cache.compute_gn_args_sha256("linux", "x86_64", fast_link=False)
    h_fast = warm_cache.compute_gn_args_sha256("linux", "x86_64", fast_link=True)
    assert len(h_official) == 64 and len(h_fast) == 64
    assert h_official != h_fast


def test_apply_warm_timestamps_touches_only_changed_files(tmp_path: Path) -> None:
    src = tmp_path / "src"
    (src / "foo").mkdir(parents=True)
    (src / "out" / "Crimson").mkdir(parents=True)
    unchanged = src / "foo" / "same.cc"
    changed = src / "foo" / "edited.cc"
    unchanged.write_text("int same = 1;\n", encoding="utf-8")
    changed.write_text("int edited = 1;\n", encoding="utf-8")
    (src / ".crimson-patched-files").write_text("foo/same.cc\nfoo/edited.cc\n", encoding="utf-8")

    # Record initial manifest, then edit one file and reset both mtimes to 2000-01-01.
    warm_cache.write_manifest(src, "linux", "x86_64", fast_link=False)
    changed.write_text("int edited = 2;\n", encoding="utf-8")
    old_ts = 946684800.0  # 2000-01-01T00:00:00Z
    os.utime(unchanged, (old_ts, old_ts))
    os.utime(changed, (old_ts, old_ts))

    kept = warm_cache.apply_warm_timestamps(src, "linux", "x86_64", fast_link=False)
    assert kept is True
    assert unchanged.stat().st_mtime == old_ts
    assert changed.stat().st_mtime > old_ts


def test_apply_warm_timestamps_discards_out_on_gn_args_mismatch(tmp_path: Path) -> None:
    src = tmp_path / "src"
    (src / "out" / "Crimson").mkdir(parents=True)
    (src / "out" / "Crimson" / "build.ninja").write_text("# ninja\n", encoding="utf-8")
    (src / ".crimson-patched-files").write_text("", encoding="utf-8")
    manifest_path = warm_cache.write_manifest(src, "linux", "x86_64", fast_link=False)

    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    data["gn_args_sha256"] = "0" * 64
    manifest_path.write_text(json.dumps(data), encoding="utf-8")

    kept = warm_cache.apply_warm_timestamps(src, "linux", "x86_64", fast_link=False)
    assert kept is False
    assert not (src / "out").exists()


def test_apply_warm_timestamps_discards_out_on_missing_gn_args_sha256(tmp_path: Path) -> None:
    src = tmp_path / "src"
    (src / "out" / "Crimson").mkdir(parents=True)
    (src / ".crimson-patched-files").write_text("", encoding="utf-8")
    manifest_path = warm_cache.write_manifest(src, "linux", "x86_64", fast_link=False)

    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    data.pop("gn_args_sha256", None)
    manifest_path.write_text(json.dumps(data), encoding="utf-8")

    kept = warm_cache.apply_warm_timestamps(src, "linux", "x86_64", fast_link=False)
    assert kept is False
    assert not (src / "out").exists()


def test_apply_warm_timestamps_discards_out_on_fast_link_mismatch(tmp_path: Path) -> None:
    src = tmp_path / "src"
    (src / "out" / "Crimson").mkdir(parents=True)
    (src / ".crimson-patched-files").write_text("", encoding="utf-8")
    warm_cache.write_manifest(src, "linux", "x86_64", fast_link=False)

    kept = warm_cache.apply_warm_timestamps(src, "linux", "x86_64", fast_link=True)
    assert kept is False
    assert not (src / "out").exists()


def test_apply_warm_timestamps_checks_windows_toolchain_hash(tmp_path: Path) -> None:
    src = tmp_path / "src"
    (src / "out" / "Crimson").mkdir(parents=True)
    (src / "build").mkdir(parents=True)
    tc_json = src / "build" / "win_toolchain.json"
    tc_json.write_text('{"path": "/tc/aaa"}\n', encoding="utf-8")
    (src / ".crimson-patched-files").write_text("", encoding="utf-8")

    warm_cache.write_manifest(src, "windows", "x86_64", fast_link=False)
    assert warm_cache.apply_warm_timestamps(src, "windows", "x86_64", fast_link=False) is True

    # Simulate VS SDK update on the Windows runner producing a different toolchain hash.
    tc_json.write_text('{"path": "/tc/bbb"}\n', encoding="utf-8")
    assert warm_cache.apply_warm_timestamps(src, "windows", "x86_64", fast_link=False) is False
    assert not (src / "out").exists()


def test_apply_warm_timestamps_checks_macos_sdk_hash(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    src = tmp_path / "src"
    (src / "out" / "Crimson").mkdir(parents=True)
    (src / ".crimson-patched-files").write_text("", encoding="utf-8")
    macsdk = tmp_path / "macsdk"
    plist = macsdk / "Contents" / "version.plist"
    plist.parent.mkdir(parents=True)
    plist.write_text("<plist><string>26.5</string></plist>\n", encoding="utf-8")
    monkeypatch.setenv("CRIMSON_MAC_SDK_DIR", str(macsdk))

    warm_cache.write_manifest(src, "macos", "arm64", fast_link=False)
    assert warm_cache.apply_warm_timestamps(src, "macos", "arm64", fast_link=False) is True

    # Simulate Xcode upgrade on the macOS runner producing a different version.plist.
    plist.write_text("<plist><string>27.0</string></plist>\n", encoding="utf-8")
    assert warm_cache.apply_warm_timestamps(src, "macos", "arm64", fast_link=False) is False
    assert not (src / "out").exists()


def test_apply_warm_timestamps_discards_out_on_version_mismatch(tmp_path: Path) -> None:
    src = tmp_path / "src"
    (src / "out" / "Crimson").mkdir(parents=True)
    (src / "out" / "Crimson" / "build.ninja").write_text("# ninja\n", encoding="utf-8")
    (src / ".crimson-patched-files").write_text("", encoding="utf-8")
    manifest = src / warm_cache.MANIFEST_REL
    manifest.write_text(
        json.dumps({"version": "100.0.0.0", "target": "linux", "arch": "x86_64", "files": {}}),
        encoding="utf-8",
    )

    kept = warm_cache.apply_warm_timestamps(src, "linux", "x86_64")
    assert kept is False
    assert not (src / "out").exists()


def test_apply_warm_timestamps_discards_unfinished_marker(tmp_path: Path) -> None:
    src = tmp_path / "src"
    (src / "out" / "Crimson").mkdir(parents=True)
    (src / "out" / "Crimson" / ".crimson-unfinished").write_text("", encoding="utf-8")
    (src / ".crimson-patched-files").write_text("", encoding="utf-8")
    warm_cache.write_manifest(src, "linux", "x86_64")

    kept = warm_cache.apply_warm_timestamps(src, "linux", "x86_64")
    assert kept is False
    assert not (src / "out").exists()


def test_apply_warm_timestamps_discards_missing_crimson_out_dir(tmp_path: Path) -> None:
    src = tmp_path / "src"
    (src / "out" / "Legacy").mkdir(parents=True)
    (src / ".crimson-patched-files").write_text("", encoding="utf-8")
    warm_cache.write_manifest(src, "linux", "x86_64")

    kept = warm_cache.apply_warm_timestamps(src, "linux", "x86_64")
    assert kept is False
    assert not (src / "out").exists()


def test_select_warm_artifact_skips_unfinished_1day_artifacts() -> None:
    artifacts = [
        {
            "id": 100,
            "expired": False,
            "size_in_bytes": 1_259_000_000,
            "created_at": "2026-12-05T02:00:00Z",
            "expires_at": "2026-12-06T02:00:00Z",
            "workflow_run": {"id": 999, "head_sha": "aaa"},
        },
        {
            "id": 200,
            "expired": False,
            "size_in_bytes": 2_437_000_000,
            "created_at": "2026-12-04T20:00:00Z",
            "expires_at": "2027-01-03T20:00:00Z",
            "workflow_run": {"id": 888, "head_sha": "bbb"},
        },
    ]
    chosen = warm_cache.select_warm_artifact(artifacts, exclude_run_id="777")
    assert chosen is not None
    assert chosen["id"] == 200


def test_select_warm_artifact_picks_newest_finished_even_when_unsorted() -> None:
    artifacts = [
        {
            "id": 201,
            "expired": False,
            "size_in_bytes": 2_000_000_000,
            "created_at": "2026-12-03T10:00:00Z",
            "expires_at": "2026-12-10T10:00:00Z",
            "workflow_run": {"id": 111, "head_sha": "old"},
        },
        {
            "id": 202,
            "expired": False,
            "size_in_bytes": 2_100_000_000,
            "created_at": "2026-12-05T10:00:00Z",
            "expires_at": "2026-12-12T10:00:00Z",
            "workflow_run": {"id": 222, "head_sha": "new"},
        },
    ]
    chosen = warm_cache.select_warm_artifact(artifacts)
    assert chosen is not None
    assert chosen["id"] == 202


def test_select_warm_artifact_returns_none_when_only_unfinished_exist() -> None:
    artifacts = [
        {
            "id": 100,
            "expired": False,
            "size_in_bytes": 1_259_000_000,
            "created_at": "2026-12-05T02:00:00Z",
            "expires_at": "2026-12-06T02:00:00Z",
            "workflow_run": {"id": 999, "head_sha": "aaa"},
        }
    ]
    assert warm_cache.select_warm_artifact(artifacts) is None


def test_workflows_and_build_stage_yaml_valid() -> None:
    for rel in (
        ".github/actions/build-stage/action.yml",
        ".github/workflows/build-browser.yml",
        ".github/workflows/build-custom.yml",
        ".github/workflows/cache-chromium-source.yml",
        ".github/workflows/tests.yml",
        ".github/workflows/release.yml",
    ):
        data = yaml.safe_load((REPO_ROOT / rel).read_text(encoding="utf-8"))
        assert isinstance(data, dict)

    action = yaml.safe_load((REPO_ROOT / ".github/actions/build-stage/action.yml").read_text(encoding="utf-8"))
    upload_out = next(
        s for s in action["runs"]["steps"] if s.get("name") == "Hand out/ to the next job"
    )
    assert upload_out["with"]["retention-days"] == "${{ steps.build.outputs.finished == 'true' && 30 || 1 }}"

    custom = yaml.safe_load((REPO_ROOT / ".github/workflows/build-custom.yml").read_text(encoding="utf-8"))
    assert custom[True]["workflow_dispatch"]["inputs"]["fast_link"]["default"] is False
    assert custom["jobs"]["build"]["with"]["fast_link"] == "${{ inputs.fast_link }}"

    browser = yaml.safe_load((REPO_ROOT / ".github/workflows/build-browser.yml").read_text(encoding="utf-8"))
    assert browser[True]["workflow_call"]["inputs"]["fast_link"]["default"] is False
    for i in range(1, 17):
        stage_with = browser["jobs"][f"stage-{i}"]["steps"][1]["with"]
        assert "fast-link" in stage_with
        assert "github-token" in stage_with
    pkg_dl = next(
        s for s in browser["jobs"]["package"]["steps"] if str(s.get("uses", "")).startswith("actions/download-artifact")
    )
    assert "out-fast-" in pkg_dl["with"]["name"]

    # Official tests and release workflows must keep default fast_link=false (ThinLTO).
    tests_wf = yaml.safe_load((REPO_ROOT / ".github/workflows/tests.yml").read_text(encoding="utf-8"))
    release_wf = yaml.safe_load((REPO_ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8"))
    assert "fast_link" not in tests_wf["jobs"]["build"].get("with", {})
    assert "fast_link" not in release_wf["jobs"]["build-browser"].get("with", {})

    # Multi-threaded zstd pack/unpack and short-circuiting of finished stages.
    pack_step = next(s for s in action["runs"]["steps"] if s.get("name") == "Pack out/")
    unpack_step = next(s for s in action["runs"]["steps"] if s.get("name") == "Line up the timestamps")
    assert "zstd -1 -T0" in pack_step["run"]
    assert "zstd -dc -T0" in unpack_step["run"]
    for i in range(2, 17):
        cond = str(browser["jobs"][f"stage-{i}"]["if"])
        assert f"needs.stage-{i - 1}.outputs.finished != 'true'" in cond
    pkg = browser["jobs"]["package"]
    assert pkg["needs"] == [f"stage-{i}" for i in range(1, 17)]
    assert "needs.stage-1.outputs.finished == 'true'" in str(pkg["if"])
    pkg_restore = next(s for s in pkg["steps"] if s.get("name") == "Restore out/")
    assert "zstd -dc -T0" in pkg_restore["run"]
