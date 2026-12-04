"""Tests for ci/warm_cache.py — warm out/ reuse on GitHub Actions."""

from __future__ import annotations

import json
import os
from pathlib import Path

import yaml

from ci import warm_cache
from ci._util import REPO_ROOT


def test_dirty_paths_detects_changed_added_and_reverted() -> None:
    old = {"a.cc": "111", "b.cc": "222", "removed.cc": "333"}
    new = {"a.cc": "111", "b.cc": "999", "added.cc": "444"}
    assert warm_cache.dirty_paths_from_manifests(old, new) == {"b.cc", "removed.cc", "added.cc"}


def test_apply_warm_timestamps_touches_only_changed_files(tmp_path: Path) -> None:
    src = tmp_path / "src"
    (src / "foo").mkdir(parents=True)
    unchanged = src / "foo" / "same.cc"
    changed = src / "foo" / "edited.cc"
    unchanged.write_text("int same = 1;\n", encoding="utf-8")
    changed.write_text("int edited = 1;\n", encoding="utf-8")
    (src / ".camouwolf-patched-files").write_text("foo/same.cc\nfoo/edited.cc\n", encoding="utf-8")

    # Record initial manifest, then edit one file and reset both mtimes to 2000-01-01.
    warm_cache.write_manifest(src, "linux", "x86_64")
    changed.write_text("int edited = 2;\n", encoding="utf-8")
    old_ts = 946684800.0  # 2000-01-01T00:00:00Z
    os.utime(unchanged, (old_ts, old_ts))
    os.utime(changed, (old_ts, old_ts))

    kept = warm_cache.apply_warm_timestamps(src, "linux", "x86_64")
    assert kept is True
    assert unchanged.stat().st_mtime == old_ts
    assert changed.stat().st_mtime > old_ts


def test_apply_warm_timestamps_discards_out_on_version_mismatch(tmp_path: Path) -> None:
    src = tmp_path / "src"
    (src / "out" / "Camouwolf").mkdir(parents=True)
    (src / "out" / "Camouwolf" / "build.ninja").write_text("# ninja\n", encoding="utf-8")
    (src / ".camouwolf-patched-files").write_text("", encoding="utf-8")
    manifest = src / warm_cache.MANIFEST_REL
    manifest.write_text(
        json.dumps({"version": "100.0.0.0", "target": "linux", "arch": "x86_64", "files": {}}),
        encoding="utf-8",
    )

    kept = warm_cache.apply_warm_timestamps(src, "linux", "x86_64")
    assert kept is False
    assert not (src / "out").exists()


def test_workflows_and_build_stage_yaml_valid() -> None:
    for rel in (
        ".github/actions/build-stage/action.yml",
        ".github/workflows/build-browser.yml",
        ".github/workflows/build-custom.yml",
        ".github/workflows/tests.yml",
        ".github/workflows/release.yml",
    ):
        data = yaml.safe_load((REPO_ROOT / rel).read_text(encoding="utf-8"))
        assert isinstance(data, dict)
