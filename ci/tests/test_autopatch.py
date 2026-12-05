"""Unit tests for browser/scripts/autopatch.py."""

from __future__ import annotations

import importlib.util
import json
import pathlib
import shutil
import subprocess
import sys

import pytest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
AUTOPATCH_PATH = REPO_ROOT / "browser" / "scripts" / "autopatch.py"
MKPATCH_PATH = REPO_ROOT / "browser" / "scripts" / "mkpatch.py"
DEAD_PATCHES_PATH = REPO_ROOT / "scripts" / "check-dead-patches.py"


def _load_autopatch():
    spec = importlib.util.spec_from_file_location("crimson_autopatch", AUTOPATCH_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _make_mini_repo(tmp_path: pathlib.Path, version: str = "158.0.0.1") -> pathlib.Path:
    """Create a self-contained mini Crimson repo for end-to-end autopatch tests."""
    repo = tmp_path / "repo"
    (repo / "browser" / "patches").mkdir(parents=True)
    (repo / "browser" / "scripts").mkdir(parents=True)
    (repo / "scripts").mkdir(parents=True)
    pristine = repo / "browser" / ".pristine" / version
    (pristine / "src").mkdir(parents=True)

    (repo / "browser" / "upstream.sh").write_text(
        f"version={version}\nrelease=alpha.1\nmilestone=158\nproduct=chrome\n",
        encoding="utf-8",
        newline="\n",
    )
    shutil.copy2(MKPATCH_PATH, repo / "browser" / "scripts" / "mkpatch.py")
    shutil.copy2(DEAD_PATCHES_PATH, repo / "scripts" / "check-dead-patches.py")

    (pristine / "src" / "alpha.cc").write_text(
        "int alpha() {\n"
        "  int a = 1;\n"
        "  int b = 2;\n"
        "  int c = 3;\n"
        "  int d = 4;\n"
        "  int e = 5;\n"
        "  int f = 6;\n"
        "  int g = 7;\n"
        "  int h = 8;\n"
        "  return a + b + c + d + e + f + g + h;\n"
        "}\n",
        encoding="utf-8",
        newline="\n",
    )
    (pristine / "src" / "beta.cc").write_text(
        "int beta() {\n"
        "  return 42;\n"
        "}\n",
        encoding="utf-8",
        newline="\n",
    )
    (repo / "browser" / "patches" / "series").write_text(
        "# Mini patch series\n",
        encoding="utf-8",
        newline="\n",
    )
    (repo / "browser" / "scripts" / "patched-files.txt").write_text(
        "# Touched files\n",
        encoding="utf-8",
        newline="\n",
    )
    return repo


def _run_cli(repo: pathlib.Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(AUTOPATCH_PATH), "--repo", str(repo), *args],
        capture_output=True,
        text=True,
    )


def test_unstacked_stage_save_list_and_clean(tmp_path: pathlib.Path) -> None:
    repo = _make_mini_repo(tmp_path)

    # Stage a new patch by name.
    res = _run_cli(repo, "stage", "0001-alpha-tweak", "--no-fetch")
    assert res.returncode == 0, res.stderr

    # Stage also supports focusing explicit files with --force.
    res = _run_cli(repo, "stage", "src/alpha.cc", "--force", "--no-fetch")
    assert res.returncode == 0, res.stderr

    # Refuses to overwrite existing work tree without --force.
    refused = _run_cli(repo, "stage", "src/alpha.cc", "--no-fetch")
    assert refused.returncode == 1
    assert "already exists" in refused.stderr

    work_file = repo / "browser" / ".work" / "158.0.0.1" / "src" / "alpha.cc"
    assert work_file.is_file()
    text = work_file.read_text(encoding="utf-8")
    work_file.write_text(
        text.replace("int a = 1;", "int a = 10;  // CRIMSON"),
        encoding="utf-8",
        newline="\n",
    )

    # Save emits pure-LF patch via mkpatch.py and registers in series + patched-files.txt.
    save_res = _run_cli(
        repo,
        "save",
        "0001-alpha-tweak",
        "src/alpha.cc",
        "--comment",
        "alpha tweak",
        "--clean",
    )
    assert save_res.returncode == 0, save_res.stderr

    patch_path = repo / "browser" / "patches" / "0001-alpha-tweak.patch"
    assert patch_path.is_file()
    raw = patch_path.read_bytes()
    assert b"\r\n" not in raw
    assert b"+  int a = 10;  // CRIMSON\n" in raw
    assert not (repo / "browser" / ".work").exists()

    series_text = (repo / "browser" / "patches" / "series").read_text(encoding="utf-8")
    assert "0001-alpha-tweak.patch" in series_text
    assert b"\r\n" not in (repo / "browser" / "patches" / "series").read_bytes()

    pf_text = (repo / "browser" / "scripts" / "patched-files.txt").read_text(encoding="utf-8")
    assert "src/alpha.cc" in pf_text
    assert b"\r\n" not in (repo / "browser" / "scripts" / "patched-files.txt").read_bytes()

    # list --verify --json confirms OK status and exact touched file.
    list_res = _run_cli(repo, "list", "--verify", "--json")
    assert list_res.returncode == 0, list_res.stderr
    payload = json.loads(list_res.stdout)
    assert payload["series_count"] == 1
    assert payload["patches"] == [
        {
            "index": 1,
            "patch": "0001-alpha-tweak.patch",
            "status": "OK",
            "detail": "1 file(s)",
            "files": ["src/alpha.cc"],
        }
    ]


def test_stacked_patch_stage_and_save_applies_cleanly_in_series(tmp_path: pathlib.Path) -> None:
    repo = _make_mini_repo(tmp_path)

    # First patch modifies line 2 of src/alpha.cc.
    assert _run_cli(repo, "stage", "src/alpha.cc", "--no-fetch").returncode == 0
    work_alpha = repo / "browser" / ".work" / "158.0.0.1" / "src" / "alpha.cc"
    work_alpha.write_text(
        work_alpha.read_text(encoding="utf-8").replace("int a = 1;", "int a = 11;  // CRIMSON"),
        encoding="utf-8",
        newline="\n",
    )
    assert _run_cli(repo, "save", "0001-first", "src/alpha.cc", "--clean").returncode == 0

    # Second (stacked) patch modifies line 9 of the SAME src/alpha.cc.
    res = _run_cli(repo, "stage", "0002-second", "--no-fetch")
    assert res.returncode == 0, res.stderr
    # Staged file already includes 0001-first's edit!
    staged_text = work_alpha.read_text(encoding="utf-8")
    assert "int a = 11;  // CRIMSON" in staged_text

    work_alpha.write_text(
        staged_text.replace("int h = 8;", "int h = 88;  // CRIMSON"),
        encoding="utf-8",
        newline="\n",
    )
    save2 = _run_cli(repo, "save", "0002-second", "src/alpha.cc", "--clean")
    assert save2.returncode == 0, save2.stderr
    assert "stacked after 0001-first.patch" in save2.stdout

    patch2 = repo / "browser" / "patches" / "0002-second.patch"
    patch2_text = patch2.read_text(encoding="utf-8")
    assert b"\r\n" not in patch2.read_bytes()
    # Must contain ONLY the incremental hunk (h = 88), NOT 0001's hunk (a = 11)!
    assert "+  int h = 88;  // CRIMSON" in patch2_text
    assert "int a = 11" not in patch2_text

    # Re-staging an existing patch by 4-digit prefix with --apply-target works cleanly.
    stage_existing = _run_cli(repo, "stage", "0002", "--apply-target", "--no-fetch")
    assert stage_existing.returncode == 0, stage_existing.stderr
    assert "int h = 88;  // CRIMSON" in work_alpha.read_text(encoding="utf-8")
    assert _run_cli(repo, "clean").returncode == 0
    assert not (repo / "browser" / ".work").exists()

    # Both patches apply cleanly in order via list --verify.
    verify = _run_cli(repo, "list", "--verify", "--json")
    assert verify.returncode == 0, verify.stderr
    data = json.loads(verify.stdout)
    assert [p["status"] for p in data["patches"]] == ["OK", "OK"]

    # patched-files.txt must not duplicate src/alpha.cc.
    pf_lines = [
        line.strip()
        for line in (repo / "browser" / "scripts" / "patched-files.txt")
        .read_text(encoding="utf-8")
        .splitlines()
        if line.strip() and not line.startswith("#")
    ]
    assert pf_lines == ["src/alpha.cc"]


def test_list_detects_missing_unlisted_crlf_and_dead_patches(tmp_path: pathlib.Path) -> None:
    repo = _make_mini_repo(tmp_path)

    # Create a valid patch with CRLF line endings.
    crlf_patch = repo / "browser" / "patches" / "0001-crlf.patch"
    crlf_patch.write_bytes(
        b"diff --git a/src/beta.cc b/src/beta.cc\r\n"
        b"--- a/src/beta.cc\r\n"
        b"+++ b/src/beta.cc\r\n"
        b"@@ -1,3 +1,3 @@\r\n"
        b" int beta() {\r\n"
        b"-  return 42;\r\n"
        b"+  return 43;\r\n"
        b" }\r\n"
    )
    # Create a DEAD patch (non-matching context) and an UNLISTED patch.
    dead_patch = repo / "browser" / "patches" / "0002-dead.patch"
    dead_patch.write_text(
        "diff --git a/src/beta.cc b/src/beta.cc\n"
        "--- a/src/beta.cc\n"
        "+++ b/src/beta.cc\n"
        "@@ -1,3 +1,3 @@\n"
        " int beta() {\n"
        "-  return 999;\n"
        "+  return 1000;\n"
        " }\n",
        encoding="utf-8",
        newline="\n",
    )
    unlisted = repo / "browser" / "patches" / "0099-unlisted.patch"
    unlisted.write_text("diff --git a/src/beta.cc b/src/beta.cc\n", encoding="utf-8", newline="\n")

    (repo / "browser" / "patches" / "series").write_text(
        "0001-crlf.patch\n0002-dead.patch\n0003-missing.patch\n",
        encoding="utf-8",
        newline="\n",
    )

    res = _run_cli(repo, "list", "--verify", "--json")
    assert res.returncode == 1
    by_name = {entry["patch"]: entry["status"] for entry in json.loads(res.stdout)["patches"]}
    assert by_name["0001-crlf.patch"] == "CRLF"
    assert by_name["0002-dead.patch"] == "DEAD"
    assert by_name["0003-missing.patch"] == "MISSING"
    assert by_name["0099-unlisted.patch"] == "UNLISTED"


def test_save_rejects_unchanged_and_missing_files(tmp_path: pathlib.Path) -> None:
    repo = _make_mini_repo(tmp_path)
    assert _run_cli(repo, "stage", "src/beta.cc", "--no-fetch").returncode == 0

    unchanged = _run_cli(repo, "save", "0001-noop", "src/beta.cc")
    assert unchanged.returncode == 1

    missing = _run_cli(repo, "save", "0001-missing", "src/does_not_exist.cc")
    assert missing.returncode == 1


def test_check_reports_drift_conflicts_with_stage_hint(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    ap = _load_autopatch()
    repo = _make_mini_repo(tmp_path)
    dead_patch = repo / "browser" / "patches" / "0001-drifted.patch"
    dead_patch.write_text(
        "diff --git a/src/beta.cc b/src/beta.cc\n"
        "--- a/src/beta.cc\n"
        "+++ b/src/beta.cc\n"
        "@@ -1,3 +1,3 @@\n"
        " int beta() {\n"
        "-  return 12345;\n"
        "+  return 54321;\n"
        " }\n",
        encoding="utf-8",
        newline="\n",
    )
    (repo / "browser" / "patches" / "series").write_text(
        "0001-drifted.patch\n", encoding="utf-8", newline="\n"
    )

    # Simulate ci.run_patch_guards failing on series-applies so we test conflict reporting.
    real_run = subprocess.run

    def fake_run(cmd, *args, **kwargs):
        if isinstance(cmd, list) and "ci.run_patch_guards" in cmd:
            return subprocess.CompletedProcess(
                cmd, 1, stdout="", stderr="series-applies failed\n"
            )
        return real_run(cmd, *args, **kwargs)

    monkeypatch.setattr(ap.subprocess, "run", fake_run)
    rc = ap.main(["--repo", str(repo), "check", "--no-fetch"])
    assert rc == 1
    captured = capsys.readouterr()
    assert "Drift / rebase conflicts detected" in captured.err
    assert "0001-drifted.patch" in captured.err
    assert "autopatch.py stage 0001-drifted.patch --force" in captured.err


def test_autopatch_on_real_repo_list_passes() -> None:
    res = _run_cli(REPO_ROOT, "list", "--json")
    assert res.returncode == 0, res.stderr
    payload = json.loads(res.stdout)
    assert payload["series_count"] >= 51
    assert all(p["status"] == "OK" for p in payload["patches"])


def test_stage_and_save_inside_outer_git_repo(tmp_path: pathlib.Path) -> None:
    """Regression: git apply inside browser/.work must not climb into outer .git."""
    repo = _make_mini_repo(tmp_path)
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "add", "-A"], cwd=repo, check=True)
    subprocess.run(
        ["git", "-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "init"],
        cwd=repo,
        check=True,
    )

    assert _run_cli(repo, "stage", "src/alpha.cc", "--no-fetch").returncode == 0
    work_alpha = repo / "browser" / ".work" / "158.0.0.1" / "src" / "alpha.cc"
    work_alpha.write_text(
        work_alpha.read_text(encoding="utf-8").replace("int a = 1;", "int a = 99;  // CRIMSON"),
        encoding="utf-8",
        newline="\n",
    )
    assert _run_cli(repo, "save", "0001-outer-git", "src/alpha.cc", "--clean").returncode == 0

    # Stage a stacked patch inside the outer git repo and confirm 0001 actually applied!
    res = _run_cli(repo, "stage", "0002-stacked-in-git", "--no-fetch")
    assert res.returncode == 0, res.stderr
    assert "int a = 99;  // CRIMSON" in work_alpha.read_text(encoding="utf-8")
    assert _run_cli(repo, "clean").returncode == 0
