"""Tests for macOS ad-hoc bundle signing, build provenance attestations, and workflow permissions."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

import yaml

from ci._util import REPO_ROOT


def test_release_crimson_sh_syntax_and_lf() -> None:
    script = REPO_ROOT / "scripts" / "release-crimson.sh"
    assert b"\r\n" not in script.read_bytes(), "scripts/release-crimson.sh must use LF line endings"
    proc = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True, check=False)
    assert proc.returncode == 0, proc.stderr


def test_release_crimson_sh_signs_slim_and_full_macos_bundles_before_zip() -> None:
    text = (REPO_ROOT / "scripts" / "release-crimson.sh").read_text(encoding="utf-8")

    # Supports native codesign on macOS and rcodesign on Linux cross-builds, with strict CI guard.
    assert "codesign --force --deep --sign -" in text
    assert 'rcodesign sign "$app"' in text
    assert 'CRIMSON_REQUIRE_MAC_SIGN:-0' in text

    # Slim bundle is signed AFTER Info.plist edits and BEFORE slim zipping.
    slim_sign = text.index('sign_macos_bundle "$CRIMSON_PKG/Crimson.app"')
    slim_zip = text.index('zip -qry "$CRIMSON_DIST/$CRIMSON_ARCHIVE"')
    assert slim_sign < slim_zip

    # Full bundle is signed AFTER fonts/fontconfig land in Contents/Resources/ and BEFORE full zipping.
    fonts_copy = text.index('cp -a "$ROOT/browser/bundle/fontconfig" "$RES/fontconfig"')
    full_sign = text.index('sign_macos_bundle "$PKG/Crimson.app"')
    full_zip = text.index('zip -qry "$DIST/$ARCHIVE"')
    assert fonts_copy < full_sign < full_zip


def test_release_crimson_sh_fail_loud_when_require_mac_sign_without_tool(tmp_path: Path) -> None:
    """Exercise sign_macos_bundle() directly under an empty PATH to verify CRIMSON_REQUIRE_MAC_SIGN=1."""
    script = (REPO_ROOT / "scripts" / "release-crimson.sh").read_text(encoding="utf-8")
    m = re.search(r"sign_macos_bundle\(\)\s*\{.*?\n\}", script, re.S)
    assert m is not None
    fn_def = m.group(0)

    # Extract function and invoke with a PATH containing only system basics (no codesign/rcodesign).
    probe = (
        f"{fn_def}\n"
        'command() { return 1; }\n'
        'CRIMSON_REQUIRE_MAC_SIGN=1 sign_macos_bundle /tmp/fake.app\n'
    )
    proc = subprocess.run(["bash", "-euo", "pipefail", "-c", probe], capture_output=True, text=True, check=False)
    assert proc.returncode == 1
    assert "CRIMSON_REQUIRE_MAC_SIGN=1" in proc.stderr


def test_build_browser_installs_pinned_rcodesign_and_attests_provenance() -> None:
    browser = yaml.safe_load((REPO_ROOT / ".github" / "workflows" / "build-browser.yml").read_text(encoding="utf-8"))
    pkg_job = browser["jobs"]["package"]

    # Least privilege: only package gets id-token: write + attestations: write.
    assert pkg_job["permissions"] == {
        "contents": "read",
        "id-token": "write",
        "attestations": "write",
    }
    for name, job in browser["jobs"].items():
        if name == "package":
            continue
        perms = job.get("permissions", {})
        assert "id-token" not in perms, f"{name} must not request id-token"
        assert "attestations" not in perms, f"{name} must not request attestations"

    steps = pkg_job["steps"]
    rcodesign_step = next(s for s in steps if s.get("name") == "Install rcodesign (macOS ad-hoc signing)")
    assert rcodesign_step["if"] == "inputs.target == 'macos'"
    assert "indygreg/apple-platform-rs/releases/download/apple-codesign/" in rcodesign_step["run"]
    assert re.search(r'expected_sha="[0-9a-f]{64}"', rcodesign_step["run"])
    assert "sha256sum -c -" in rcodesign_step["run"]

    pkg_step = next(s for s in steps if s.get("name") == "Package")
    assert "CRIMSON_REQUIRE_MAC_SIGN" in pkg_step.get("env", {})

    attest_steps = [s for s in steps if str(s.get("uses", "")).startswith("actions/attest-build-provenance@")]
    assert len(attest_steps) == 2, "full and slim zips share a basename and must be attested in separate steps"
    subject_paths = set()
    for step in attest_steps:
        assert re.fullmatch(r"actions/attest-build-provenance@[0-9a-f]{40}", step["uses"])
        assert "github.event_name != 'pull_request'" in step["if"]
        subject_paths.add(step["with"]["subject-path"].strip())
    assert subject_paths == {"browser/dist/*.zip", "browser/dist/crimson/*.zip"}


def test_caller_workflows_grant_least_privilege_attestation_permissions() -> None:
    expected = {
        "contents": "read",
        "actions": "read",
        "id-token": "write",
        "attestations": "write",
    }

    custom = yaml.safe_load((REPO_ROOT / ".github" / "workflows" / "build-custom.yml").read_text(encoding="utf-8"))
    assert custom["permissions"] == {}
    assert custom["jobs"]["build"]["permissions"] == expected

    tests_wf = yaml.safe_load((REPO_ROOT / ".github" / "workflows" / "tests.yml").read_text(encoding="utf-8"))
    assert tests_wf["permissions"] == {}
    assert tests_wf["jobs"]["build"]["permissions"] == expected
    for name, job in tests_wf["jobs"].items():
        if name != "build":
            perms = job.get("permissions", {})
            assert "id-token" not in perms and "attestations" not in perms

    release_wf = yaml.safe_load((REPO_ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8"))
    assert release_wf["permissions"] == {}
    assert release_wf["jobs"]["tests"]["permissions"] == expected
    assert release_wf["jobs"]["build-browser"]["permissions"] == expected
    assert release_wf["jobs"]["plan"]["permissions"] == {"contents": "read"}
    assert release_wf["jobs"]["build-library"]["permissions"] == {"contents": "read"}
