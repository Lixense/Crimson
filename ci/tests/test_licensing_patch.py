"""Unit and contract tests for Patch 0058 (network license runtime)."""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from ci import warm_cache

PATCH_0058 = REPO / "browser" / "patches" / "0058-network-license-runtime.patch"
SERIES = REPO / "browser" / "patches" / "series"
PATCHED_FILES = REPO / "browser" / "scripts" / "patched-files.txt"
APPLY_SH = REPO / "browser" / "scripts" / "apply-patches.sh"
GN_ARGS_SH = REPO / "browser" / "scripts" / "gn-args.sh"
LICENSE_H = REPO / "browser" / "additions" / "crimsoncfg" / "crimson_license.h"
LICENSE_CC = REPO / "browser" / "additions" / "crimsoncfg" / "crimson_license.cc"
CONFIG_H = REPO / "browser" / "additions" / "crimsoncfg" / "crimson_config.h"
CONFIG_CC = REPO / "browser" / "additions" / "crimsoncfg" / "crimson_config.cc"
PATCHES_MD = REPO / "docs" / "PATCHES.md"

_VALID_PUBKEY_A = "a" * 64
_VALID_PUBKEY_B = "0123456789abcdef" * 4


def _assert_pure_lf(path: Path) -> None:
    raw = path.read_bytes()
    assert b"\r\n" not in raw, f"{path.relative_to(REPO)} contains CRLF"


def test_patch_0058_registered_pure_lf_and_scope() -> None:
    assert PATCH_0058.is_file()
    for p in (PATCH_0058, SERIES, PATCHED_FILES, APPLY_SH, GN_ARGS_SH, LICENSE_H, LICENSE_CC):
        _assert_pure_lf(p)

    series_entries = [
        line.strip()
        for line in SERIES.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    assert "0058-network-license-runtime.patch" in series_entries

    patch_text = PATCH_0058.read_text(encoding="utf-8")
    touched = re.findall(r"^diff --git a/(\S+) b/", patch_text, re.M)
    assert touched == [
        "base/BUILD.gn",
        "chrome/app/chrome_main_delegate.cc",
        "content/browser/browser_main_loop.cc",
    ]
    assert "crimson_enable_licensing = false" in patch_text
    assert 'crimson_license_pubkey_hex = ""' in patch_text
    assert "CRIMSON_ENABLE_LICENSING=1" in patch_text
    assert "0x4352494D534F4E01ULL" in patch_text
    assert "0x4352494D534F4E02ULL" in patch_text

    patched_list = PATCHED_FILES.read_text(encoding="utf-8")
    assert "chrome/app/chrome_main_delegate.cc" in patched_list
    assert "content/browser/browser_main_loop.cc" in patched_list
    assert "### 0058" in PATCHES_MD.read_text(encoding="utf-8")


def test_crimson_config_h_untouched_for_warm_cache() -> None:
    header = CONFIG_H.read_text(encoding="utf-8")
    assert "CrimsonLicense" not in header
    assert "CRIMSON_ENABLE_LICENSING" not in header
    assert "crimson_license.h" not in header


def test_gn_args_licensing_flag() -> None:
    # Syntax check
    syn = subprocess.run(["bash", "-n", str(GN_ARGS_SH)], capture_output=True, text=True)
    assert syn.returncode == 0, syn.stderr

    # Default: licensing disabled / omitted
    base_env = {k: v for k, v in os.environ.items() if k != "CRIMSON_LICENSE_PUBKEY"}
    base_env["CRIMSON_FAST_LINK"] = "0"
    res_default = subprocess.run(
        ["bash", str(GN_ARGS_SH), "linux", "x86_64"],
        cwd=REPO,
        env=base_env,
        capture_output=True,
        text=True,
    )
    assert res_default.returncode == 0, res_default.stderr
    assert "crimson_enable_licensing" not in res_default.stdout
    assert "crimson_license_pubkey_hex" not in res_default.stdout

    # Enabled with valid 64-hex key
    env_valid = dict(base_env, CRIMSON_LICENSE_PUBKEY=_VALID_PUBKEY_B)
    res_valid = subprocess.run(
        ["bash", str(GN_ARGS_SH), "linux", "x86_64"],
        cwd=REPO,
        env=env_valid,
        capture_output=True,
        text=True,
    )
    assert res_valid.returncode == 0, res_valid.stderr
    assert "crimson_enable_licensing = true" in res_valid.stdout
    assert f'crimson_license_pubkey_hex = "{_VALID_PUBKEY_B}"' in res_valid.stdout

    # Rejects malformed / truncated keys
    for bad in ("deadbeef", "g" * 64, "a" * 63, "a" * 65, "a" * 63 + " "):
        env_bad = dict(base_env, CRIMSON_LICENSE_PUBKEY=bad)
        res_bad = subprocess.run(
            ["bash", str(GN_ARGS_SH), "linux", "x86_64"],
            cwd=REPO,
            env=env_bad,
            capture_output=True,
            text=True,
        )
        assert res_bad.returncode != 0, f"expected failure for {bad!r}"
        assert "CRIMSON_LICENSE_PUBKEY" in res_bad.stderr


def test_apply_patches_installs_crimson_license() -> None:
    syn = subprocess.run(["bash", "-n", str(APPLY_SH)], capture_output=True, text=True)
    assert syn.returncode == 0, syn.stderr
    text = APPLY_SH.read_text(encoding="utf-8")
    assert (
        'install_if_changed "$REPO/browser/additions/crimsoncfg/crimson_license.h" '
        '"$SRC/base/crimson_license.h"'
    ) in text
    assert (
        'install_if_changed "$REPO/browser/additions/crimsoncfg/crimson_license.cc" '
        '"$SRC/base/crimson_license.cc"'
    ) in text


def test_warm_cache_tracks_crimson_license_and_pubkey(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    tracked = warm_cache.tracked_chromium_paths(tmp_path, REPO)
    assert "base/crimson_license.h" in tracked
    assert "base/crimson_license.cc" in tracked

    monkeypatch.delenv("CRIMSON_LICENSE_PUBKEY", raising=False)
    h_off = warm_cache.compute_gn_args_sha256("linux", "x86_64", REPO, fast_link=False)
    m_off = warm_cache.compute_manifest(tmp_path, "linux", "x86_64", REPO, fast_link=False)
    assert len(h_off) == 64 and m_off["license_pubkey_sha256"] == ""

    # Toggling or rotating CRIMSON_LICENSE_PUBKEY must NOT change base gn_args_sha256
    # (so warm out/Crimson is preserved), while license_pubkey_sha256 tracks the key.
    monkeypatch.setenv("CRIMSON_LICENSE_PUBKEY", _VALID_PUBKEY_A)
    h_a = warm_cache.compute_gn_args_sha256("linux", "x86_64", REPO, fast_link=False)
    m_a = warm_cache.compute_manifest(tmp_path, "linux", "x86_64", REPO, fast_link=False)
    assert h_a == h_off and len(str(m_a["license_pubkey_sha256"])) == 64

    monkeypatch.setenv("CRIMSON_LICENSE_PUBKEY", _VALID_PUBKEY_B)
    h_b = warm_cache.compute_gn_args_sha256("linux", "x86_64", REPO, fast_link=False)
    m_b = warm_cache.compute_manifest(tmp_path, "linux", "x86_64", REPO, fast_link=False)
    assert h_b == h_off and m_b["license_pubkey_sha256"] != m_a["license_pubkey_sha256"]


def test_cpp_license_wire_contract_and_anti_tamper() -> None:
    cc = LICENSE_CC.read_text(encoding="utf-8")
    cfg_cc = CONFIG_CC.read_text(encoding="utf-8")

    # Split/XOR-masked compile-time key shards + integrity + cleansing
    for token in (
        "consteval",
        "kShardMasks",
        "kPubkeyShard0",
        "kPubkeyShard1",
        "kPubkeyShard2",
        "kPubkeyShard3",
        "kExpectedShardDigest",
        "VerifyIntegrity",
        "OPENSSL_cleanse",
        "ED25519_verify",
        "EVP_aead_aes_256_gcm",
        "EVP_AEAD_CTX_open",
        "Base64UrlDecodePolicy::IGNORE_PADDING",
        "crimson-seal-v1|",
        "crimson-iv-v1|",
        "CRIMSON_LEASE",
        "CRIMSON_LEASE_FILE",
        "CRIMSON_CONFIG_SEALED_",
        "TimeTicks::Now()",
        "kExitCodeLicenseError = 77",
        '_exit(kExitCodeLicenseError)',
        '#include "base/no_destructor.h"',
        '#include "base/values.h"',
    ):
        assert token in cc, f"missing {token!r} in crimson_license.cc"

    # Modern Chromium 158 APIs only
    assert "Value::Dict" not in cc
    assert "Value::List" not in cc

    # Site 3 gating in crimson_config.cc
    assert '#include "base/crimson_license.h"' in cfg_cc
    assert "0x4352494D534F4E03ULL" in cfg_cc
    assert "CrimsonLicense::UnsealConfigChunks()" in cfg_cc
    assert "CrimsonLicense::RecheckIfDue(" in cfg_cc
