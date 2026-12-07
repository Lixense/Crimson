"""Tests for post-extract macOS quarantine and Windows MOTW cleanup."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from unittest import mock

from crimson.pkgman import clear_quarantine_and_motw


def test_clear_quarantine_runs_xattr_on_darwin(tmp_path: Path) -> None:
    with mock.patch("crimson.pkgman.subprocess.run") as mock_run:
        clear_quarantine_and_motw(tmp_path, platform_name="darwin")
        mock_run.assert_called_once_with(
            ["xattr", "-dr", "com.apple.quarantine", str(tmp_path)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )


def test_clear_quarantine_ignores_missing_xattr_on_darwin(tmp_path: Path) -> None:
    with mock.patch("crimson.pkgman.subprocess.run", side_effect=FileNotFoundError):
        clear_quarantine_and_motw(tmp_path, platform_name="darwin")


def test_clear_motw_unlinks_zone_identifier_for_exe_and_dll_on_win32(tmp_path: Path) -> None:
    sub = tmp_path / "nested"
    sub.mkdir()
    exe = tmp_path / "crimson.exe"
    dll = sub / "CHROME.DLL"
    pak = tmp_path / "resources.pak"
    exe.write_bytes(b"MZ")
    dll.write_bytes(b"MZ")
    pak.write_bytes(b"pak")

    seen: list[str] = []

    def fake_unlink(target: str) -> None:
        seen.append(target)
        raise FileNotFoundError(target)

    with mock.patch("crimson.pkgman.os.unlink", side_effect=fake_unlink):
        clear_quarantine_and_motw(tmp_path, platform_name="win32")

    assert sorted(seen) == sorted([f"{exe}:Zone.Identifier", f"{dll}:Zone.Identifier"])

    if sys.platform == "win32":
        ads = f"{exe}:Zone.Identifier"
        with open(ads, "w", encoding="utf-8") as fh:
            fh.write("[ZoneTransfer]\r\nZoneId=3\r\n")
        assert os.path.exists(ads)
        clear_quarantine_and_motw(tmp_path)
        assert not os.path.exists(ads)
        assert exe.is_file()


def test_clear_quarantine_and_motw_noop_on_linux_and_missing_dir(tmp_path: Path) -> None:
    (tmp_path / "crimson.exe").write_bytes(b"MZ")
    with (
        mock.patch("crimson.pkgman.subprocess.run") as mock_run,
        mock.patch("crimson.pkgman.os.unlink") as mock_unlink,
    ):
        clear_quarantine_and_motw(tmp_path, platform_name="linux")
        clear_quarantine_and_motw(tmp_path / "missing", platform_name="darwin")
        mock_run.assert_not_called()
        mock_unlink.assert_not_called()
