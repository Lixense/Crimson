import json
import os
import stat
from pathlib import Path

import pytest

PYTHON_DIR = Path(__file__).resolve().parents[1]

# Tests that start another interpreter test this checkout too, whatever
# crimson is installed.
os.environ['PYTHONPATH'] = os.pathsep.join(
    filter(None, (str(PYTHON_DIR / 'src'), os.environ.get('PYTHONPATH')))
)

# The Chromium a test launch claims to be, unless the test says otherwise.
FAKE_VERSION = '152.0.7977.42'
FAKE_RELEASE = 'alpha.1'


def make_bundle(directory: Path, version: str = FAKE_VERSION, release: str = FAKE_RELEASE) -> Path:
    """A browser bundle with no browser in it: the files launch_options reads
    beside the executable. Returns the executable's path."""
    directory.mkdir(parents=True, exist_ok=True)
    (directory / 'version.json').write_text(
        json.dumps({'version': version, 'release': release, 'milestone': int(version.split('.')[0])})
    )
    binary = directory / 'crimson'
    binary.write_text('#!/bin/sh\nexit 0\n')
    binary.chmod(binary.stat().st_mode | stat.S_IXUSR)
    return binary


@pytest.fixture(autouse=True)
def isolated_environment(monkeypatch, tmp_path):
    """No test reaches the real desktop, the network for a browser download, or
    another test's cache: the display variables are removed, the install
    directory is a temporary one, and the host GPU is not probed."""
    for name in (
        'DISPLAY',
        'WAYLAND_DISPLAY',
        'CRIMSON_EXECUTABLE_PATH',
        'CRIMSON_GPU',
        'CRIMSON_LEASE',
        'CRIMSON_LEASE_FILE',
        'CRIMSON_LICENSE_KEY',
        'CRIMSON_LICENSE_URL',
        'CRIMSON_LICENSE_PUBKEY',
        'CRIMSON_SEAL_CONFIG',
        'CRIMSON_DOWNLOAD_URL',
        'CRIMSON_AUTO_WIDEVINE',
    ):
        monkeypatch.delenv(name, raising=False)
    from crimson import addons, utils

    monkeypatch.setattr(utils, 'INSTALL_DIR', tmp_path / 'cache')
    monkeypatch.setattr(addons, 'ADDONS_DIR', tmp_path / 'cache' / 'addons')
    monkeypatch.setattr(utils, 'warn_if_package_outdated', lambda: None)
    # The fake bundle cannot render, so its canvas is no recorded GPU's.
    monkeypatch.setattr(utils, 'host_gpu', lambda *args: None)


@pytest.fixture
def bundle(tmp_path) -> Path:
    """The executable of a fake browser bundle (see make_bundle)."""
    return make_bundle(tmp_path / 'bundle')


@pytest.fixture
def options(bundle):
    """launch_options() against the fake bundle, without the default addon
    (which is installed by `crimson fetch`, not present in a test)."""
    from crimson import DefaultAddons, launch_options

    def build(**kwargs):
        kwargs.setdefault('executable_path', bundle)
        kwargs.setdefault('exclude_addons', [DefaultAddons.UBO])
        kwargs.setdefault('headless', True)
        return launch_options(**kwargs)

    return build
