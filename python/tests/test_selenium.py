"""Tests for the drop-in Selenium adapter (crimson.selenium)."""

import json
import sys
import warnings

import pytest

import crimson
from crimson import CrimsonChrome, DefaultAddons, build_selenium_options, utils
from crimson.selenium import SELENIUM_EXCLUDE_SWITCHES, build_selenium_spec


@pytest.fixture(autouse=True)
def linux_host(monkeypatch):
    monkeypatch.setattr(utils, 'OS_NAME', 'lin')


class FakeChromeOptions:
    def __init__(self):
        self.binary_location = None
        self.arguments = []
        self.experimental_options = {}

    def add_argument(self, arg):
        self.arguments.append(arg)

    def add_experimental_option(self, name, value):
        self.experimental_options[name] = value


class FakeService:
    def __init__(self, **kwargs):
        self.kwargs = kwargs
        self.env = kwargs.get('env')


class FakeDriver:
    def __init__(self, *, options=None, service=None, **kwargs):
        self.options = options
        self.service = service
        self.kwargs = kwargs
        self.quit_called = False

    def quit(self):
        self.quit_called = True


def _extension(path):
    path.mkdir(parents=True)
    (path / 'manifest.json').write_text(json.dumps({'manifest_version': 3, 'name': 'ext', 'version': '1'}))
    return str(path)


def test_selenium_exports_work_without_selenium_installed():
    assert 'CrimsonChrome' in crimson.__all__
    assert 'build_selenium_options' in crimson.__all__
    assert CrimsonChrome is crimson.selenium.CrimsonChrome


def test_build_selenium_spec_wires_identity_proxy_extensions_and_headless(bundle, tmp_path):
    ext = _extension(tmp_path / 'ext')
    profile = tmp_path / 'profile'
    with warnings.catch_warnings():
        warnings.simplefilter('ignore')
        spec = build_selenium_spec(
            executable_path=bundle,
            exclude_addons=[DefaultAddons.UBO],
            os='linux',
            headless=True,
            proxy='socks5://alice:s3cr3t@127.0.0.1:1080',
            extension_paths=[ext],
            user_data_dir=profile,
        )

    assert spec.binary_location == str(bundle)
    assert '--headless=new' in spec.arguments
    assert '--proxy-server=socks5://127.0.0.1:1080' in spec.arguments
    assert f'--load-extension={ext}' in spec.arguments
    assert f'--user-data-dir={profile}' in spec.arguments
    assert not any('s3cr3t' in arg for arg in spec.arguments)
    assert spec.exclude_switches == list(SELENIUM_EXCLUDE_SWITCHES)

    cfg = utils.launch_config({'env': spec.env})
    assert cfg['proxy:socks5Credentials'] == {'127.0.0.1:1080': {'username': 'alice', 'password': 's3cr3t'}}


def test_build_selenium_options_populates_chrome_options_object(bundle, tmp_path):
    ext = _extension(tmp_path / 'ext')
    opts = FakeChromeOptions()
    configured = build_selenium_options(
        options=opts,
        executable_path=bundle,
        exclude_addons=[DefaultAddons.UBO],
        os='linux',
        headless=True,
        extension_paths=ext,
    )

    assert configured is opts
    assert opts.binary_location == str(bundle)
    assert f'--load-extension={ext}' in opts.arguments
    assert opts.experimental_options['excludeSwitches'] == ['enable-automation']
    assert opts.experimental_options['useAutomationExtension'] is False
    assert any(k.startswith('CRIMSON_CONFIG_') for k in opts.crimson_env)


def test_crimson_chrome_launches_with_service_env_and_cleans_up_virtual_display(bundle, tmp_path, monkeypatch):
    ext = _extension(tmp_path / 'ext')
    killed = []

    class FakeVD:
        fixed = False
        size = None

        def fit(self, w, h):
            pass

        def get(self):
            return ':88'

        def kill(self):
            killed.append(True)

    monkeypatch.setattr(
        'crimson.selenium.start_virtual_display',
        lambda headless, debug, kwargs: (FakeVD(), False),
    )
    opts = FakeChromeOptions()
    driver = CrimsonChrome(
        options=opts,
        service_cls=FakeService,
        webdriver_cls=FakeDriver,
        chromedriver_path='/usr/bin/chromedriver',
        executable_path=bundle,
        exclude_addons=[DefaultAddons.UBO],
        os='linux',
        extension_paths=[ext],
    )

    assert isinstance(driver, FakeDriver)
    assert driver.options is opts
    assert driver.service.kwargs['executable_path'] == '/usr/bin/chromedriver'
    assert driver.service.env == opts.crimson_env
    assert any(k.startswith('CRIMSON_CONFIG_') for k in driver.crimson_env)

    driver.quit()
    assert driver.quit_called is True
    assert killed == [True]


def test_missing_selenium_raises_clear_import_error(bundle, monkeypatch):
    monkeypatch.setitem(sys.modules, 'selenium', None)
    with pytest.raises(ImportError, match='pip install selenium'):
        build_selenium_options(executable_path=bundle, exclude_addons=[DefaultAddons.UBO], os='linux', headless=True)


def test_supplied_service_environment_cannot_reintroduce_credentials(bundle):
    original = {'GITHUB_TOKEN': 'fixture-token', 'CRIMSON_LICENSE_KEY': 'fixture-key', 'CUSTOM_FLAG': 'yes'}
    service = FakeService(env=original)
    driver = CrimsonChrome(
        service=service, webdriver_cls=FakeDriver, options=FakeChromeOptions(),
        executable_path=bundle, exclude_addons=[DefaultAddons.UBO], os='linux',
        headless=True, env={}, canvas_noise=False, i_know_what_im_doing=True,
    )
    assert 'GITHUB_TOKEN' not in service.env
    assert 'CRIMSON_LICENSE_KEY' not in service.env
    assert service.env['CUSTOM_FLAG'] == 'yes'
    assert original['CRIMSON_LICENSE_KEY'] == 'fixture-key'
    driver.quit()
