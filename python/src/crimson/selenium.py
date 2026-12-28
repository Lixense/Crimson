"""Drop-in Selenium WebDriver adapter for Crimson / Crimson.

Configures Selenium's ``webdriver.Chrome`` to launch the anti-detect Chromium
binary with the full ``CRIMSON_CONFIG_n`` identity, proxy (including native
SOCKS5 RFC 1929 auth), ``geoip``, ``extension_paths``, and cleaned switches.

``selenium`` is an optional dependency: importing this module or calling
``build_selenium_spec()`` succeeds without ``selenium`` installed.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple, Union
import warnings
import os

from .licensing import (
    browser_environment,
    discard_lease_heartbeat_plan,
    stop_lease_heartbeat,
    sync_attach_lease_heartbeat,
    take_lease_heartbeat_plan,
)
from .tunnels import (
    discard_tunnel_plan,
    stop_tunnel,
    sync_attach_tunnel,
    take_tunnel_plan,
)
from .utils import launch_command_args, launch_options, start_virtual_display

# ChromeDriver switches to exclude so Selenium never adds automation markers.
SELENIUM_EXCLUDE_SWITCHES: Tuple[str, ...] = ('enable-automation',)


def _reject_humanize(humanize: Any) -> None:
    """Fail loudly if a caller requests input humanization on Selenium."""
    if humanize is None or humanize is False:
        return
    if isinstance(humanize, Mapping):
        from .humanize import driven_channels

        try:
            if not driven_channels(humanize):
                return
        except ValueError:
            pass
    raise ValueError(
        'Input humanization is not supported by the Selenium adapter '
        '(build_selenium_options / CrimsonChrome). Use the Playwright launcher '
        '(Crimson / AsyncCrimson / NewBrowser) for humanized input instead of '
        'silently running raw unhumanized events.'
    )


def _import_selenium() -> Tuple[Any, Any, Any]:
    """Lazily import Selenium's Chrome driver, Options, and Service."""
    try:
        from selenium import webdriver
        from selenium.webdriver.chrome.options import Options as ChromeOptions
        from selenium.webdriver.chrome.service import Service as ChromeService
    except ImportError as exc:
        raise ImportError(
            'selenium is required for CrimsonChrome / default build_selenium_options(). '
            'Install it with `pip install selenium`.'
        ) from exc
    return webdriver.Chrome, ChromeOptions, ChromeService


@dataclass(frozen=True)
class SeleniumLaunchSpec:
    """Resolved Selenium launch parameters produced from ``launch_options()``."""

    binary_location: str
    arguments: List[str]
    env: Dict[str, str]
    exclude_switches: List[str]
    prefs: Optional[Dict[str, Any]]
    launch_options: Dict[str, Any]


def build_selenium_spec(
    *,
    user_data_dir: Optional[Union[str, Path]] = None,
    chromium_prefs: Optional[Dict[str, Any]] = None,
    **kwargs: Any,
) -> SeleniumLaunchSpec:
    """Build a framework-independent ``SeleniumLaunchSpec`` via ``launch_options()``.

    Works without ``selenium`` installed. All ``launch_options()`` parameters
    (``os``, ``proxy``, ``geoip``, ``webrtc_ip``, ``extension_paths``, ``addons``,
    ``locale``, ``window``, ``screen``, ``headless``, ``native_gpu``, ``args``,
    ``env``, ``config``, etc.) are forwarded cleanly.
    """
    launch_kwargs = dict(kwargs)
    _reject_humanize(launch_kwargs.get('humanize'))
    if user_data_dir is not None:
        launch_kwargs['user_data_dir'] = str(user_data_dir)
    if chromium_prefs is not None and user_data_dir is not None:
        launch_kwargs['chromium_prefs'] = chromium_prefs

    built = launch_options(**launch_kwargs)
    arguments = launch_command_args(built)

    proxy = built.get('proxy')
    if (
        isinstance(proxy, dict)
        and proxy.get('server')
        and (proxy.get('username') or proxy.get('password'))
        and not str(proxy['server']).lower().startswith('socks5')
    ):
        warnings.warn(
            'HTTP(S) proxy credentials cannot be passed via --proxy-server in Selenium/Chromium '
            'and will be dropped silently. Use a SOCKS5 proxy (which injects credentials via '
            'CRIMSON_CONFIG) or a local forwarding proxy / proxy-auth extension.',
            RuntimeWarning,
            stacklevel=2,
        )

    raw_env = built.get('env') or {}
    env: Dict[str, str] = {str(k): str(v) for k, v in raw_env.items() if v is not None}

    return SeleniumLaunchSpec(
        binary_location=str(built['executable_path']),
        arguments=arguments,
        env=env,
        exclude_switches=list(SELENIUM_EXCLUDE_SWITCHES),
        prefs=dict(chromium_prefs) if chromium_prefs is not None else None,
        launch_options=built,
    )


def build_selenium_options(
    *,
    options: Optional[Any] = None,
    **kwargs: Any,
) -> Any:
    """Build a configured Selenium ``ChromeOptions`` for Crimson / Crimson.

    Parameters:
        options: An existing ``selenium.webdriver.ChromeOptions`` (or compatible
            stub object) to populate. When omitted, a fresh ``ChromeOptions`` is
            created via Selenium.
        **kwargs: Forwarded to ``build_selenium_spec()`` / ``launch_options()``.

    Returns:
        The configured ``ChromeOptions`` object with ``.crimson_env`` and
        ``.crimson_spec`` attributes attached so callers can pass
        ``Service(env=options.crimson_env)`` when constructing their own driver.
    """
    spec = build_selenium_spec(**kwargs)
    if options is None:
        _, chrome_options_cls, _ = _import_selenium()
        chrome_options = chrome_options_cls()
    else:
        chrome_options = options

    chrome_options.binary_location = spec.binary_location
    for arg in spec.arguments:
        chrome_options.add_argument(arg)

    if hasattr(chrome_options, 'add_experimental_option'):
        chrome_options.add_experimental_option('excludeSwitches', list(spec.exclude_switches))
        chrome_options.add_experimental_option('useAutomationExtension', False)
        if spec.prefs is not None and not spec.launch_options.get('user_data_dir'):
            chrome_options.add_experimental_option('prefs', dict(spec.prefs))

    # Attach the CRIMSON_CONFIG_n environment & full spec for ChromeService(env=...).
    chrome_options.crimson_env = dict(spec.env)
    chrome_options.crimson_spec = spec
    return chrome_options


class CrimsonChrome:
    """Drop-in ``selenium.webdriver.Chrome`` launcher for Crimson / Crimson.

    Example::

        from crimson import CrimsonChrome

        with CrimsonChrome(
            os="windows",
            proxy="socks5://user:pass@host:1080",
            geoip=True,
            extension_paths=["/path/to/unpacked-extension"],
        ) as driver:
            driver.get("https://example.com")
    """

    def __new__(
        cls,
        *,
        options: Optional[Any] = None,
        service: Optional[Any] = None,
        chromedriver_path: Optional[Union[str, Path]] = None,
        service_kwargs: Optional[Dict[str, Any]] = None,
        driver_kwargs: Optional[Dict[str, Any]] = None,
        webdriver_cls: Optional[Any] = None,
        service_cls: Optional[Any] = None,
        headless: Optional[Any] = None,
        debug: Optional[bool] = None,
        **kwargs: Any,
    ) -> Any:
        _reject_humanize(kwargs.get('humanize'))
        if webdriver_cls is None or (service is None and service_cls is None) or options is None:
            default_driver, default_options, default_service = _import_selenium()
            webdriver_cls = webdriver_cls or default_driver
            service_cls = service_cls or default_service
            if options is None:
                options = default_options()

        launch_kwargs = dict(kwargs)
        virtual_display, headless_bool = start_virtual_display(headless, debug, launch_kwargs)
        heartbeat_plan = None
        tunnel_plan = None
        attached_heartbeat = False
        attached_tunnel = False
        driver: Any = None
        try:
            chrome_options = build_selenium_options(
                options=options,
                headless=headless_bool,
                debug=debug,
                **launch_kwargs,
            )
            heartbeat_plan = (
                take_lease_heartbeat_plan(chrome_options.crimson_spec.launch_options)
                if launch_kwargs.get('auto_heartbeat') is not False
                else None
            )
            tunnel_plan = take_tunnel_plan(chrome_options.crimson_spec.launch_options)
            from .widevine import maybe_ensure_widevine_for_launch

            maybe_ensure_widevine_for_launch(
                chrome_options.crimson_spec.binary_location,
                user_data_dir=chrome_options.crimson_spec.launch_options.get('user_data_dir'),
                env=chrome_options.crimson_env,
            )
            env = chrome_options.crimson_env
            if service is None:
                svc_kwargs = dict(service_kwargs or {})
                if chromedriver_path is not None:
                    svc_kwargs.setdefault('executable_path', str(chromedriver_path))
                # Selenium 4.10+ accepts env= on ChromeService.
                svc_kwargs['env'] = env
                chrome_service = service_cls(**svc_kwargs)
            else:
                chrome_service = service
                if hasattr(chrome_service, 'env') and isinstance(chrome_service.env, dict):
                    chrome_service.env = {
                        **browser_environment(chrome_service.env, inherited=chrome_service.env is os.environ),
                        **env,
                    }
                elif hasattr(chrome_service, 'env'):
                    chrome_service.env = dict(env)

            driver = webdriver_cls(
                options=chrome_options,
                service=chrome_service,
                **(driver_kwargs or {}),
            )
            driver.crimson_env = env
            driver.crimson_spec = chrome_options.crimson_spec
            if virtual_display is not None:
                original_quit = driver.quit

                def quit_with_vd(*a: Any, **kw: Any) -> Any:
                    try:
                        return original_quit(*a, **kw)
                    finally:
                        virtual_display.kill()

                driver.quit = quit_with_vd
            sync_attach_tunnel(driver, tunnel_plan, close_method='quit')
            attached_tunnel = True
            sync_attach_lease_heartbeat(driver, heartbeat_plan, close_method='quit')
            attached_heartbeat = True
            return driver
        except BaseException:
            if attached_tunnel and driver is not None:
                stop_tunnel(driver)
            else:
                discard_tunnel_plan(tunnel_plan)
            if attached_heartbeat and driver is not None:
                stop_lease_heartbeat(driver)
            else:
                discard_lease_heartbeat_plan(heartbeat_plan)
            if virtual_display is not None:
                virtual_display.kill()
            raise


CrimsonWebDriver = CrimsonChrome


__all__ = [
    'CrimsonChrome',
    'CrimsonWebDriver',
    'SELENIUM_EXCLUDE_SWITCHES',
    'SeleniumLaunchSpec',
    'build_selenium_options',
    'build_selenium_spec',
]
