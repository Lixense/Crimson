"""Unit tests for crimson.bandwidth_saver."""

from __future__ import annotations

import asyncio
import inspect
from pathlib import Path
import struct
import tempfile
from typing import Any, Callable, Dict, List, Optional, Tuple
import zlib

import pytest

import crimson
import crimsonbrowser
from crimson import (
    DEFAULT_ALLOW_DOMAINS,
    DEFAULT_CHALLENGE_PATH_PREFIXES,
    DEFAULT_SECURITY_ALLOWLIST,
    DEFAULT_TRACKER_DOMAINS,
    TRANSPARENT_PNG_1X1,
    AsyncBandwidthSaver,
    BandwidthSaver,
    BandwidthStats,
    async_attach_bandwidth_saver,
    attach_bandwidth_saver,
)
from crimson.bandwidth_saver import ESTIMATED_SAVED_BYTES


# ---------------------------------------------------------------------------
# Lightweight sync & async Playwright Page/Route mocks
# ---------------------------------------------------------------------------


class _MockFrame:
    def __init__(self, url: str) -> None:
        self.url = url


class _MockRequest:
    def __init__(
        self,
        url: str,
        resource_type: str = 'other',
        *,
        method: str = 'GET',
        headers: Optional[Dict[str, str]] = None,
        page_url: Optional[str] = 'https://shop.example.com/product/1',
    ) -> None:
        self.url = url
        self.resource_type = resource_type
        self.method = method
        self.headers = dict(headers or {})
        self.frame = _MockFrame(page_url) if page_url is not None else None


class _MockResponse:
    def __init__(
        self,
        *,
        status: int = 200,
        headers: Optional[Dict[str, str]] = None,
        body: bytes = b'',
        request: Optional[_MockRequest] = None,
        url: Optional[str] = None,
    ) -> None:
        self.status = status
        self.headers = dict(headers or {})
        self._body = body
        self.request = request
        self.url = url if url is not None else (request.url if request is not None else None)

    def body(self) -> bytes:
        return self._body


class _MockAsyncResponse:
    def __init__(
        self,
        *,
        status: int = 200,
        headers: Optional[Dict[str, str]] = None,
        body: bytes = b'',
        request: Optional[_MockRequest] = None,
        url: Optional[str] = None,
    ) -> None:
        self.status = status
        self.headers = dict(headers or {})
        self._body = body
        self.request = request
        self.url = url if url is not None else (request.url if request is not None else None)

    async def body(self) -> bytes:
        return self._body


class _MockSyncRoute:
    def __init__(
        self,
        request: _MockRequest,
        *,
        upstream: Optional[_MockResponse] = None,
        raise_on_continue: Optional[Exception] = None,
    ) -> None:
        self.request = request
        self._upstream = upstream
        self._raise_on_continue = raise_on_continue
        self.continued = False
        self.fulfilled: Optional[Dict[str, Any]] = None
        self.aborted = False
        self.fetch_calls = 0

    def continue_(self) -> None:
        if self._raise_on_continue is not None:
            raise self._raise_on_continue
        self.continued = True

    def fulfill(self, **kwargs: Any) -> None:
        self.fulfilled = kwargs

    def abort(self, *args: Any, **kwargs: Any) -> None:
        self.aborted = True

    def fetch(self) -> _MockResponse:
        self.fetch_calls += 1
        raise AssertionError('route.fetch() must NEVER be called on cache miss (Node TLS leak)')


class _MockAsyncRoute:
    def __init__(
        self,
        request: _MockRequest,
        *,
        upstream: Optional[_MockAsyncResponse] = None,
        raise_on_continue: Optional[Exception] = None,
    ) -> None:
        self.request = request
        self._upstream = upstream
        self._raise_on_continue = raise_on_continue
        self.continued = False
        self.fulfilled: Optional[Dict[str, Any]] = None
        self.aborted = False
        self.fetch_calls = 0

    async def continue_(self) -> None:
        if self._raise_on_continue is not None:
            raise self._raise_on_continue
        self.continued = True

    async def fulfill(self, **kwargs: Any) -> None:
        self.fulfilled = kwargs

    async def abort(self, *args: Any, **kwargs: Any) -> None:
        self.aborted = True

    async def fetch(self) -> _MockAsyncResponse:
        self.fetch_calls += 1
        raise AssertionError('route.fetch() must NEVER be called on cache miss (Node TLS leak)')


class _MockSyncTarget:
    def __init__(self) -> None:
        self.routes: List[Tuple[str, Callable[[Any], None]]] = []
        self.listeners: Dict[str, List[Callable[[Any], None]]] = {}

    def route(self, pattern: str, handler: Callable[[Any], None]) -> None:
        self.routes.append((pattern, handler))

    def unroute(self, pattern: str, handler: Callable[[Any], None]) -> None:
        self.routes = [(p, h) for p, h in self.routes if not (p == pattern and h == handler)]

    def on(self, event: str, handler: Callable[[Any], None]) -> None:
        self.listeners.setdefault(event, []).append(handler)

    def remove_listener(self, event: str, handler: Callable[[Any], None]) -> None:
        if event in self.listeners:
            self.listeners[event] = [h for h in self.listeners[event] if h != handler]

    def emit_request_failed(self, request: _MockRequest) -> None:
        for fn in list(self.listeners.get('requestfailed', [])):
            fn(request)

    def dispatch(
        self,
        route: _MockSyncRoute,
        *,
        continued_content_length: Optional[int] = None,
    ) -> None:
        assert self.routes, 'no route handler attached'
        _, handler = self.routes[-1]
        handler(route)
        if route.continued:
            resp = route._upstream
            if resp is None and continued_content_length is not None:
                resp = _MockResponse(
                    headers={'content-length': str(continued_content_length)},
                    request=route.request,
                )
            if resp is not None:
                if resp.request is None:
                    resp.request = route.request
                for fn in list(self.listeners.get('response', [])):
                    fn(resp)


class _MockAsyncTarget:
    def __init__(self) -> None:
        self.routes: List[Tuple[str, Callable[[Any], Any]]] = []
        self.listeners: Dict[str, List[Callable[[Any], Any]]] = {}

    async def route(self, pattern: str, handler: Callable[[Any], Any]) -> None:
        self.routes.append((pattern, handler))

    async def unroute(self, pattern: str, handler: Callable[[Any], Any]) -> None:
        self.routes = [(p, h) for p, h in self.routes if not (p == pattern and h == handler)]

    def on(self, event: str, handler: Callable[[Any], Any]) -> None:
        self.listeners.setdefault(event, []).append(handler)

    def remove_listener(self, event: str, handler: Callable[[Any], Any]) -> None:
        if event in self.listeners:
            self.listeners[event] = [h for h in self.listeners[event] if h != handler]

    async def emit_request_failed(self, request: _MockRequest) -> None:
        for fn in list(self.listeners.get('requestfailed', [])):
            res = fn(request)
            if inspect.isawaitable(res):
                await res

    async def dispatch(
        self,
        route: _MockAsyncRoute,
        *,
        continued_content_length: Optional[int] = None,
    ) -> None:
        assert self.routes, 'no route handler attached'
        _, handler = self.routes[-1]
        await handler(route)
        if route.continued:
            resp = route._upstream
            if resp is None and continued_content_length is not None:
                resp = _MockAsyncResponse(
                    headers={'content-length': str(continued_content_length)},
                    request=route.request,
                )
            if resp is not None:
                if resp.request is None:
                    resp.request = route.request
                for fn in list(self.listeners.get('response', [])):
                    res = fn(resp)
                    if inspect.isawaitable(res):
                        await res


# ---------------------------------------------------------------------------
# Exports, PNG integrity, and option validation
# ---------------------------------------------------------------------------


def test_public_exports() -> None:
    for name in (
        'BandwidthSaver',
        'AsyncBandwidthSaver',
        'BandwidthStats',
        'attach_bandwidth_saver',
        'async_attach_bandwidth_saver',
        'TRANSPARENT_PNG_1X1',
        'DEFAULT_ALLOW_DOMAINS',
        'DEFAULT_SECURITY_ALLOWLIST',
        'DEFAULT_CHALLENGE_PATH_PREFIXES',
        'DEFAULT_TRACKER_DOMAINS',
    ):
        assert hasattr(crimson, name)
        assert hasattr(crimsonbrowser, name)
        assert name in crimson.__all__
    assert 'cloudflare.com' not in DEFAULT_SECURITY_ALLOWLIST
    assert 'challenges.cloudflare.com' in DEFAULT_SECURITY_ALLOWLIST
    assert DEFAULT_ALLOW_DOMAINS == DEFAULT_SECURITY_ALLOWLIST


def test_transparent_png_is_valid_1x1_rgba() -> None:
    png = TRANSPARENT_PNG_1X1
    assert len(png) == 68
    assert png[:8] == b'\x89PNG\r\n\x1a\n'

    pos = 8
    chunks: Dict[bytes, bytes] = {}
    while pos < len(png):
        length = struct.unpack('>I', png[pos : pos + 4])[0]
        ctype = png[pos + 4 : pos + 8]
        data = png[pos + 8 : pos + 8 + length]
        crc = struct.unpack('>I', png[pos + 8 + length : pos + 12 + length])[0]
        assert (zlib.crc32(ctype + data) & 0xFFFFFFFF) == crc
        chunks[ctype] = data
        pos += 12 + length

    assert pos == len(png)
    assert set(chunks) == {b'IHDR', b'IDAT', b'IEND'}
    width, height, bit_depth, color_type = struct.unpack('>IIBB', chunks[b'IHDR'][:10])
    assert (width, height, bit_depth, color_type) == (1, 1, 8, 6)
    assert zlib.decompress(chunks[b'IDAT']) == b'\x00\x00\x00\x00\x00'


def test_invalid_options_raise() -> None:
    with pytest.raises(ValueError, match='mode'):
        BandwidthSaver(mode='turbo')  # type: ignore[arg-type]
    with pytest.raises(ValueError, match='max_cache_bytes'):
        BandwidthSaver(max_cache_bytes=-1)
    with pytest.raises(ValueError, match='min_cache_max_age'):
        BandwidthSaver(min_cache_max_age=-5)
    with pytest.raises(ValueError, match='cache_dir'):
        BandwidthSaver(cache_dir='   ')
    with pytest.raises(TypeError, match='route'):
        attach_bandwidth_saver(object())


# ---------------------------------------------------------------------------
# Stealth mode guarantees & security/challenge allowlist
# ---------------------------------------------------------------------------


def test_stealth_mode_never_blocks_critical_resources_on_non_tracker_domains() -> None:
    saver = BandwidthSaver()
    assert saver.mode == 'stealth'

    page = 'https://app.example.com/checkout'
    cases = [
        ('https://app.example.com/checkout', 'document'),
        ('https://cdn.example.net/styles/main.css', 'stylesheet'),
        ('https://cdn.example.net/js/app.bundle.js', 'script'),
        ('https://cdnjs.cloudflare.com/ajax/libs/lodash.js/4.17.21/lodash.min.js', 'script'),
        ('https://api.example.com/v1/cart', 'xhr'),
        ('https://api.example.com/v1/user', 'fetch'),
        ('https://fonts.gstatic.com/s/inter/v18/inter.woff2', 'font'),
        ('https://app.example.com/images/hero.jpg', 'image'),
        ('https://images.unsplash.com/photo-123.jpg', 'image'),
        ('https://app.example.com/manifest.json', 'manifest'),
        ('https://ws.example.com/live', 'websocket'),
        ('https://api.example.com/events', 'eventsource'),
    ]
    for url, rtype in cases:
        decision = saver.decide(url, rtype, page_url=page)
        assert decision.action in ('continue', 'cache_or_continue'), f'unexpected {decision} for {url} ({rtype})'

    # cdnjs.cloudflare.com is cacheable (not blanket-bypassed by cloudflare.com).
    assert (
        saver.decide(
            'https://cdnjs.cloudflare.com/ajax/libs/lodash.js/4.17.21/lodash.min.js',
            'script',
            page_url=page,
        ).action
        == 'cache_or_continue'
    )


@pytest.mark.parametrize('mode', ('stealth', 'balanced', 'aggressive'))
def test_security_challenge_and_auth_domains_always_bypass_all_modes(mode: str) -> None:
    saver = BandwidthSaver(mode=mode, block_domains=['challenges.cloudflare.com', 'stripe.com'])  # type: ignore[arg-type]
    page = 'https://target.example.com/login'

    protected = [
        ('https://challenges.cloudflare.com/turnstile/v0/api.js', 'script'),
        ('https://target.example.com/cdn-cgi/challenge-platform/h/b/orchestrate/chl_page/v1', 'script'),
        ('https://target.example.com/cdn-cgi/bm/cv/result', 'xhr'),
        ('https://target.example.com/_Incapsula_Resource?SWJIYLWA=1', 'script'),
        ('https://target.example.com/_sec/cp_challenge/verify', 'fetch'),
        ('https://www.google.com/recaptcha/api2/bframe', 'image'),
        ('https://newassets.hcaptcha.com/captcha/v1/img.png', 'image'),
        ('https://client-api.arkoselabs.com/fc/assets/tile.jpg', 'image'),
        ('https://geo.captcha-delivery.com/captcha/img.png', 'image'),
        ('https://captcha.px-cdn.net/assets/font.woff2', 'font'),
        ('https://js.stripe.com/v3/fingerprinted.js', 'script'),
        ('https://accounts.google.com/gsi/client', 'script'),
        ('https://login.microsoftonline.com/common/oauth2/authorize', 'xhr'),
        ('https://myorg.okta.com/assets/logo.png', 'image'),
    ]
    for url, rtype in protected:
        decision = saver.decide(url, rtype, page_url=page)
        assert decision.action == 'continue', f'{mode} touched protected {url}: {decision}'
        assert decision.reason == 'security_allowlist'


def test_stealth_mode_blocks_streaming_media_and_third_party_trackers_cleanly() -> None:
    saver = BandwidthSaver(mode='stealth')
    page = 'https://shop.example.com/'

    for url, rtype in (
        ('https://cdn.example.com/promo.mp4?token=abc', 'media'),
        ('https://cdn.example.com/stream/playlist.m3u8', 'other'),
        ('https://cdn.example.com/video/seg01.ts', 'media'),
        ('https://cdn.example.com/audio/podcast.mp3', 'other'),
    ):
        d = saver.decide(url, rtype, page_url=page)
        assert d.action == 'block'
        assert d.reason == 'media'
        assert d.status == 204

    # Normal JS ending in .ts is NOT treated as HLS media.
    d_script = saver.decide('https://shop.example.com/app.ts', 'script', page_url=page)
    assert d_script.action == 'cache_or_continue'

    # Third-party trackers -> clean stealth responses (never abort!)
    d_js = saver.decide('https://static.hotjar.com/c/hotjar-123.js', 'script', page_url=page)
    assert d_js.action == 'block'
    assert d_js.reason == 'tracker'
    assert d_js.status == 200
    assert d_js.content_type == 'application/javascript; charset=utf-8'
    assert d_js.body == b''

    d_css = saver.decide('https://pagead2.googlesyndication.com/ad.css', 'stylesheet', page_url=page)
    assert d_css.action == 'block'
    assert d_css.status == 200
    assert d_css.content_type == 'text/css; charset=utf-8'

    d_img = saver.decide('https://googleads.g.doubleclick.net/pagead/pixel.gif', 'image', page_url=page)
    assert d_img.action == 'stub_image'
    assert d_img.reason == 'tracker'
    assert d_img.status == 200
    assert d_img.content_type == 'image/png'
    assert d_img.body == TRANSPARENT_PNG_1X1

    d_xhr = saver.decide('https://api.mixpanel.com/track', 'xhr', page_url=page)
    assert d_xhr.action == 'block'
    assert d_xhr.status == 204

    # Same-site visit to a tracker's own site is NEVER blocked as a third-party tracker.
    d_first_party = saver.decide(
        'https://app.hotjar.com/static/main.js',
        'script',
        page_url='https://www.hotjar.com/dashboard',
    )
    assert d_first_party.action == 'cache_or_continue'

    # block_trackers=False disables default tracker blocking.
    saver_no_trackers = BandwidthSaver(mode='stealth', block_trackers=False)
    d_allowed = saver_no_trackers.decide('https://static.hotjar.com/c/hotjar.js', 'script', page_url=page)
    assert d_allowed.action == 'cache_or_continue'


# ---------------------------------------------------------------------------
# Balanced & Aggressive modes + user allow/block domains
# ---------------------------------------------------------------------------


def test_balanced_mode_stubs_third_party_images_and_keeps_first_party_real() -> None:
    saver = BandwidthSaver(mode='balanced')
    page = 'https://www.shop.co.uk/catalog'

    d_fp = saver.decide('https://static.shop.co.uk/img/logo.png', 'image', page_url=page)
    assert d_fp.action == 'continue'
    assert d_fp.reason == 'first_party_image'

    d_tp = saver.decide('https://cdn.thirdparty.io/banner.jpg', 'image', page_url=page)
    assert d_tp.action == 'stub_image'
    assert d_tp.status == 200
    assert d_tp.content_type == 'image/png'
    assert d_tp.body == TRANSPARENT_PNG_1X1

    assert saver.decide('https://fonts.gstatic.com/inter.woff2', 'font', page_url=page).action == 'cache_or_continue'
    assert saver.decide('https://cdn.thirdparty.io/app.js', 'script', page_url=page).action == 'cache_or_continue'

    saver_stub_all = BandwidthSaver(mode='balanced', allow_first_party_images=False)
    assert saver_stub_all.decide('https://static.shop.co.uk/img/logo.png', 'image', page_url=page).action == 'stub_image'


def test_aggressive_mode_stubs_images_and_blocks_third_party_fonts() -> None:
    saver = BandwidthSaver(mode='aggressive')
    page = 'https://news.example.com/article'

    assert saver.decide('https://news.example.com/hero.jpg', 'image', page_url=page).action == 'stub_image'
    assert saver.decide('https://images.cdn.net/photo.webp', 'image', page_url=page).action == 'stub_image'

    d_tp_font = saver.decide('https://fonts.gstatic.com/s/roboto.woff2', 'font', page_url=page)
    assert d_tp_font.action == 'block'
    assert d_tp_font.reason == 'aggressive_third_party_font'
    assert d_tp_font.status == 204

    d_fp_font = saver.decide('https://assets.example.com/fonts/brand.woff2', 'font', page_url=page)
    assert d_fp_font.action == 'cache_or_continue'

    assert saver.decide('https://news.example.com/article', 'document', page_url=page).action == 'continue'
    assert saver.decide('https://cdn.other.com/app.js', 'script', page_url=page).action == 'cache_or_continue'
    assert saver.decide('https://api.other.com/v1/feed', 'fetch', page_url=page).action == 'continue'


def test_user_allow_and_block_domains_and_non_http_urls() -> None:
    saver = BandwidthSaver(
        mode='aggressive',
        allow_domains=['*.trusted-cdn.com', 'https://partner.org/path'],
        block_domains=['bloat.example.com', 'trusted-cdn.com'],
    )
    page = 'https://app.example.com/'

    d_allow = saver.decide('https://img.trusted-cdn.com/hero.png', 'image', page_url=page)
    assert d_allow.action == 'continue'
    assert d_allow.reason == 'user_allowlist'

    d_allow_js = saver.decide('https://partner.org/sdk.js', 'script', page_url=page)
    assert d_allow_js.action == 'continue'
    assert d_allow_js.reason == 'user_allowlist'

    assert saver.decide('https://bloat.example.com/widget.js', 'script', page_url=page).action == 'block'
    assert saver.decide('https://bloat.example.com/', 'document', page_url=page).action == 'continue'
    assert saver.decide('https://bloat.example.com/socket', 'websocket', page_url=page).action == 'continue'

    for url in ('data:image/png;base64,AAAA', 'blob:https://app.example.com/123', 'about:blank', 'wss://app.example.com/ws'):
        d = saver.decide(url, 'image', page_url=page)
        assert d.action == 'continue'
        assert d.reason == 'non_http'


# ---------------------------------------------------------------------------
# Sync route handling, stealth response-listener cache (ZERO route.fetch!),
# CORS safety, shared disk cache, and stats ledger
# ---------------------------------------------------------------------------


def test_sync_attach_stealth_cache_never_calls_route_fetch_and_tracks_stats() -> None:
    target = _MockSyncTarget()
    saver = attach_bandwidth_saver(target, mode='balanced')
    assert isinstance(saver, BandwidthSaver)
    # Re-attaching to the same target is idempotent.
    saver.attach(target)
    assert len(target.routes) == 1

    # 1. Document -> proxied via continue_(), content-length measured via response listener.
    r_doc = _MockSyncRoute(_MockRequest('https://shop.example.com/', 'document'))
    target.dispatch(r_doc, continued_content_length=12_000)
    assert r_doc.continued is True
    assert r_doc.fetch_calls == 0
    assert r_doc.aborted is False

    # 2. Immutable JS bundle -> cache MISS uses native route.continue_() (0 route.fetch() calls!),
    #    captured in response listener, then served locally on 2nd request!
    bundle_body = b'console.log("crimson");' * 500
    bundle_url = 'https://cdn.example.net/static/app.v1.js'
    req1 = _MockRequest(bundle_url, 'script')
    r_js1 = _MockSyncRoute(
        req1,
        upstream=_MockResponse(
            status=200,
            headers={
                'Content-Type': 'application/javascript',
                'Cache-Control': 'public, max-age=31536000, immutable',
                'Content-Encoding': 'gzip',
                'Access-Control-Allow-Origin': '*',
                'Vary': 'Origin',
            },
            body=bundle_body,
            request=req1,
        ),
    )
    target.dispatch(r_js1)
    assert r_js1.continued is True
    assert r_js1.fulfilled is None
    assert r_js1.fetch_calls == 0

    # 2nd request hits local cache with sanitized headers (content-encoding stripped).
    r_js2 = _MockSyncRoute(_MockRequest(bundle_url + '#frag', 'script'))
    target.dispatch(r_js2)
    assert r_js2.continued is False
    assert r_js2.fetch_calls == 0
    assert r_js2.fulfilled is not None
    assert r_js2.fulfilled['status'] == 200
    assert r_js2.fulfilled['body'] == bundle_body
    assert 'content-encoding' not in r_js2.fulfilled['headers']
    assert r_js2.fulfilled['headers']['content-length'] == str(len(bundle_body))

    # 3. Third-party image -> stubbed with 1x1 transparent PNG (never aborted!).
    r_img = _MockSyncRoute(_MockRequest('https://imgs.cdn.io/p1.jpg', 'image'))
    target.dispatch(r_img)
    assert r_img.aborted is False
    assert r_img.fulfilled is not None
    assert r_img.fulfilled['status'] == 200
    assert r_img.fulfilled['body'] == TRANSPARENT_PNG_1X1
    assert r_img.fulfilled['headers']['content-type'] == 'image/png'

    # 4. Streaming media -> blocked cleanly with 204.
    r_media = _MockSyncRoute(_MockRequest('https://cdn.example.net/clip.mp4', 'media'))
    target.dispatch(r_media)
    assert r_media.fulfilled is not None
    assert r_media.fulfilled['status'] == 204

    stats = saver.stats()
    assert isinstance(stats, BandwidthStats)
    assert stats.total_requests == 5
    assert stats.proxied_requests == 2  # doc + js miss
    assert stats.cache_hits == 1  # js hit
    assert stats.stubbed_images == 1
    assert stats.blocked_requests == 1
    assert stats.cache_entries == 1
    assert stats.total_requests == (
        stats.proxied_requests + stats.blocked_requests + stats.stubbed_images + stats.cache_hits
    )
    assert stats.proxied_bytes == 12_000 + len(bundle_body)
    expected_saved = (
        len(bundle_body)
        + (ESTIMATED_SAVED_BYTES['image'] - len(TRANSPARENT_PNG_1X1))
        + ESTIMATED_SAVED_BYTES['media']
    )
    assert stats.saved_bytes == expected_saved
    assert 0.0 < stats.estimated_savings_pct < 100.0
    assert stats.by_resource_type['script'].cache_hits == 1
    assert stats.by_resource_type['script'].proxied == 1
    assert stats.by_resource_type['image'].stubbed == 1
    assert stats.by_resource_type['media'].blocked == 1
    assert stats.to_dict()['total_requests'] == 5

    # reset_stats zeroes counters but keeps cached assets intact.
    saver.reset_stats()
    reset = saver.stats()
    assert reset.total_requests == 0
    assert reset.cache_entries == 1

    saver.clear_cache()
    assert saver.stats().cache_entries == 0

    saver.detach()
    assert target.routes == []
    assert target.listeners.get('response', []) == []
    assert target.listeners.get('requestfailed', []) == []


def test_static_cache_respects_cache_control_cors_redirects_and_lru() -> None:
    target = _MockSyncTarget()
    saver = attach_bandwidth_saver(target, mode='stealth', max_cache_bytes=200)

    # All of these MUST pass untouched via route.continue_() and NEVER be cached.
    uncacheable = [
        ('https://cdn.example.net/a.js', {'Cache-Control': 'public, max-age=86400', 'Set-Cookie': 'sid=1'}, {}, None),
        ('https://cdn.example.net/b.js', {'Cache-Control': 'private, max-age=86400'}, {}, None),
        ('https://cdn.example.net/c.js', {'Cache-Control': 'no-store, max-age=86400'}, {}, None),
        ('https://cdn.example.net/c2.js', {'Cache-Control': 'no-cache="Set-Cookie", max-age=86400'}, {}, None),
        ('https://cdn.example.net/c3.js', {'Cache-Control': 'public, immutable, max-age=0'}, {}, None),
        ('https://cdn.example.net/d.js', {'Cache-Control': 'public, max-age=60'}, {}, None),
        ('https://cdn.example.net/e.js', {'Cache-Control': 'public, max-age=86400', 'Vary': 'Cookie'}, {}, None),
        ('https://cdn.example.net/f.js', {'Cache-Control': 'public, max-age=86400', 'Vary': '*'}, {}, None),
        # Origin-scoped CORS responses MUST NOT be cached across origins!
        (
            'https://cdn.example.net/cors1.js',
            {'Cache-Control': 'public, max-age=86400', 'Access-Control-Allow-Origin': 'https://shop.example.com'},
            {},
            None,
        ),
        (
            'https://cdn.example.net/cors2.js',
            {'Cache-Control': 'public, max-age=86400', 'Vary': 'Origin'},
            {},
            None,
        ),
        # Redirected response URL != request URL MUST NOT be cached!
        (
            'https://cdn.example.net/old.js',
            {'Cache-Control': 'public, max-age=86400, immutable'},
            {},
            'https://cdn.example.net/new-version.js',
        ),
        ('https://cdn.example.net/g.js', {'Cache-Control': 'public, max-age=86400'}, {'Authorization': 'Bearer tok'}, None),
    ]
    for url, resp_headers, req_headers, resp_url in uncacheable:
        req = _MockRequest(url, 'script', headers=req_headers)
        route = _MockSyncRoute(
            req,
            upstream=_MockResponse(
                status=200,
                headers=resp_headers,
                body=b'x' * 50,
                request=req,
                url=resp_url or url,
            ),
        )
        target.dispatch(route)
        assert route.continued is True
        assert route.fulfilled is None
        assert route.fetch_calls == 0
    assert saver.stats().cache_entries == 0

    # requestfailed cleans up pending tracking cleanly.
    failed_req = _MockRequest('https://cdn.example.net/flaky.js', 'script')
    r_fail = _MockSyncRoute(failed_req)
    target.dispatch(r_fail)
    assert id(failed_req) in saver._pending_cache_ids
    target.emit_request_failed(failed_req)
    assert id(failed_req) not in saver._pending_cache_ids
    assert id(failed_req) not in saver._proxied_continue_ids

    # Closed-target errors in route.continue_() are suppressed cleanly.
    r_closed = _MockSyncRoute(
        _MockRequest('https://cdn.example.net/late.js', 'script'),
        raise_on_continue=RuntimeError('Target page, context or browser has been closed'),
    )
    target.dispatch(r_closed)

    # LRU eviction under max_cache_bytes=200: 3 x 90B entries keep only the 2 most recent.
    for name in ('one.js', 'two.js', 'three.js'):
        req = _MockRequest(f'https://cdn.example.net/{name}', 'script')
        route = _MockSyncRoute(
            req,
            upstream=_MockResponse(
                status=200,
                headers={'Cache-Control': 'public, immutable'},
                body=name.encode('ascii').ljust(90, b'x'),
                request=req,
            ),
        )
        target.dispatch(route)
        assert route.continued is True
        assert route.fetch_calls == 0
    assert saver.stats().cache_entries == 2

    # three.js is hot in cache.
    r_hit = _MockSyncRoute(_MockRequest('https://cdn.example.net/three.js', 'script'))
    target.dispatch(r_hit)
    assert r_hit.continued is False
    assert r_hit.fetch_calls == 0
    assert r_hit.fulfilled is not None
    assert saver.stats().cache_hits == 1


def test_shared_disk_cache_across_workers_and_tmpdir_flag(tmp_path: Path) -> None:
    cache_dir = tmp_path / 'shared-cache'
    url = 'https://cdn.example.net/vendor/react.min.js'
    payload = b'/* react bundle */' * 200

    # Worker 1 populates disk cache via native route.continue_() + response listener.
    t1 = _MockSyncTarget()
    w1 = attach_bandwidth_saver(t1, mode='stealth', cache_dir=cache_dir)
    req1 = _MockRequest(url, 'script')
    r1 = _MockSyncRoute(
        req1,
        upstream=_MockResponse(
            status=200,
            headers={'Content-Type': 'application/javascript', 'Cache-Control': 'public, max-age=86400'},
            body=payload,
            request=req1,
        ),
    )
    t1.dispatch(r1)
    assert r1.continued is True
    assert r1.fetch_calls == 0
    assert list(cache_dir.glob('*.meta.json'))
    assert list(cache_dir.glob('*.bin'))

    # Worker 2 (fresh instance, empty memory) serves directly from shared disk cache!
    t2 = _MockSyncTarget()
    w2 = attach_bandwidth_saver(t2, mode='stealth', cache_dir=cache_dir)
    r2 = _MockSyncRoute(_MockRequest(url, 'script'))
    t2.dispatch(r2)
    assert r2.continued is False
    assert r2.fetch_calls == 0
    assert r2.fulfilled is not None
    assert r2.fulfilled['body'] == payload
    assert w2.stats().cache_hits == 1
    assert w2.stats().saved_bytes == len(payload)

    # clear_cache removes disk files too.
    w2.clear_cache()
    assert list(cache_dir.glob('*.meta.json')) == []
    assert list(cache_dir.glob('*.bin')) == []

    expected_tmp = Path(tempfile.gettempdir()) / 'crimson-bandwidth-cache'
    assert BandwidthSaver(disk_cache=True).cache_dir == expected_tmp
    assert BandwidthSaver(cache_dir=True).cache_dir == expected_tmp
    assert BandwidthSaver(cache_dir=False).cache_dir is None
    w1.detach()
    w2.detach()


# ---------------------------------------------------------------------------
# Async auto-detection & AsyncBandwidthSaver
# ---------------------------------------------------------------------------


def test_async_attach_auto_detect_stealth_cache_and_explicit_helper() -> None:
    async def _run() -> None:
        target = _MockAsyncTarget()
        saver = await attach_bandwidth_saver(target, mode='balanced')
        assert isinstance(saver, AsyncBandwidthSaver)
        assert len(target.routes) == 1

        # Cache miss uses native route.continue_() (0 route.fetch() calls!), captured via async response listener.
        css_url = 'https://cdn.example.net/theme.css'
        css_body = b'body{margin:0}' * 100
        req1 = _MockRequest(css_url, 'stylesheet')
        r1 = _MockAsyncRoute(
            req1,
            upstream=_MockAsyncResponse(
                status=200,
                headers={'Content-Type': 'text/css', 'Cache-Control': 'public, max-age=86400, immutable'},
                body=css_body,
                request=req1,
            ),
        )
        await target.dispatch(r1)
        assert r1.continued is True
        assert r1.fetch_calls == 0

        r2 = _MockAsyncRoute(_MockRequest(css_url, 'stylesheet'))
        await target.dispatch(r2)
        assert r2.continued is False
        assert r2.fetch_calls == 0
        assert r2.fulfilled is not None
        assert r2.fulfilled['body'] == css_body

        # Stubbed third-party image.
        r_img = _MockAsyncRoute(_MockRequest('https://cdn.other.io/ad.png', 'image'))
        await target.dispatch(r_img)
        assert r_img.fulfilled is not None
        assert r_img.fulfilled['body'] == TRANSPARENT_PNG_1X1

        # Proxied document with response content-length accounting.
        r_doc = _MockAsyncRoute(_MockRequest('https://shop.example.com/', 'document'))
        await target.dispatch(r_doc, continued_content_length=8_000)
        assert r_doc.continued is True

        # Closed-target error suppressed cleanly in async mode too.
        r_closed = _MockAsyncRoute(
            _MockRequest('https://cdn.example.net/late.css', 'stylesheet'),
            raise_on_continue=RuntimeError('Route is already handled!'),
        )
        await target.dispatch(r_closed)

        stats = saver.stats()
        assert stats.total_requests == 5
        assert stats.proxied_requests == 3
        assert stats.cache_hits == 1
        assert stats.stubbed_images == 1
        assert stats.proxied_bytes == 8_000 + len(css_body)

        async with saver:
            pass
        assert target.routes == []
        assert target.listeners.get('response', []) == []
        assert target.listeners.get('requestfailed', []) == []

        # Explicit async_attach_bandwidth_saver helper.
        target2 = _MockAsyncTarget()
        saver2 = await async_attach_bandwidth_saver(target2, mode='stealth')
        assert isinstance(saver2, AsyncBandwidthSaver)
        await saver2.detach()
        assert target2.routes == []

    asyncio.run(_run())
