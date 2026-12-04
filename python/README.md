<div align="center">

# Crimson (`crimson` / `camouwolf`) — Python & TypeScript SDK Reference

#### Launcher and session multiplexer for the Crimson anti-detect Chromium browser.

</div>

The Python package ships both the first-class **`crimson`** namespace (`from crimson import Crimson, AsyncCrimson, NewContext, ContextPool, CrimsonChrome`) and the **`camouwolf`** namespace (`100%` backwards-compatible). On every launch it draws a coherent Chrome device identity from [fpgen](https://github.com/scrapfly/fingerprint-generator), validates cross-surface coherence, and passes the identity to the C++ browser engine via `CAMOU_CONFIG_n` environment variables (zero injected JavaScript).

## Install

```bash
pip install -U "camouwolf[geoip]"
crimson fetch        # or: camouwolf fetch
```

`crimson fetch` (alias `camouwolf fetch`) installs the browser release, the
fpgen model, the GeoIP database, and the default addon (uBlock Origin Lite,
pinned in `src/camouwolf/data/ubo.json`).

The parts that do not depend on the browser engine -- locales, GeoIP, proxy
lookup, the fpgen model pin, the virtual display -- come from
[camoucore](https://github.com/CamouBrowser/camoucore), which the Camoufox
launcher shares. The GeoIP database and the fpgen model are therefore one copy
per machine, whichever launcher fetched them.

| Requirement | Value |
|---|---|
| Python | 3.11 or newer |
| Node.js (TypeScript SDK) | 22.15 or newer |
| Playwright | below 1.63 (installed as a dependency) |

## Quickstart (`crimson`)

```python
from crimson import Crimson

with Crimson(
    os="windows",
    headless="virtual",
    proxy="socks5://user:pass@proxy.example:1080",
    geoip=True,
    humanize=True,
) as browser:
    page = browser.new_page()
    page.goto("https://example.com")
    # Per-call human_config override (or human_config=False for raw Playwright dispatch):
    page.click("button[type=submit]", human_config={"overshoot_prob": 0.15, "duration_scale": 0.9})
```

`AsyncCrimson` (`from crimson import AsyncCrimson`) is the async counterpart
with `async with`. `NewBrowser(playwright, ...)` / `AsyncNewBrowser` launch on a
Playwright instance you own, `humanize_browser(browser)` attaches humanized
input to an existing Playwright browser, and `launch_options(...)` builds raw
options for `playwright.chromium.launch()`. Legacy imports (`from camouwolf.sync_api import Camouwolf`) remain 100% supported.

### Options

| Option | What it does |
|---|---|
| `os` | `"windows"`, `"macos"`, `"linux"`, or a list. Default: what the host can pass for (its own OS; on Linux also Windows). Another pairing raises `UnsupportedOSSpoof` unless `allow_os_mismatch=True`. |
| `screen`, `window` | Constrain the drawn screen (`camouwolf.fingerprints.Screen`); fix the outer window size. |
| `fingerprint` | An fpgen Chrome fingerprint to use instead of drawing one. |
| `webgl_config` | A `(vendor, renderer)` pair fpgen has recorded from Chrome on `os`; the identity is drawn from a machine with that GPU. |
| `fingerprint_preset` | A device recorded from real Chrome, in Camoufox's preset format (user agent, cores, touch points, screen, GPU, timezone); the rest is drawn from a machine fpgen recorded with that GPU. |
| `cpu` | `{"arch": "x86" \| "arm", "manufacturer": "intel" \| "amd" \| "apple" \| "qualcomm"}`, either key optional. Narrows the drawn machine: the GPU it comes with, the OS, and `userAgentData`'s architecture; a CPU no machine has with the GPU raises `ValueError`. The drawn CPU also sets `cpu:identity`, so Skia and Opus compute as that CPU does (0048); an x86 identity on an ARM host can only be the host's arithmetic and warns. |
| `config` | Config keys set directly; they win over drawn values. An unknown key raises `UnknownProperty`. |
| `locale` | The UI and `Intl` locale (`--lang`), `navigator.languages`, and the `Accept-Language` header. One locale claims Chrome's default list for it (`de-DE` is `de-DE, de, en-US, en`); a non-persistent context serves that default for the first of a longer list, as Chrome does off the record. The identity is drawn from a machine set up in that language where fpgen records one, so its voices and fonts follow it; with `geoip`, the place's language does the same. |
| `geoip`, `proxy`, `webrtc_ip` | `proxy` accepts Playwright proxy dicts or inline URLs (`"socks5://user:pass@host:1080"`, `"http://user:pass@host:8080"`). SOCKS5 credentials go inside `CAMOU_CONFIG_n` (`proxy:socks5Credentials`, RFC 1929), never on the command line. `geoip=True` resolves the exit IP once and sets timezone, locale, geolocation, and WebRTC exit IP (`webrtc:ipv4` / `webrtc:ipv6`) with zero extra network calls; `webrtc_ip="auto"` does the same when `geoip` is omitted. |
| `headless` | `True` (Chromium headless), `False`, `"virtual"` (headed on Xvfb), `"virtual-gpu"` (headed on a headless Xorg bound to `gpu`; `require_gpu`). |
| `humanize` | `True` (myuri on every channel), `neuromotor_all()` (Sigma-Lognormal + Fitts's Law + VSync-coalesced ~6–17 ms cadence + 35–115 ms target-settle dwell + 0–1 px press micro-stabilization), or a per-channel dict. Automatically waits for target elements to be visible, enabled, and layout-stable, and accepts per-call `human_config={...}` (or `human_config=False`) on individual interactions. |
| `fonts`, `custom_fonts_only` | Extra font families to report installed; or only those. |
| `extension_paths`, `addons`, `exclude_addons` | Load unpacked Chrome extension directories (`extension_paths=["/path/to/ext"]` or a single path string) alongside `addons`; `DefaultAddons.UBO` is uBlock Origin Lite. Extensions run with `persistent_context=True`. |
| `native_gpu` | On Windows hosts (`os="windows"`), `native_gpu=True` omits `webGl:*` / `webGpu:*` spoofing keys so native hardware values pass through directly. |
| `license_key` | Passes `CRIMSON_LICENSE_KEY` into the browser environment. |
| `block_images`, `block_webrtc`, `block_webgl`, `enable_cache` | As named. `enable_cache` is on by default; `False` leaves the browser with no usable HTTP cache, which a page can see. `block_webrtc` keeps WebRTC to TCP through the proxy. Without it, a proxied launch's WebRTC looks like a machine's at the proxy's exit: UDP goes through a SOCKS5 proxy's relay and through no other proxy, and with `geoip` its address is the exit's. |
| `instant_animations`, `show_cursor` | Finish every finite animation at once (a page reads the zero duration back, so it warns); show a ripple where automation clicks, in the overlay a page cannot read. |
| `disable_coop`, `allow_addon_new_tab` | Ignore `Cross-Origin-Opener-Policy` (warns); let extensions open tabs and windows of their own, which they cannot by default. |
| `config={"certificates": [...]}`, `config={"certificatePaths": [...]}` | CA certificates (base64 DER, or PEM or DER files) trusted for this launch, for a proxy that terminates TLS. |
| `chromium_prefs` | Merged into the profile's `Preferences`; needs `persistent_context=True` and `user_data_dir`. |
| `chrome_version` | Claim another Chromium milestone than the browser's (warns). |
| `canvas_noise` | Brave's canvas farbling. Unset, it is on (with a warning) only when the identity is on another OS than this host. On the host's OS the launcher claims the host's GPU where fpgen recorded it, by starting the browser once (not for a `headless='virtual'` or `'virtual-gpu'` display, which starts after the draw), and leaves the canvas alone. `True` or `False` forces it. |
| `pin_cpu_cores` | Pin the browser to as many cores as the identity reports. |
| `args`, `env` | Extra switches and environment. |
| `executable_path` | A specific build; `CAMOUWOLF_EXECUTABLE_PATH` does the same. |
| `persistent_context`, `from_options`, `debug`, `i_know_what_im_doing` | As in Camoufox. `debug` also sends Chromium's log to stderr, and prints the config with proxy passwords masked. |

### How the identity reaches the browser

The identity is JSON in the environment variables `CAMOU_CONFIG_1..N`, never on
the command line: argv is readable in `/proc/<pid>/cmdline` and Chromium copies
much of it to its renderers. The keys and their types are in
[`src/camouwolf/data/properties.json`](src/camouwolf/data/properties.json).
Keys marked `"carriedBy": "launcher"` are not read by the browser: the launcher
turns them into `--window-size` / `--window-position` and the context's
geolocation.

`camouwolf.switches` audits the command line: automation markers
(`--enable-automation`) and switches a page can measure (`--disable-web-security`)
are dropped, and a switch that would contradict the identity (`--user-agent`,
`--lang`, `--window-size`, ...) raises, naming the option to use instead.
`camouwolf.clienthints` derives the user agent and every `Sec-CH-UA-*` value
from one identity and refuses a launch where they disagree.

### Contexts

`new_context()` and `new_page()` keep the launch's identity, and default to
`no_viewport=True` and to the host's own media features (Playwright's defaults
are emulation overrides).

`NewContext(browser, ...)` makes a context that is another machine: its pages,
workers, request headers, client hints, WebRTC addresses, GPU and fonts answer
with an identity drawn for it, so two contexts of one browser look like two
devices. It keeps the browser's OS, screen, window and core count, which one
browser process cannot vary; `os` must be the launch's. `fingerprint`,
`config`, `webgl_config`, `fonts` and `custom_fonts_only` work as at launch,
for that context, and `webrtc_ip`, `locale` and `timezone_id` are its own.
Options its pages would contradict (`user_agent`, `screen`, ...) raise
`IncoherentIdentity`, and `storage_state` with origins' localStorage raises
(the context takes its identity before its first page).

A context with its own `proxy` is placed where that proxy exits: its timezone,
locale, position and WebRTC address are the exit IP's, looked up through the
proxy (needs the `geoip` extra), and a failed lookup raises `InvalidIP`.
Without a proxy it leaves from the browser's address and keeps the launch's
place and languages.

### `ContextPool` Session Multiplexing (~10× RAM Savings)

`ContextPool` (sync and async) wraps `NewContext()` (`0034`) with bounded
concurrency (`max_size`), automatic identity rotation after `max_uses` or
`max_age_seconds`, automatic page cleanup on lease release, and clean teardown:

```python
import asyncio
from crimson import AsyncCrimson, ContextPool

async def main():
    async with AsyncCrimson(os="windows", headless="virtual", humanize=True) as browser:
        async with ContextPool(
            browser,
            max_size=10,
            max_uses=25,
            max_age_seconds=600,
        ) as pool:
            async with pool.acquire() as context:
                page = await context.new_page()
                await page.goto("https://example.com")

asyncio.run(main())
```

### Selenium (`CrimsonChrome`) & TypeScript / Puppeteer

Drop-in Selenium WebDriver in Python (`selenium` optional):

```python
from crimson import CrimsonChrome

with CrimsonChrome(
    os="windows",
    proxy="socks5://user:pass@proxy.example:1080",
    geoip=True,
    extension_paths=["/path/to/unpacked-extension"],
) as driver:
    driver.get("https://example.com")
```

TypeScript Playwright, `ContextPool`, composable helpers (`buildLaunchOptions`,
`humanizeBrowser`), and Puppeteer (`launchPuppeteer`):

```ts
import {
  ContextPool,
  buildLaunchOptions,
  humanizeBrowser,
  launchCrimson,
  launchPuppeteer,
} from "camouwolf";

const browser = await launchCrimson({
  os: "windows",
  proxy: "socks5://user:pass@proxy.example:1080",
  geoip: true,
  extensionPaths: ["/path/to/unpacked-extension"],
  humanize: true,
});

const pool = new ContextPool(browser, { maxSize: 10, maxUses: 25, maxAgeSeconds: 600 });
await pool.use(async (context) => {
  const page = await context.newPage();
  await page.goto("https://example.com");
  await page.click("#submit", { humanConfig: { settleMs: 65 } } as any);
});
await pool.close();
await browser.close();

// Or launch via Puppeteer with full CAMOU_CONFIG_n stealth + proxy auth:
const pptrBrowser = await launchPuppeteer({
  os: "windows",
  proxy: "http://user:pass@proxy.example:8080",
  geoip: true,
});
await pptrBrowser.close();
```

### Differences from Camoufox

| Camoufox | Camouwolf |
|---|---|
| `firefox_user_prefs` | Raises `NotImplementedError`; use `args`, or `chromium_prefs` with a persistent context. |
| `ff_version` | Raises `NotImplementedError`; use `chrome_version`. |
| `fingerprint_preset=True` picks a bundled Firefox preset | Raises `ValueError`: no Chrome presets are bundled. A preset dict works. |
| `cpu` | As in Camoufox, except that a Linux identity has no `arm` CPU: fpgen records no Chrome on Linux ARM. |
| `showcursor` draws the pointer | `show_cursor` shows where clicks land, not where the pointer is: Chromium's DevTools click visualization. |
| `memorysaver` | Not ported: Camoufox removed it. |
| `main_world_eval` | Accepted, nothing to enable: Playwright evaluates in the main world on Chromium, and an isolated-world `evaluate` is not available. |
| `addons` take `.xpi`-style extracted Firefox addons; uBlock Origin is bundled | Unpacked Chrome extensions; uBlock Origin Lite, installed by `camouwolf fetch`. |
| `NewContext()` draws an identity per context | The same, on the browser's OS, screen, window and core count. `preset`, `ff_version` and `chrome_version` raise `NotImplementedError`: every context runs the browser's own build. |
| SOCKS5 proxy authentication | Supported (RFC 1929), for page traffic and WebRTC's UDP relay. A per-context `proxy` takes no SOCKS5 password. |
| Xvfb screen `1x1` | The identity's screen in device pixels (screen × `devicePixelRatio`): the browser's real window renders at that ratio. `CAMOUWOLF_VIRTUAL_DISPLAY_SIZE` fixes the size instead, and the screen is then kept within it. |

## CLI

```
camouwolf fetch [version]     install the browser, fpgen model, GeoIP data, default addon
camouwolf sync                refresh the list of available releases
camouwolf set [specifier]     choose a channel or pin a build (--geoip for the GeoIP source)
camouwolf active | list | remove | version | path
camouwolf test [url]          open a browser with the Playwright inspector
camouwolf server              launch a Playwright server and print its endpoint
camouwolf gpu-setup | gpu-xorg-config [gpu]
```

A client that connects to `camouwolf server` gets Playwright's context defaults;
pass `no_viewport=True` to `new_context()` there.

## Tests

```bash
python -m pytest python/tests -q
```

## License

MIT. Derived from the Camoufox Python launcher by daijro and the Camoufox
contributors; see [LICENSE](LICENSE).
