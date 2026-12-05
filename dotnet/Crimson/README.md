# Crimson for .NET 8 (C#)

Minimal, zero-dependency `.NET 8` client library for launching the Crimson anti-detect Chromium engine with full `CRIMSON_CONFIG_n` serialization, native SOCKS5 RFC 1929 authentication, HTTP proxy credentials, `ExtensionPaths`, switch hygiene, and `CRIMSON_LICENSE_KEY` plumbing.

## Usage with Playwright for .NET

```csharp
using Crimson;
using Microsoft.Playwright;

var built = CrimsonLauncher.BuildLaunchOptions(new LaunchOptions
{
    ExecutablePath = "/path/to/crimson",
    LicenseKey = Environment.GetEnvironmentVariable("CRIMSON_LICENSE_KEY"),
    Os = "windows",
    Headless = false,
    ProxyUrl = "socks5://user:pass@proxy.example:1080",
    ExtensionPaths = ["/path/to/unpacked-extension"],
    Locale = ["en-US", "en"],
    Timezone = "America/New_York",
    WebRtcIp = "203.0.113.5",
    NativeGpu = OperatingSystem.IsWindows(),
});

using var playwright = await Playwright.CreateAsync();
await using var browser = await playwright.Chromium.LaunchAsync(new BrowserTypeLaunchOptions
{
    ExecutablePath = built.ExecutablePath,
    Args = built.Args,
    Env = built.Env,
    Headless = built.Headless,
    IgnoreDefaultArgs = built.IgnoreDefaultArgs,
    Proxy = built.Proxy is null ? null : new Proxy
    {
        Server = built.Proxy.Server,
        Username = built.Proxy.Username,
        Password = built.Proxy.Password,
        Bypass = built.Proxy.Bypass,
    },
});

var context = await browser.NewContextAsync(new BrowserNewContextOptions
{
    ViewportSize = ViewportSize.NoViewport,
});
var page = await context.NewPageAsync();
await page.GotoAsync("https://example.com");
```

## Features

- **`CRIMSON_CONFIG_n` chunked serialization**: Automatically chunks JSON configuration into `CRIMSON_CONFIG_1..N` environment variables (2,047-char chunks on Windows, 32,767-char chunks on Linux/macOS) — identical to the Python and TypeScript launchers.
- **Native SOCKS5 + HTTP inline proxy auth**: Parses `socks5://user:pass@host:port` and `http://user:pass@host:port`. SOCKS5 credentials are validated against RFC 1929 (1–255 UTF-8 bytes) and routed into `proxy:socks5Credentials` inside `CRIMSON_CONFIG_n` (never on the command line).
- **Unpacked extensions (`ExtensionPaths`)**: Validates each directory contains `manifest.json`, emits `--load-extension=...`, and appends `DisableLoadExtensionCommandLineSwitch` to `--disable-features=...`.
- **License plumbing (`CRIMSON_LICENSE_KEY`)**: Reads `LaunchOptions.LicenseKey` or `CRIMSON_LICENSE_KEY` and passes it into the browser process environment.
- **Native Windows GPU passthrough (`NativeGpu`)**: Omits `webGl:*`, `webGl2:*`, and `webGpu:*` keys on Windows so Chromium exposes native hardware directly.
- **WebRTC exit IP spoofing (`WebRtcIp`)**: Populates `webrtc:ipv4` / `webrtc:ipv6` in `CRIMSON_CONFIG_n` (mirrors Python/TypeScript `geoip=True` / `webrtc_ip="auto"`).
- **Per-context C++ identity multiplexing (`0034`)**: Combine one launched `IBrowser` with `Target.setBrowserContextIdentity` over CDP (`browser.NewBrowserCDPSessionAsync()`) to multiplex isolated device identities with ~10× lower RAM, matching `ContextPool` in the Python (`from crimson import Crimson, ContextPool`) and TypeScript (`launchCrimson`, `ContextPool`, `launchPuppeteer`) SDKs.

## Cross-SDK Parity Matrix

| Capability | Python (`crimson`) | TypeScript (`crimson`) | .NET 8 (`Crimson`) |
|---|---|---|---|
| Primary launcher | `Crimson` / `AsyncCrimson` | `Crimson` / `launchCrimson` | `CrimsonLauncher.BuildLaunchOptions` |
| Session multiplexing | `ContextPool` / `AsyncContextPool` | `ContextPool` | CDP `Target.setBrowserContextIdentity` |
| Inline SOCKS5 + HTTP proxy auth | `proxy="socks5://u:p@h:p"` | `proxy: "socks5://u:p@h:p"` | `ProxyUrl = "socks5://u:p@h:p"` |
| WebRTC exit IP | `geoip=True` / `webrtc_ip="auto"` | `geoip: true` / `webrtcIp: "auto"` | `WebRtcIp = "..."` |
| Unpacked Chrome extensions | `extension_paths=[...]` | `extensionPaths: [...]` | `ExtensionPaths = [...]` |
| Humanized neuromotor input | `humanize=True` + `human_config` | `humanize: true` + `humanConfig` | Playwright / driver layer |
| Extra automation frameworks | Selenium (`CrimsonChrome`) | Puppeteer (`launchPuppeteer`) | Playwright for .NET / WebDriver |
