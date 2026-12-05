# CrimsonBrowser for .NET 8 (C#)

Minimal, zero-dependency `.NET 8` client library (`CrimsonBrowser` on NuGet, namespace `Crimson`) for launching the Crimson anti-detect Chromium engine with full `CRIMSON_CONFIG_n` serialization, native SOCKS5 RFC 1929 authentication, HTTP proxy credentials, `ExtensionPaths`, switch hygiene, and commercial CDN / license-key plumbing (`CRIMSON_LICENSE_KEY` + `CRIMSON_DOWNLOAD_URL`).

## Install

```bash
dotnet add package CrimsonBrowser
```

## Usage with Playwright for .NET

```csharp
using Crimson;
using Microsoft.Playwright;

var launchOpts = new LaunchOptions
{
    LicenseKey = Environment.GetEnvironmentVariable("CRIMSON_LICENSE_KEY"),
    DownloadUrl = Environment.GetEnvironmentVariable("CRIMSON_DOWNLOAD_URL"),
    Os = "windows",
    Headless = false,
    ProxyUrl = "socks5://user:pass@proxy.example:1080",
    ExtensionPaths = ["/path/to/unpacked-extension"],
    Locale = ["en-US", "en"],
    Timezone = "America/New_York",
    WebRtcIp = "203.0.113.5",
    NativeGpu = OperatingSystem.IsWindows(),
};

// Automatically resolves a cached binary or downloads from CRIMSON_DOWNLOAD_URL / Releases
// with cross-process locking and cross-host bearer token stripping:
launchOpts.ExecutablePath = await CrimsonLauncher.EnsureInstalledAsync(launchOpts);

var built = CrimsonLauncher.BuildLaunchOptions(launchOpts);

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
- **Commercial CDN & Auto-Download (`EnsureInstalledAsync`)**: Honors `CRIMSON_LICENSE_KEY` (`Authorization: Bearer <key>`, automatically stripped on cross-host redirects to S3/Azure/R2) and `CRIMSON_DOWNLOAD_URL` (direct `.zip` or release manifest URL), with cross-process `.crimson-download.lock`, zip-slip protection, and Windows MOTW / macOS quarantine cleanup. Also automatically detects binaries installed by `crimson fetch`.
- **Native SOCKS5 + HTTP inline proxy auth**: Parses `socks5://user:pass@host:port` and `http://user:pass@host:port`. SOCKS5 credentials are validated against RFC 1929 (1–255 UTF-8 bytes) and routed into `proxy:socks5Credentials` inside `CRIMSON_CONFIG_n` (never on the command line).
- **Unpacked extensions (`ExtensionPaths`)**: Validates each directory contains `manifest.json`, emits `--load-extension=...`, and appends `DisableLoadExtensionCommandLineSwitch` to `--disable-features=...`.
- **Native Windows GPU passthrough (`NativeGpu`)**: Omits `webGl:*`, `webGl2:*`, and `webGpu:*` keys on Windows so Chromium exposes native hardware directly.
- **WebRTC exit IP spoofing (`WebRtcIp`)**: Populates `webrtc:ipv4` / `webrtc:ipv6` in `CRIMSON_CONFIG_n` (mirrors Python/TypeScript `geoip=True` / `webrtc_ip="auto"`).
- **Per-context C++ identity multiplexing (`0034`)**: Combine one launched `IBrowser` with `Target.setBrowserContextIdentity` over CDP (`browser.NewBrowserCDPSessionAsync()`) to multiplex isolated device identities with ~10× lower RAM, matching `ContextPool` in the Python and TypeScript `crimsonbrowser` SDKs.

## Cross-SDK Parity Matrix

| Capability | Python (`crimsonbrowser`) | TypeScript (`crimsonbrowser`) | .NET 8 (`CrimsonBrowser`) |
|---|---|---|---|
| Primary launcher | `Crimson` / `AsyncCrimson` | `Crimson` / `launchCrimson` | `CrimsonLauncher.BuildLaunchOptions` |
| Auto binary download & CDN | `auto_download=True` + `CRIMSON_DOWNLOAD_URL` | `autoDownload: true` + `CRIMSON_DOWNLOAD_URL` | `CrimsonLauncher.EnsureInstalledAsync` |
| Persistent profiles | `ProfileManager` / `CrimsonProfile` | `ProfileManager` / `CrimsonProfile` | `LaunchOptions.UserDataDir` |
| Session multiplexing | `ContextPool` / `AsyncContextPool` / `SessionManager` | `ContextPool` / `SessionManager` | CDP `Target.setBrowserContextIdentity` |
| Inline SOCKS5 + HTTP proxy auth | `proxy="socks5://u:p@h:p"` | `proxy: "socks5://u:p@h:p"` | `ProxyUrl = "socks5://u:p@h:p"` |
| WebRTC exit IP | `geoip=True` / `webrtc_ip="auto"` | `geoip: true` / `webrtcIp: "auto"` | `WebRtcIp = "..."` |
| Unpacked Chrome extensions | `extension_paths=[...]` | `extensionPaths: [...]` | `ExtensionPaths = [...]` |
| Humanized neuromotor input | `humanize=neuromotor_all()` + `human_config` | `humanize: neuromotorAll()` + `humanConfig` | Playwright / driver layer |
| Extra automation frameworks | Selenium (`CrimsonChrome`) | Puppeteer (`launchPuppeteer`) | Playwright for .NET / WebDriver |
