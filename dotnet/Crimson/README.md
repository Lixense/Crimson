# Crimson for .NET 8 (C#)

Minimal, zero-dependency `.NET 8` client library for launching the Crimson anti-detect Chromium engine with full `CAMOU_CONFIG_n` serialization, native SOCKS5 RFC 1929 authentication, HTTP proxy credentials, `ExtensionPaths`, switch hygiene, and `CRIMSON_LICENSE_KEY` plumbing.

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

- **`CAMOU_CONFIG_n` chunked serialization**: Automatically chunks JSON configuration into `CAMOU_CONFIG_1..N` environment variables (2,047-char chunks on Windows, 32,767-char chunks on Linux/macOS) — identical to the Python and TypeScript launchers.
- **Native SOCKS5 + HTTP inline proxy auth**: Parses `socks5://user:pass@host:port` and `http://user:pass@host:port`. SOCKS5 credentials are validated against RFC 1929 (1–255 UTF-8 bytes) and routed into `proxy:socks5Credentials` inside `CAMOU_CONFIG_n` (never on the command line).
- **Unpacked extensions (`ExtensionPaths`)**: Validates each directory contains `manifest.json`, emits `--load-extension=...`, and appends `DisableLoadExtensionCommandLineSwitch` to `--disable-features=...`.
- **License plumbing (`CRIMSON_LICENSE_KEY`)**: Reads `LaunchOptions.LicenseKey` or `CRIMSON_LICENSE_KEY` and passes it into the browser process environment.
- **Native Windows GPU passthrough (`NativeGpu`)**: Omits `webGl:*`, `webGl2:*`, and `webGpu:*` keys on Windows so Chromium exposes native hardware directly.
