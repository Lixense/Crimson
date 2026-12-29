# Crimson Browser for .NET 8

The `CrimsonBrowser` NuGet package provides the launcher in the `Crimson`
namespace. Add Microsoft.Playwright to your application and supply
`CRIMSON_LICENSE_KEY` through your environment or secret manager. This preview
targets Chromium `159.0.8154.112-alpha.5` and includes the official release
verification key. Run both commands in your project directory.

```sh
dotnet add package CrimsonBrowser --version 0.2.0-dev.4
dotnet add package Microsoft.Playwright --version 1.62.0
```

Set `CRIMSON_CACHE_ROOT` before starting the process to install browsers under
`<root>/crimson`. Use a private directory for each independent install. The
official `license.crimsonbrowser.com` catalog uses the release public key
packaged with the SDK. For a private release mirror, set
`CRIMSON_MANIFEST_PUBKEY` to its trusted Ed25519 public key in hex and point
`CRIMSON_DOWNLOAD_URL` at the release feed. Catalog installs require a signed
manifest and verify the downloaded browser and font pack against its SHA-256
digests. Keep the lease verification key in `CRIMSON_LICENSE_PUBKEY` separate
from the release key. A released NuGet package also carries the exact browser
pin shared with Python and TypeScript. Cached binaries and extracted archive
metadata must match that pin; an unpaired development checkout with an empty
pin continues to use the catalog's normal selection.

On macOS the installer keeps the framework links and executable permissions
recorded in the release ZIP. Split font packs stay in the separate
`fonts-cache/mac` cache so installation leaves a signed `Crimson.app` intact.

## Open a page

Keep the lease refresher alive until the browser closes. Use the launcher
options for the executable, environment and arguments.

Call `PrepareLicensedLaunchAsync` once per browser. Each online launch uses its
own renewal file, removed when its refresher is disposed. If you pass a lease file
explicitly, use a different file for each browser and manage its lifetime yourself.
All browsers share the license's live context allowance. Close unused contexts to
return capacity. Additional tabs in an existing context share its storage.
```csharp
using Crimson;
using Microsoft.Playwright;

var options = new Crimson.LaunchOptions { Headless = true };
options.ExecutablePath = await CrimsonLauncher.EnsureInstalledAsync(options);
var (launch, refresher) = await CrimsonLauncher.PrepareLicensedLaunchAsync(options);
await using var lease = refresher;
using var playwright = await Playwright.CreateAsync();
await using var browser = await playwright.Chromium.LaunchAsync(new()
{
    ExecutablePath = launch.ExecutablePath,
    Args = launch.Args,
    Env = launch.Env,
    IgnoreDefaultArgs = launch.IgnoreDefaultArgs,
    Headless = launch.Headless
});
var page = await browser.NewPageAsync();
await page.GotoAsync("https://example.com");
Console.WriteLine(await page.TitleAsync());
```

## Use separate Playwright contexts

Place the following snippet after the quick start, within the browser's lifetime.
```csharp
// Continue inside the browser lifetime from the C# quick start.
await using (var guestA = await browser.NewContextAsync())
await using (var guestB = await browser.NewContextAsync())
{
    var first = await guestA.NewPageAsync();
    var second = await guestB.NewPageAsync();
    await Task.WhenAll(
        first.GotoAsync("https://example.com"),
        second.GotoAsync("https://example.com")
    );
    Console.WriteLine(await first.TitleAsync());
    Console.WriteLine(await second.TitleAsync());
}
```

## Keep preferences in memory

Use storage state for a fresh context in the same test. Treat stored state as sensitive.
```csharp
await page.EvaluateAsync("localStorage.setItem('theme', 'dark')");
await page.EvaluateAsync("document.cookie = 'theme=dark; Max-Age=3600; Path=/'");
var preferences = await page.Context.StorageStateAsync();
await page.CloseAsync();
await using (var restored = await browser.NewContextAsync(new() { StorageState = preferences }))
{
    var reopened = await restored.NewPageAsync();
    await reopened.GotoAsync("https://example.com");
    Console.WriteLine(await reopened.EvaluateAsync<string>("localStorage.getItem('theme')"));
    Console.WriteLine(await reopened.EvaluateAsync<bool>("document.cookie.includes('theme=dark')"));
}
```

See the [SDK guide](https://www.crimsonbrowser.com/docs) for per-context proxy
examples. A standard signed lease lasts up to 24 hours including grace.
Request a fresh lease when the launcher reports an invalid or expired duration.

## Features

- **`CRIMSON_CONFIG_n` chunked serialization**: Automatically chunks JSON configuration into `CRIMSON_CONFIG_1..N` environment variables (2,047-char chunks on Windows, 32,767-char chunks on Linux/macOS) — identical to the Python and TypeScript launchers.
- **Commercial CDN & Auto-Download (`EnsureInstalledAsync`)**: Honors `CRIMSON_LICENSE_KEY` (`Authorization: Bearer <key>`, automatically stripped on cross-host redirects to S3/Azure/R2) and `CRIMSON_DOWNLOAD_URL` (direct `.zip` or release manifest URL), with cross-process `.crimson-download.lock`, zip-slip protection and preservation of OS security metadata. Also automatically detects binaries installed by `crimson fetch`.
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
