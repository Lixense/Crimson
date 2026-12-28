using System.Net;

namespace Crimson;

/// <summary>
/// Proxy configuration matching Playwright's proxy object and supporting
/// inline <c>scheme://user:pass@host:port</c> URLs.
/// </summary>
public sealed record ProxyOptions
{
    /// <summary>Proxy server URL (e.g. <c>socks5://host:1080</c> or <c>http://host:8080</c>).</summary>
    public required string Server { get; init; }

    /// <summary>Optional proxy authentication username.</summary>
    public string? Username { get; init; }

    /// <summary>Optional proxy authentication password.</summary>
    public string? Password { get; init; }

    /// <summary>Optional comma-separated host bypass list.</summary>
    public string? Bypass { get; init; }

    /// <summary>
    /// Parses a proxy URL string (including inline <c>user:pass@</c> credentials)
    /// into a normalized <see cref="ProxyOptions"/> instance.
    /// </summary>
    public static ProxyOptions Parse(string proxyUrl, string? bypass = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(proxyUrl);
        return Normalize(new ProxyOptions { Server = proxyUrl.Trim(), Bypass = bypass });
    }

    /// <summary>
    /// Normalizes <c>socks5h://</c> to <c>socks5://</c> and extracts any inline
    /// <c>user:pass@</c> credentials from <see cref="Server"/>.
    /// </summary>
    public static ProxyOptions Normalize(ProxyOptions proxy)
    {
        ArgumentNullException.ThrowIfNull(proxy);
        var server = (proxy.Server ?? string.Empty).Trim();
        if (server.Length == 0)
        {
            throw new ArgumentException("Proxy Server must not be empty.", nameof(proxy));
        }

        if (server.StartsWith("socks5h://", StringComparison.OrdinalIgnoreCase))
        {
            server = "socks5://" + server["socks5h://".Length..];
        }

        var username = proxy.Username;
        var password = proxy.Password;

        if (server.Contains('@'))
        {
            var hasScheme = server.Contains("://", StringComparison.Ordinal);
            var uri = new Uri(hasScheme ? server : $"http://{server}");
            if (!string.IsNullOrEmpty(uri.UserInfo))
            {
                var sep = uri.UserInfo.IndexOf(':');
                var rawUser = sep >= 0 ? uri.UserInfo[..sep] : uri.UserInfo;
                var rawPass = sep >= 0 ? uri.UserInfo[(sep + 1)..] : string.Empty;

                if (string.IsNullOrEmpty(username) && rawUser.Length > 0)
                {
                    username = Uri.UnescapeDataString(rawUser);
                }

                if (string.IsNullOrEmpty(password) && rawPass.Length > 0)
                {
                    password = Uri.UnescapeDataString(rawPass);
                }

                var host = uri.HostNameType == UriHostNameType.IPv6
                    ? $"[{IPAddress.Parse(uri.Host).ToString()}]"
                    : uri.Host;
                var port = uri.Port > 0 && (!uri.IsDefaultPort || HasExplicitPort(server))
                    ? $":{uri.Port}"
                    : string.Empty;
                server = hasScheme ? $"{uri.Scheme}://{host}{port}" : $"{host}{port}";
            }
        }

        return proxy with
        {
            Server = server,
            Username = username,
            Password = password,
        };
    }

    private static bool HasExplicitPort(string server)
    {
        var afterAuth = server.Contains('@') ? server[(server.LastIndexOf('@') + 1)..] : server;
        if (afterAuth.Contains("://", StringComparison.Ordinal))
        {
            afterAuth = afterAuth[(afterAuth.IndexOf("://", StringComparison.Ordinal) + 3)..];
        }

        var bracketEnd = afterAuth.LastIndexOf(']');
        if (bracketEnd >= 0)
        {
            return bracketEnd + 1 < afterAuth.Length && afterAuth[bracketEnd + 1] == ':';
        }

        return afterAuth.Contains(':');
    }
}

/// <summary>
/// Launch configuration mirroring the Python and TypeScript CrimsonBrowser launchers.
/// </summary>
public sealed class LaunchOptions
{
    /// <summary>
    /// Path to the Crimson browser binary. Falls back to <c>CRIMSON_EXECUTABLE_PATH</c>
    /// or an installed binary in the local Crimson cache.
    /// </summary>
    public string? ExecutablePath { get; set; }

    /// <summary>
    /// Commercial license key passed to the browser via <c>CRIMSON_LICENSE_KEY</c>
    /// and sent as a bearer token when fetching binaries from a commercial CDN.
    /// Falls back to the process environment's <c>CRIMSON_LICENSE_KEY</c>.
    /// </summary>
    public string? LicenseKey { get; set; }

    /// <summary>
    /// Custom commercial CDN release or archive URL override (<c>CRIMSON_DOWNLOAD_URL</c>).
    /// Falls back to the process environment's <c>CRIMSON_DOWNLOAD_URL</c>.
    /// </summary>
    public string? DownloadUrl { get; set; }

    /// <summary>Target OS identity: <c>windows</c>, <c>macos</c>, or <c>linux</c>.</summary>
    public string? Os { get; set; }

    /// <summary>Whether to run in Chromium headless mode. Defaults to <see langword="false"/>.</summary>
    public bool Headless { get; set; }

    /// <summary>Structured proxy configuration (Playwright-style).</summary>
    public ProxyOptions? Proxy { get; set; }

    /// <summary>
    /// Shorthand proxy URL string (e.g. <c>socks5://user:pass@host:1080</c> or
    /// <c>http://user:pass@host:8080</c>). Used when <see cref="Proxy"/> is null.
    /// </summary>
    public string? ProxyUrl { get; set; }

    /// <summary>Explicit WebRTC public IP address to claim (IPv4 or IPv6).</summary>
    public string? WebRtcIp { get; set; }

    /// <summary>Browser locales (first sets UI locale and <c>--lang</c>; all set <c>--accept-lang</c>).</summary>
    public IReadOnlyList<string>? Locale { get; set; }

    /// <summary>IANA timezone identifier (e.g. <c>Europe/Berlin</c>).</summary>
    public string? Timezone { get; set; }

    /// <summary>Unpacked Chrome extension directories (each containing <c>manifest.json</c>).</summary>
    public IReadOnlyList<string>? ExtensionPaths { get; set; }

    /// <summary>Persistent browser profile directory (<c>--user-data-dir</c>).</summary>
    public string? UserDataDir { get; set; }

    /// <summary>Block all images via <c>--blink-settings=imagesEnabled=false</c>.</summary>
    public bool BlockImages { get; set; }

    /// <summary>Restrict WebRTC to TCP / proxied transport (no non-proxied UDP).</summary>
    public bool BlockWebRtc { get; set; }

    /// <summary>Disable WebGL and WebGL2.</summary>
    public bool BlockWebGl { get; set; }

    /// <summary>Disable Cross-Origin-Opener-Policy headers.</summary>
    public bool DisableCoop { get; set; }

    /// <summary>Finish finite CSS/Web animations immediately.</summary>
    public bool InstantAnimations { get; set; }

    /// <summary>Enable click-ripple cursor visualization overlay.</summary>
    public bool ShowCursor { get; set; }

    /// <summary>Allow loaded extensions to open tabs/windows on their own.</summary>
    public bool AllowAddonNewTab { get; set; }

    /// <summary>Keep HTTP disk cache enabled. Defaults to <see langword="true"/>.</summary>
    public bool EnableCache { get; set; } = true;

    /// <summary>
    /// On native Windows, pass through host GPU hardware by omitting
    /// <c>webGl:*</c>, <c>webGl2:*</c>, and <c>webGpu:*</c> keys from <c>CRIMSON_CONFIG_n</c>.
    /// </summary>
    public bool NativeGpu { get; set; }

    /// <summary>Enable stderr browser logging (<c>--enable-logging=stderr</c>).</summary>
    public bool Debug { get; set; }

    /// <summary>Optional outer window dimensions <c>(Width, Height)</c>.</summary>
    public (int Width, int Height)? Window { get; set; }

    /// <summary>
    /// Explicit <c>CRIMSON_CONFIG_n</c> key/value identity properties (must match
    /// <c>properties.json</c>).
    /// </summary>
    public IDictionary<string, object?>? Config { get; set; }

    /// <summary>Additional Chromium command-line switches (audited for stealth hygiene).</summary>
    public IReadOnlyList<string>? Args { get; set; }

    /// <summary>Additional environment variables merged into the browser process environment.</summary>
    public IDictionary<string, string>? Env { get; set; }

    /// <summary>When <see langword="true"/>, drops conflicting switches instead of throwing.</summary>
    public bool IKnowWhatImDoing { get; set; }
}

/// <summary>
/// Resolved browser launch specification ready for Playwright for .NET,
/// Selenium WebDriver, or direct process invocation.
/// </summary>
public sealed record BuiltLaunchOptions(
    string ExecutablePath,
    IReadOnlyList<string> Args,
    IReadOnlyDictionary<string, string> Env,
    bool Headless,
    IReadOnlyList<string> IgnoreDefaultArgs,
    ProxyOptions? Proxy,
    string? UserDataDir
);
