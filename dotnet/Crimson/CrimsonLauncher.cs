using System.Collections;
using System.Diagnostics;
using System.IO.Compression;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Crimson;

/// <summary>
/// Builds audited launch arguments and chunked <c>CRIMSON_CONFIG_n</c> environment
/// variables for the Crimson anti-detect Chromium binary.
/// </summary>
public static class CrimsonLauncher
{
    public const int Socks5DefaultPort = 1080;
    public const int WindowsEnvChunkSize = 2047;
    public const int PosixEnvChunkSize = 32767;
    public const string ExecutablePathEnvVar = "CRIMSON_EXECUTABLE_PATH";
    public const string LicenseKeyEnvVar = "CRIMSON_LICENSE_KEY";
    public const string LicenseUrlEnvVar = "CRIMSON_LICENSE_URL";
    public const string LicensePubkeyEnvVar = "CRIMSON_LICENSE_PUBKEY";
    public const string ManifestPubkeyEnvVar = "CRIMSON_MANIFEST_PUBKEY";
    public const string DeviceIdEnvVar = "CRIMSON_DEVICE_ID";
    public const string LeaseEnvVar = "CRIMSON_LEASE";
    public const string LeaseFileEnvVar = "CRIMSON_LEASE_FILE";
    public const string MinSafeVersionEnvVar = "CRIMSON_MIN_SAFE_VERSION";
    public const string DefaultLicenseUrl = "https://license.crimsonbrowser.com";
    public const string DownloadUrlEnvVar = "CRIMSON_DOWNLOAD_URL";
    public const string SkipFontsEnvVar = "CRIMSON_SKIP_FONTS";
    public const string DefaultReleaseApiUrl = "https://license.crimsonbrowser.com/v1/releases";
    public const string DefaultDownloadBaseUrl = "https://license.crimsonbrowser.com/v1/download";
    public const string OfficialReleaseCatalogOrigin = "https://license.crimsonbrowser.com";
    public const string FallbackGitHubReleaseApiUrl = "https://api.github.com/repos/Lixense/Crimson/releases/latest";
    public const string WebRtcBlockSwitch = "--force-webrtc-ip-handling-policy=disable_non_proxied_udp";

    private static readonly HashSet<string> TerminalLeaseErrorCodes = new(StringComparer.Ordinal)
    {
        "license_revoked",
        "license_expired",
        "license_suspended",
        "invalid_license_key",
        "client_version_unsupported",
        "client_version_blocked",
        "client_version_required",
        "device_limit_reached",
        "session_device_mismatch",
    };

    // Temporary admission limits can be shown to callers without ending a lease refresher.
    private static readonly HashSet<string> DisplayLeaseErrorCodes = new(TerminalLeaseErrorCodes, StringComparer.Ordinal)
    {
        "seat_limit_reached",
        "seat_churn_limit_reached",
        "rate_limited",
    };

    private static readonly string[] GpuConfigPrefixes = ["webGl:", "webGl2:", "webGpu:"];

    private static readonly Regex RuntimeEnvironment = new(
        @"^(?:PATH|PATHEXT|HOME|USER|LOGNAME|USERPROFILE|USERNAME|HOMEDRIVE|HOMEPATH|APPDATA|LOCALAPPDATA|PROGRAMDATA|PROGRAMFILES(?:\(X86\))?|PROGRAMW6432|COMMONPROGRAMFILES(?:\(X86\))?|SYSTEMROOT|SYSTEMDRIVE|WINDIR|COMSPEC|TMP|TEMP|TMPDIR|LANG|LANGUAGE|LC_\w+|TZ|DISPLAY|XAUTHORITY|WAYLAND_DISPLAY|XDG_(?:RUNTIME_DIR|CONFIG_HOME|CACHE_HOME|DATA_HOME|DATA_DIRS|SESSION_TYPE|CURRENT_DESKTOP)|DBUS_SESSION_BUS_ADDRESS|GDK_BACKEND|FONTCONFIG_(?:FILE|PATH)|LD_LIBRARY_PATH|DYLD_LIBRARY_PATH|LIBGL_DRIVERS_PATH|LIBGL_ALWAYS_SOFTWARE|VK_ICD_FILENAMES|DRI_PRIME|NO_AT_BRIDGE)$",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    private static readonly Regex CredentialEnvironment = new(
        @"(?:^|_)(?:SECRET|KEY|PASSWORD|PASSWD|TOKEN|CREDENTIALS?|AUTHORIZATION|COOKIE|CONNECTION_STRING|PRIVATE_KEY|DATABASE_URL|SSH_AUTH_SOCK|VAULT_ADDR)(?:_|$)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    private static bool BrowserEnvironmentAllowed(string name, bool inherited)
    {
        if (name.StartsWith("CRIMSON_", StringComparison.OrdinalIgnoreCase))
            return name is LeaseEnvVar or LeaseFileEnvVar or DeviceIdEnvVar or "CRIMSON_UCRT_MATH" or "CRIMSON_AUTO_WIDEVINE";
        return RuntimeEnvironment.IsMatch(name) || (!inherited && !CredentialEnvironment.IsMatch(name));
    }

    /// <summary>Switches every Crimson launch includes for clean automation hygiene.</summary>
    public static readonly IReadOnlyList<string> BaseSwitches =
    [
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-background-networking",
        "--disable-component-update",
        "--disable-domain-reliability",
        "--disable-sync",
        "--metrics-recording-only",
        "--disable-breakpad",
        "--disable-crash-reporter",
        "--disable-dev-shm-usage",
        "--hide-crash-restore-bubble",
    ];

    /// <summary>Default Playwright switches stripped to avoid automation tells and dead/Edge-only flags.</summary>
    public static readonly IReadOnlyList<string> IgnoredDefaultArgs =
    [
        "--enable-automation",
        "--disable-extensions",
        "--disable-popup-blocking",
        "--disable-ipc-flooding-protection",
        "--disable-edgeupdater",
        "--edge-skip-compat-layer-relaunch",
        "--no-service-autorun",
        "--export-tagged-pdf",
        "--disable-client-side-phishing-detection",
    ];

    /// <summary>Features disabled by Playwright Chromium launches (restated when merging).</summary>
    public static readonly IReadOnlyList<string> PlaywrightDisabledFeatures =
    [
        "AvoidUnnecessaryBeforeUnloadCheckSync",
        "BoundaryEventDispatchTracksNodeRemoval",
        "DestroyProfileOnBrowserClose",
        "DialMediaRouteProvider",
        "GlobalMediaControls",
        "HttpsUpgrades",
        "LensOverlay",
        "MediaRouter",
        "PaintHolding",
        "BlockOriginHeaderModificationOnRedirect",
        "Translate",
        "AutoDeElevate",
        "OptimizationHints",
        "msForceBrowserSignIn",
        "msEdgeUpdateLaunchServicesPreferredVersion",
    ];

    /// <summary>Additional features disabled by Crimson on Chromium 158.</summary>
    public static readonly IReadOnlyList<string> LauncherDisabledFeatures =
    [
        "HttpsFirstBalancedModeAutoEnable",
        "BackForwardCache",
        "Prerender2",
        "PreloadMediaEngagementData",
        "BackgroundTracing",
        "OptimizationGuideModelDownloading",
        "OptimizationTargetPrediction",
        "HistoryEmbeddings",
        "AutofillServerCommunication",
    ];

    private static readonly HashSet<string> AutomationSwitches = new(StringComparer.Ordinal)
    {
        "--enable-automation",
        "--enable-blink-features=IdleDetection",
        "--remote-debugging-pipe-log",
        "--test-type",
        "--no-service-autorun",
        "--password-store=basic",
        "--use-mock-keychain",
    };

    private static readonly HashSet<string> BehaviorChangingSwitches = new(StringComparer.Ordinal)
    {
        "--disable-web-security",
        "--disable-site-isolation-trials",
        "--disable-features=IsolateOrigins,site-per-process",
        "--allow-running-insecure-content",
        "--disable-popup-blocking",
        "--ignore-certificate-errors",
    };

    private static readonly HashSet<string> ConflictingSwitches = new(StringComparer.Ordinal)
    {
        "--user-agent",
        "--lang",
        "--accept-lang",
        "--window-size",
        "--window-position",
        "--force-device-scale-factor",
        "--proxy-server",
        "--headless",
        "--user-data-dir",
        "--start-maximized",
        "--start-fullscreen",
    };

    private static readonly HashSet<string> ListSwitches = new(StringComparer.Ordinal)
    {
        "--enable-features",
        "--disable-features",
        "--enable-blink-features",
        "--disable-blink-features",
        "--load-extension",
        "--blink-settings",
    };

    /// <summary>
    /// Serializes a config dictionary into <c>CRIMSON_CONFIG_1..N</c> environment variables.
    /// Splits at 2047 characters on Windows and 32767 characters elsewhere.
    /// </summary>
    public static Dictionary<string, string> SerializeConfigEnv(
        IDictionary<string, object?> config,
        int? chunkSize = null,
        bool? isWindows = null)
    {
        ArgumentNullException.ThrowIfNull(config);
        var json = JsonSerializer.Serialize(config);
        var size = chunkSize ?? ((isWindows ?? RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
            ? WindowsEnvChunkSize
            : PosixEnvChunkSize);

        if (size <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(chunkSize), "Chunk size must be positive.");
        }

        var result = new Dictionary<string, string>(StringComparer.Ordinal);
        var index = 1;
        for (var offset = 0; offset < json.Length; offset += size)
        {
            var len = Math.Min(size, json.Length - offset);
            result[$"CRIMSON_CONFIG_{index++}"] = json.Substring(offset, len);
        }

        return result;
    }

    /// <summary>
    /// Computes the canonical <c>host:port</c> key used by C++ patch 0041
    /// (<c>proxy:socks5Credentials</c>).
    /// </summary>
    public static string Socks5ProxyKey(string server)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(server);
        var normalized = server.Trim();
        var uri = new Uri(normalized.Contains("://", StringComparison.Ordinal) ? normalized : $"socks5://{normalized}");
        var host = uri.Host.Trim('[', ']').ToLowerInvariant();
        if (IPAddress.TryParse(host, out var ip))
        {
            host = ip.ToString();
            if (ip.AddressFamily == AddressFamily.InterNetworkV6)
            {
                host = $"[{host}]";
            }
        }

        var port = uri.Port > 0 ? uri.Port : Socks5DefaultPort;
        return $"{host}:{port}";
    }

    /// <summary>
    /// Resolves the license key from <see cref="LaunchOptions.LicenseKey"/>,
    /// <c>CRIMSON_LICENSE_KEY</c>, <c>./license.key</c>, or <c>~/.crimson/license.key</c>.
    /// </summary>
    public static string? ResolveLicenseKey(LaunchOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (!string.IsNullOrWhiteSpace(options.LicenseKey))
        {
            return options.LicenseKey.Trim();
        }

        var fromEnv = Environment.GetEnvironmentVariable(LicenseKeyEnvVar);
        if (!string.IsNullOrWhiteSpace(fromEnv))
        {
            return fromEnv.Trim();
        }

        var candidates = new List<string> { Path.Combine(Directory.GetCurrentDirectory(), "license.key") };
        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (!string.IsNullOrWhiteSpace(home))
        {
            candidates.Add(Path.Combine(home, ".crimson", "license.key"));
        }

        foreach (var path in candidates)
        {
            var key = ReadFirstKeyLine(path);
            if (key is not null)
            {
                return key;
            }
        }

        return null;
    }

    private static string? ReadFirstKeyLine(string path)
    {
        try
        {
            if (!File.Exists(path))
            {
                return null;
            }

            foreach (var rawLine in File.ReadLines(path))
            {
                var line = rawLine.Trim();
                if (line.Length > 0 && !line.StartsWith('#'))
                {
                    return line;
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }

        return null;
    }

    /// <summary>
    /// Resolves the commercial download URL override from <see cref="LaunchOptions.DownloadUrl"/>
    /// or <c>CRIMSON_DOWNLOAD_URL</c>.
    /// </summary>
    public static string? ResolveDownloadUrl(LaunchOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (!string.IsNullOrWhiteSpace(options.DownloadUrl))
        {
            return options.DownloadUrl.Trim();
        }

        var fromEnv = Environment.GetEnvironmentVariable(DownloadUrlEnvVar);
        return string.IsNullOrWhiteSpace(fromEnv) ? null : fromEnv.Trim();
    }

    /// <summary>
    /// Returns the default per-user Crimson binary cache directory matching the
    /// Python and TypeScript <c>crimsonbrowser</c> launchers.
    /// </summary>
    public static string GetDefaultCacheDirectory()
    {
        var root = Environment.GetEnvironmentVariable("CRIMSON_CACHE_ROOT")?.Trim();
        if (!string.IsNullOrEmpty(root))
            return Path.Combine(Path.GetFullPath(root), "crimson");

        if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
        {
            var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            return Path.Combine(localAppData, "crimson");
        }

        if (RuntimeInformation.IsOSPlatform(OSPlatform.OSX))
        {
            var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            return Path.Combine(home, "Library", "Caches", "crimson");
        }

        var xdg = Environment.GetEnvironmentVariable("XDG_CACHE_HOME");
        if (!string.IsNullOrWhiteSpace(xdg))
        {
            return Path.Combine(xdg.Trim(), "crimson");
        }

        var linuxHome = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        return Path.Combine(linuxHome, ".cache", "crimson");
    }

    /// <summary>
    /// Searches the local Crimson cache directory for an installed browser binary.
    /// </summary>
    public static string? FindInstalledBinary(string? cacheDir = null)
    {
        var root = string.IsNullOrWhiteSpace(cacheDir)
            ? GetDefaultCacheDirectory()
            : Path.GetFullPath(cacheDir);
        if (!Directory.Exists(root))
        {
            return null;
        }

        var pin = LoadBrowserPin();
        return FindInstalledBinaryCore(root, pin?.Version, pin?.Build);
    }

    private static string? FindInstalledBinaryCore(string root, string? pinnedVersion, string? pinnedBuild)
    {
        if (!Directory.Exists(root)) return null;

        var candidates = new List<string>();
        var configPath = Path.Combine(root, "config.json");
        if (File.Exists(configPath))
        {
            try
            {
                using var doc = JsonDocument.Parse(File.ReadAllText(configPath));
                if (doc.RootElement.TryGetProperty("active", out var active) && active.ValueKind == JsonValueKind.String)
                {
                    var activeName = active.GetString();
                    if (!string.IsNullOrWhiteSpace(activeName))
                    {
                        candidates.Add(Path.Combine(root, "versions", activeName));
                    }
                }
            }
            catch (Exception)
            {
                // Ignore malformed cache metadata and fall back to scanning root.
            }
        }

        var versionsDir = Path.Combine(root, "versions");
        if (Directory.Exists(versionsDir))
        {
            candidates.AddRange(Directory.GetDirectories(versionsDir).OrderByDescending(d => d, StringComparer.Ordinal));
        }

        candidates.Add(root);

        foreach (var dir in candidates)
        {
            if (pinnedVersion is not null &&
                !MatchesPinnedBrowser(dir, pinnedVersion, pinnedBuild ?? string.Empty))
                continue;
            var found = FindBinaryInDirectory(dir);
            if (found is not null)
            {
                return found;
            }
        }

        return null;
    }

    private static bool MatchesPinnedBrowser(string installDir, string pinnedVersion, string pinnedBuild)
    {
        var versionPath = Path.Combine(installDir, "version.json");
        if (!File.Exists(versionPath))
        {
            var macVersionPath = Path.Combine(installDir, "Crimson.app", "Contents", "Resources", "version.json");
            if (!File.Exists(macVersionPath)) return false;
            versionPath = macVersionPath;
        }

        try
        {
            using var doc = JsonDocument.Parse(File.ReadAllText(versionPath));
            var root = doc.RootElement;
            var version = root.TryGetProperty("version", out var versionProp) ? versionProp.GetString() : null;
            var build = root.TryGetProperty("release", out var releaseProp) ? releaseProp.GetString()
                : root.TryGetProperty("build", out var buildProp) ? buildProp.GetString() : null;
            return string.Equals(version, pinnedVersion, StringComparison.Ordinal)
                && string.Equals(build, pinnedBuild, StringComparison.Ordinal);
        }
        catch (JsonException)
        {
            return false;
        }
    }

    /// <summary>
    /// Resolves the browser binary path from <see cref="LaunchOptions.ExecutablePath"/>,
    /// <c>CRIMSON_EXECUTABLE_PATH</c>, or an installed binary in the local Crimson cache.
    /// </summary>
    public static string ResolveExecutablePath(LaunchOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        var candidate = options.ExecutablePath
            ?? Environment.GetEnvironmentVariable(ExecutablePathEnvVar)
            ?? FindInstalledBinary();

        if (string.IsNullOrWhiteSpace(candidate))
        {
            throw new InvalidOperationException(
                "No Crimson binary specified or installed. Set LaunchOptions.ExecutablePath, " +
                "CRIMSON_EXECUTABLE_PATH, call CrimsonLauncher.EnsureInstalledAsync(), or run 'crimson fetch'.");
        }

        return Path.GetFullPath(candidate.Trim());
    }

    /// <summary>
    /// Ensures a Crimson browser binary is installed locally, downloading from
    /// <see cref="LaunchOptions.DownloadUrl"/> / <c>CRIMSON_DOWNLOAD_URL</c> (or GitHub Releases)
    /// using <see cref="LaunchOptions.LicenseKey"/> / <c>CRIMSON_LICENSE_KEY</c> for bearer auth
    /// (stripped automatically on cross-host redirects) with a cross-process download lock.
    /// </summary>
    public static async Task<string> EnsureInstalledAsync(
        LaunchOptions? options = null,
        string? installDir = null,
        CancellationToken cancellationToken = default)
    {
        options ??= new LaunchOptions();
        var configured = options.ExecutablePath ?? Environment.GetEnvironmentVariable(ExecutablePathEnvVar);
        if (!string.IsNullOrWhiteSpace(configured) && File.Exists(configured.Trim()))
        {
            return Path.GetFullPath(configured.Trim());
        }

        var root = string.IsNullOrWhiteSpace(installDir)
            ? GetDefaultCacheDirectory()
            : Path.GetFullPath(installDir);
        var pin = LoadBrowserPin();
        var existing = FindInstalledBinary(root);
        if (existing is not null)
        {
            return existing;
        }

        Directory.CreateDirectory(root);
        var lockPath = Path.Combine(root, ".crimson-download.lock");
        await using var lockStream = await AcquireDownloadLockAsync(lockPath, cancellationToken).ConfigureAwait(false);

        existing = FindInstalledBinary(root);
        if (existing is not null)
        {
            return existing;
        }

        var licenseKey = ResolveLicenseKey(options);
        var downloadUrl = ResolveDownloadUrl(options);
        var configuredLicenseUrl = options.Env is not null && options.Env.TryGetValue(LicenseUrlEnvVar, out var envLicenseUrl)
            ? envLicenseUrl
            : Environment.GetEnvironmentVariable(LicenseUrlEnvVar) ?? DefaultLicenseUrl;
        using var handler = new HttpClientHandler { AllowAutoRedirect = false };
        using var http = new HttpClient(handler) { BaseAddress = new Uri(configuredLicenseUrl) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("CrimsonBrowser-DotNet/0.2.0");

        var asset = await ResolveAssetAsync(http, downloadUrl, licenseKey, cancellationToken).ConfigureAwait(false);
        var stagingDir = Path.Combine(root, $".staging-{Guid.NewGuid():N}");
        var zipPath = Path.Combine(root, ".download.part");
        Directory.CreateDirectory(stagingDir);

        try
        {
            var (expectedSha, _) = await DownloadWithResumeAsync(http, asset.Url, zipPath, licenseKey, cancellationToken).ConfigureAwait(false);
            expectedSha = asset.Sha256 ?? expectedSha;
            if (!string.IsNullOrEmpty(expectedSha))
            {
                VerifyFileSha256(zipPath, expectedSha);
            }

            ExtractZipSafely(zipPath, stagingDir);

            // The release packager wraps the browser and its metadata in one version directory.
            var entries = Directory.GetFileSystemEntries(stagingDir);
            var packageDir = entries.Length == 1 && Directory.Exists(entries[0]) &&
                Path.GetFileName(entries[0]).StartsWith("crimson-", StringComparison.OrdinalIgnoreCase)
                ? entries[0] : stagingDir;
            if (pin is not null && !MatchesPinnedBrowser(packageDir, pin.Version, pin.Build))
                throw new InvalidDataException("The extracted browser does not match the SDK-pinned browser.");
            var stagedBinary = FindBinaryInDirectory(packageDir)
                ?? throw new InvalidDataException("The selected archive has no Crimson browser.");
            var binaryPath = Path.GetRelativePath(packageDir, stagedBinary);

            // Enforce anti-downgrade floor against CRIMSON_MIN_SAFE_VERSION when set.
            var vjPath = Path.Combine(packageDir, "version.json");
            if (!File.Exists(vjPath))
            {
                var macVj = Path.Combine(packageDir, "Crimson.app", "Contents", "Resources", "version.json");
                if (File.Exists(macVj)) vjPath = macVj;
            }
            if (File.Exists(vjPath))
            {
                using var vdoc = JsonDocument.Parse(File.ReadAllText(vjPath));
                var ver = vdoc.RootElement.TryGetProperty("version", out var vProp) ? vProp.GetString() : null;
                var rel = vdoc.RootElement.TryGetProperty("release", out var rProp) ? rProp.GetString() : null;
                if (!string.IsNullOrWhiteSpace(ver))
                {
                    EnforceMinSafeVersion(ver!, rel ?? string.Empty);
                }
            }

            if (!OperatingSystem.IsMacOS()) EnsureExecutablePermissions(stagedBinary);
            else if ((File.GetUnixFileMode(stagedBinary) & UnixFileMode.UserExecute) == 0)
                throw new InvalidDataException("The macOS browser is missing its executable mode.");
            await EnsureFontsInstalledAsync(http, root, packageDir, downloadUrl, licenseKey, asset.FontsSha256, cancellationToken).ConfigureAwait(false);
            var targetDir = Path.Combine(root, "versions", "downloaded");
            if (Directory.Exists(targetDir))
            {
                Directory.Delete(targetDir, recursive: true);
            }

            Directory.CreateDirectory(Path.GetDirectoryName(targetDir)!);
            Directory.Move(packageDir, targetDir);
            if (File.Exists(zipPath))
            {
                File.Delete(zipPath);
            }
            return Path.Combine(targetDir, binaryPath);
        }
        finally
        {
            if (Directory.Exists(stagingDir))
            {
                Directory.Delete(stagingDir, recursive: true);
            }
        }
    }

    /// <summary>
    /// Builds Playwright / Selenium / process-ready launch options with full
    /// <c>CRIMSON_CONFIG_n</c> serialization, SOCKS5/HTTP proxy handling,
    /// <c>extension_paths</c>, switch auditing, and <c>CRIMSON_LICENSE_KEY</c> plumbing.
    /// </summary>
    public static BuiltLaunchOptions BuildLaunchOptions(LaunchOptions? options = null)
    {
        options ??= new LaunchOptions();
        var executablePath = ResolveExecutablePath(options);
        var isWindows = RuntimeInformation.IsOSPlatform(OSPlatform.Windows);

        var config = options.Config is not null
            ? new Dictionary<string, object?>(options.Config, StringComparer.Ordinal)
            : new Dictionary<string, object?>(StringComparer.Ordinal);

        if (options.NativeGpu)
        {
            if (options.BlockWebGl)
            {
                throw new ArgumentException("NativeGpu cannot be combined with BlockWebGl.");
            }

            if (!isWindows && !options.IKnowWhatImDoing)
            {
                throw new PlatformNotSupportedException(
                    "NativeGpu is only supported on native Windows hosts. Set IKnowWhatImDoing = true to override.");
            }

            foreach (var key in config.Keys.Where(k => GpuConfigPrefixes.Any(p => k.StartsWith(p, StringComparison.Ordinal))).ToList())
            {
                config.Remove(key);
            }
        }

        // Normalize proxy (inline user:pass@ URL or structured ProxyOptions).
        ProxyOptions? normalizedProxy = options.Proxy is not null
            ? ProxyOptions.Normalize(options.Proxy)
            : (!string.IsNullOrWhiteSpace(options.ProxyUrl) ? ProxyOptions.Parse(options.ProxyUrl) : null);

        ProxyOptions? browserProxy = normalizedProxy;
        if (normalizedProxy is not null
            && !string.IsNullOrEmpty(normalizedProxy.Username)
            && normalizedProxy.Server.StartsWith("socks5://", StringComparison.OrdinalIgnoreCase))
        {
            var user = normalizedProxy.Username;
            var pass = normalizedProxy.Password ?? string.Empty;
            ValidateSocks5Field("username", user);
            ValidateSocks5Field("password", pass);

            config["proxy:socks5Credentials"] = new Dictionary<string, Dictionary<string, string>>(StringComparer.Ordinal)
            {
                [Socks5ProxyKey(normalizedProxy.Server)] = new Dictionary<string, string>(StringComparer.Ordinal)
                {
                    ["username"] = user,
                    ["password"] = pass,
                },
            };

            browserProxy = normalizedProxy with { Username = null, Password = null };
        }

        if (!string.IsNullOrWhiteSpace(options.Timezone) && !config.ContainsKey("timezone"))
        {
            config["timezone"] = options.Timezone.Trim();
        }

        if (!string.IsNullOrWhiteSpace(options.WebRtcIp)
            && !string.Equals(options.WebRtcIp.Trim(), "auto", StringComparison.OrdinalIgnoreCase))
        {
            var ip = options.WebRtcIp.Trim();
            var isV4 = IPAddress.TryParse(ip, out var parsedIp) && parsedIp.AddressFamily == AddressFamily.InterNetwork;
            config[isV4 ? "webrtc:ipv4" : "webrtc:ipv6"] = ip;
        }

        if (!config.ContainsKey("allowAddonNewtab"))
        {
            config["allowAddonNewtab"] = options.AllowAddonNewTab;
        }

        if (options.InstantAnimations)
        {
            config["instantAnimations"] = true;
        }

        if (options.ShowCursor)
        {
            config["showcursor"] = true;
        }

        // Build switches.
        var rawArgs = new List<string>();
        if (options.Args is not null)
        {
            rawArgs.AddRange(options.Args);
        }

        if (options.BlockImages)
        {
            rawArgs.Add("--blink-settings=imagesEnabled=false");
        }

        if (options.BlockWebRtc)
        {
            rawArgs.Add(WebRtcBlockSwitch);
        }

        if (options.BlockWebGl)
        {
            rawArgs.Add("--disable-webgl");
            rawArgs.Add("--disable-webgl2");
        }

        if (!options.EnableCache)
        {
            rawArgs.Add("--disk-cache-size=1");
        }

        var extensionDirs = new List<string>();
        if (options.ExtensionPaths is not null)
        {
            var seenExt = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var ext in options.ExtensionPaths)
            {
                if (string.IsNullOrWhiteSpace(ext))
                {
                    continue;
                }

                var full = Path.GetFullPath(ext);
                if (!Directory.Exists(full))
                {
                    throw new DirectoryNotFoundException(
                        $"{full} is not a directory. ExtensionPaths must point to unpacked extension directories.");
                }

                if (!File.Exists(Path.Combine(full, "manifest.json")))
                {
                    throw new FileNotFoundException(
                        $"{full}: manifest.json is missing. ExtensionPaths must point to unpacked extension directories.");
                }

                if (seenExt.Add(full))
                {
                    extensionDirs.Add(full);
                }
            }
        }

        if (extensionDirs.Count > 0)
        {
            rawArgs.Add($"--load-extension={string.Join(",", extensionDirs)}");
        }

        var disabledFeatures = new List<string>(PlaywrightDisabledFeatures);
        disabledFeatures.AddRange(LauncherDisabledFeatures);
        if (options.DisableCoop)
        {
            disabledFeatures.Add("CrossOriginOpenerPolicy");
        }

        if (extensionDirs.Count > 0)
        {
            disabledFeatures.Add("DisableLoadExtensionCommandLineSwitch");
        }

        rawArgs.Add($"--disable-features={string.Join(",", disabledFeatures)}");

        if (options.Debug)
        {
            rawArgs.Add("--enable-logging=stderr");
        }

        var auditedArgs = AuditSwitches(rawArgs, strict: !options.IKnowWhatImDoing);

        if (options.Window is { Width: > 0, Height: > 0 } win)
        {
            auditedArgs.Add($"--window-size={win.Width},{win.Height}");
        }

        if (options.Locale is { Count: > 0 })
        {
            auditedArgs.Add($"--lang={options.Locale[0]}");
            auditedArgs.Add($"--accept-lang={string.Join(",", options.Locale)}");
        }

        var finalArgs = MergeListSwitches(auditedArgs);

        // Build environment.
        var env = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (DictionaryEntry entry in Environment.GetEnvironmentVariables())
        {
            if (entry.Key is string key && entry.Value is string val && BrowserEnvironmentAllowed(key, inherited: true))
            {
                env[key] = val;
            }
        }

        if (options.Env is not null)
        {
            foreach (var (key, value) in options.Env)
            {
                if (BrowserEnvironmentAllowed(key, inherited: false)) env[key] = value;
            }
        }

        var licenseKey = ResolveLicenseKey(options);
        if (!string.IsNullOrEmpty(licenseKey))
        {
            if (!env.ContainsKey(DeviceIdEnvVar))
            {
                env[DeviceIdEnvVar] = ComputeDeviceId(licenseKey);
            }
        }

        if (!isWindows && config.TryGetValue("timezone", out var tzObj) && tzObj is string tz && tz.Length > 0)
        {
            env["TZ"] = tz;
        }

        if (RuntimeInformation.IsOSPlatform(OSPlatform.Linux) && options.Locale is { Count: > 0 })
        {
            env["LANGUAGE"] = options.Locale[0].Replace('-', '_');
        }

        foreach (var (key, value) in SerializeConfigEnv(config, isWindows: isWindows))
        {
            env[key] = value;
        }

        return new BuiltLaunchOptions(
            ExecutablePath: executablePath,
            Args: finalArgs,
            Env: env,
            Headless: options.Headless,
            IgnoreDefaultArgs: IgnoredDefaultArgs,
            Proxy: browserProxy,
            UserDataDir: options.UserDataDir
        );
    }

    /// <summary>
    /// Starts the Crimson browser process directly with the resolved flags and environment.
    /// </summary>
    public static Process StartProcess(LaunchOptions? options = null)
    {
        var built = BuildLaunchOptions(options);
        var psi = new ProcessStartInfo
        {
            FileName = built.ExecutablePath,
            UseShellExecute = false,
        };

        foreach (var arg in built.Args)
        {
            psi.ArgumentList.Add(arg);
        }

        if (built.Headless && !built.Args.Any(a => a.StartsWith("--headless", StringComparison.Ordinal)))
        {
            psi.ArgumentList.Add("--headless=new");
        }

        if (built.Proxy is not null)
        {
            psi.ArgumentList.Add($"--proxy-server={built.Proxy.Server}");
            if (!string.IsNullOrWhiteSpace(built.Proxy.Bypass))
            {
                psi.ArgumentList.Add($"--proxy-bypass-list={built.Proxy.Bypass}");
            }
        }

        if (!string.IsNullOrWhiteSpace(built.UserDataDir))
        {
            psi.ArgumentList.Add($"--user-data-dir={built.UserDataDir}");
        }

        psi.Environment.Clear();
        foreach (var (key, value) in built.Env)
        {
            psi.Environment[key] = value;
        }

        return Process.Start(psi)
            ?? throw new InvalidOperationException($"Failed to start Crimson process at '{built.ExecutablePath}'.");
    }

    private static void ValidateSocks5Field(string field, string value)
    {
        var bytes = Encoding.UTF8.GetByteCount(value);
        if (bytes < 1 || bytes > 255)
        {
            throw new ArgumentException($"A SOCKS5 {field} must be 1 to 255 UTF-8 bytes (RFC 1929).");
        }
    }

    private static string FlagName(string arg)
    {
        var eq = arg.IndexOf('=');
        return eq >= 0 ? arg[..eq] : arg;
    }

    private static List<string> AuditSwitches(IEnumerable<string> args, bool strict)
    {
        var kept = new List<string>();
        foreach (var arg in args)
        {
            var name = FlagName(arg);
            if (ConflictingSwitches.Contains(name))
            {
                if (strict)
                {
                    throw new ArgumentException($"Crimson refuses conflicting switch '{name}'. Use the typed LaunchOptions property instead.");
                }

                continue;
            }

            if (AutomationSwitches.Contains(arg) || AutomationSwitches.Contains(name))
            {
                continue;
            }

            if (BehaviorChangingSwitches.Contains(arg) || BehaviorChangingSwitches.Contains(name))
            {
                continue;
            }

            kept.Add(arg);
        }

        var seenNonList = new HashSet<string>(
            kept.Select(FlagName).Where(n => !ListSwitches.Contains(n)),
            StringComparer.Ordinal);

        var combined = new List<string>();
        foreach (var baseSwitch in BaseSwitches)
        {
            if (!seenNonList.Contains(FlagName(baseSwitch)))
            {
                combined.Add(baseSwitch);
            }
        }

        combined.AddRange(kept);
        return MergeListSwitches(combined);
    }

    private static List<string> MergeListSwitches(IEnumerable<string> args)
    {
        var merged = new List<string>();
        var positions = new Dictionary<string, int>(StringComparer.Ordinal);

        foreach (var arg in args)
        {
            var eq = arg.IndexOf('=');
            var name = eq >= 0 ? arg[..eq] : arg;
            if (!ListSwitches.Contains(name) || eq < 0)
            {
                merged.Add(arg);
                continue;
            }

            var values = arg[(eq + 1)..]
                .Split(',', StringSplitOptions.RemoveEmptyEntries);

            if (positions.TryGetValue(name, out var pos))
            {
                var existing = merged[pos][(name.Length + 1)..]
                    .Split(',', StringSplitOptions.RemoveEmptyEntries)
                    .ToList();
                foreach (var v in values)
                {
                    if (!existing.Contains(v, StringComparer.Ordinal))
                    {
                        existing.Add(v);
                    }
                }

                merged[pos] = $"{name}={string.Join(",", existing)}";
            }
            else
            {
                var unique = new List<string>();
                foreach (var v in values)
                {
                    if (!unique.Contains(v, StringComparer.Ordinal))
                    {
                        unique.Add(v);
                    }
                }

                positions[name] = merged.Count;
                merged.Add($"{name}={string.Join(",", unique)}");
            }
        }

        return merged;
    }

    private static string? FindBinaryInDirectory(string dir)
    {
        if (!Directory.Exists(dir))
        {
            return null;
        }

        string[] relativeCandidates = RuntimeInformation.IsOSPlatform(OSPlatform.Windows)
            ? ["crimson.exe", Path.Combine("app", "crimson.exe")]
            : RuntimeInformation.IsOSPlatform(OSPlatform.OSX)
                ? [Path.Combine("Crimson.app", "Contents", "MacOS", "crimson"), "crimson"]
                : ["crimson"];

        foreach (var rel in relativeCandidates)
        {
            var full = Path.Combine(dir, rel);
            if (File.Exists(full))
            {
                return Path.GetFullPath(full);
            }
        }

        foreach (var sub in Directory.GetDirectories(dir))
        {
            foreach (var rel in relativeCandidates)
            {
                var full = Path.Combine(sub, rel);
                if (File.Exists(full))
                {
                    return Path.GetFullPath(full);
                }
            }
        }

        return null;
    }

    private static string GetPlatformAssetSuffix()
    {
        var osShort = RuntimeInformation.IsOSPlatform(OSPlatform.Windows)
            ? "win"
            : RuntimeInformation.IsOSPlatform(OSPlatform.OSX)
                ? "mac"
                : "lin";
        var arch = RuntimeInformation.OSArchitecture switch
        {
            Architecture.X64 => "x86_64",
            Architecture.Arm64 => "arm64",
            Architecture.X86 => "i686",
            _ => throw new PlatformNotSupportedException($"Unsupported CPU architecture: {RuntimeInformation.OSArchitecture}"),
        };
        return $"-{osShort}.{arch}.zip";
    }

    private sealed record ReleaseDownload(string Url, string? Sha256 = null, string? FontsSha256 = null);
    private sealed record BrowserPin(string Version, string Build);

    private static async Task<ReleaseDownload> ResolveAssetAsync(
        HttpClient http,
        string? downloadUrl,
        string? licenseKey,
        CancellationToken cancellationToken)
    {
        if (!string.IsNullOrWhiteSpace(downloadUrl))
        {
            var trimmed = downloadUrl.Trim();
            if (trimmed.EndsWith(".zip", StringComparison.OrdinalIgnoreCase))
            {
                if (!string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable(ManifestPubkeyEnvVar)))
                    throw new InvalidDataException("A signed release catalog is required when a manifest key is configured.");
                return new ReleaseDownload(trimmed);
            }
        }

        var manifestKey = ResolveManifestPubkey(downloadUrl);
        var pin = LoadBrowserPin();

        var suffix = GetPlatformAssetSuffix();
        var candidates = string.IsNullOrWhiteSpace(downloadUrl)
            ? new[] { DefaultReleaseApiUrl, FallbackGitHubReleaseApiUrl }
            : new[] { downloadUrl.Trim() };

        Exception? lastError = null;
        foreach (var apiUrl in candidates)
        {
            try
            {
                using var resp = await SendWithSafeRedirectsAsync(http, apiUrl, licenseKey, cancellationToken).ConfigureAwait(false);
                if (!resp.IsSuccessStatusCode)
                {
                    if ((int)resp.StatusCode is 404 or 502 or 503 or 504 && candidates.Length > 1)
                    {
                        lastError = new HttpRequestException($"HTTP {(int)resp.StatusCode} from '{apiUrl}'.");
                        continue;
                    }

                    resp.EnsureSuccessStatusCode();
                }

                await using var stream = await resp.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
                using var doc = await JsonDocument.ParseAsync(stream, cancellationToken: cancellationToken).ConfigureAwait(false);

                var selected = FindBestMatchingAsset(doc.RootElement, suffix, pin?.Version, pin?.Build);
                if (selected is { } asset)
                {
                    var index = asset.Release.GetProperty("assets").EnumerateArray()
                        .FirstOrDefault(a => a.GetProperty("name").GetString() == "manifest.json");
                    if (index.ValueKind != JsonValueKind.Object)
                        throw new InvalidDataException("The release is missing manifest.json.");
                    var endpoint = new Uri(apiUrl);
                    var manifestUri = new Uri(endpoint, index.GetProperty("browser_download_url").GetString()!);
                    if (endpoint.GetLeftPart(UriPartial.Authority) != manifestUri.GetLeftPart(UriPartial.Authority))
                        throw new InvalidDataException("The release manifest must come from the configured origin.");
                    using var signed = await SendWithSafeRedirectsAsync(http, manifestUri.AbsoluteUri, licenseKey, cancellationToken).ConfigureAwait(false);
                    signed.EnsureSuccessStatusCode();
                    var json = await signed.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
                    using var manifest = JsonDocument.Parse(json);
                    var entry = manifest.RootElement;
                    var version = entry.GetProperty("version").GetString();
                    var build = entry.GetProperty("release").GetString();
                    VerifyReleaseManifest(json, version, build, manifestKey);
                    if (pin is not null && (!string.Equals(version, pin.Version, StringComparison.Ordinal)
                        || !string.Equals(build, pin.Build, StringComparison.Ordinal)))
                        throw new InvalidDataException("The signed release does not match the SDK-pinned browser.");
                    if (asset.Name != $"crimson-{version}-{build}{suffix}")
                        throw new InvalidDataException("The requested browser does not match the signed release.");
                    var files = entry.GetProperty("assets");
                    string Digest(string name) => files.GetProperty(name).GetProperty("sha256").GetString()
                        ?? throw new InvalidDataException($"No signed digest for {name}.");
                    var os = suffix[1..suffix.IndexOf('.')];
                    return new ReleaseDownload(asset.Url, Digest(asset.Name), Digest($"crimson-fonts-{os}.zip"));
                }
            }
            catch (HttpRequestException ex) when (candidates.Length > 1)
            {
                lastError = ex;
            }
        }

        throw new InvalidOperationException(
            $"No Crimson release asset matching '*{suffix}' found.",
            lastError);
    }

    private static string ResolveManifestPubkey(string? catalogUrl)
    {
        var overrideKey = Environment.GetEnvironmentVariable(ManifestPubkeyEnvVar)?.Trim();
        if (!string.IsNullOrEmpty(overrideKey)) return overrideKey;

        var source = string.IsNullOrWhiteSpace(catalogUrl) ? DefaultReleaseApiUrl : catalogUrl.Trim();
        Uri? sourceUri;
        try { sourceUri = new Uri(source); }
        catch (UriFormatException) { sourceUri = null; }
        if (sourceUri is not null && string.Equals(
                sourceUri.GetLeftPart(UriPartial.Authority), OfficialReleaseCatalogOrigin,
                StringComparison.OrdinalIgnoreCase))
        {
            using var stream = typeof(CrimsonLauncher).Assembly.GetManifestResourceStream(
                "Crimson.data.release-trust.json");
            if (stream is null)
                throw new InvalidDataException("The packaged release verification key is missing or invalid.");
            using var trust = JsonDocument.Parse(stream);
            var root = trust.RootElement;
            var origin = root.TryGetProperty("catalog_origin", out var originProp) ? originProp.GetString() : null;
            var algorithm = root.TryGetProperty("algorithm", out var algorithmProp) ? algorithmProp.GetString() : null;
            var key = root.TryGetProperty("public_key_hex", out var keyProp) ? keyProp.GetString() : null;
            if (!root.TryGetProperty("schema", out var schemaProp) || schemaProp.GetInt32() != 1
                || !string.Equals(origin, OfficialReleaseCatalogOrigin, StringComparison.Ordinal)
                || !string.Equals(algorithm, "ed25519", StringComparison.Ordinal)
                || string.IsNullOrWhiteSpace(key) || key.Length != 64 || !key.All(Uri.IsHexDigit))
                throw new InvalidDataException("The packaged release verification key is missing or invalid.");
            return key.ToLowerInvariant();
        }

        throw new InvalidDataException(
            "Set CRIMSON_MANIFEST_PUBKEY to the trusted Ed25519 release key for this catalog.");
    }

    private static BrowserPin? LoadBrowserPin()
    {
        using var stream = typeof(CrimsonLauncher).Assembly.GetManifestResourceStream(
            "Crimson.data.browser-pin.json");
        if (stream is null)
            throw new InvalidDataException("The packaged browser pin is missing or invalid.");
        using var doc = JsonDocument.Parse(stream);
        var root = doc.RootElement;
        if (root.ValueKind != JsonValueKind.Object)
            throw new InvalidDataException("The packaged browser pin is missing or invalid.");
        if (!root.EnumerateObject().Any()) return null;

        var version = root.TryGetProperty("version", out var versionProp) ? versionProp.GetString() : null;
        var build = root.TryGetProperty("build", out var buildProp) ? buildProp.GetString() : null;
        var tag = root.TryGetProperty("tag", out var tagProp) ? tagProp.GetString() : null;
        if (string.IsNullOrWhiteSpace(version) || string.IsNullOrWhiteSpace(build)
            || !string.Equals(tag, $"v{version}-{build}", StringComparison.Ordinal))
            throw new InvalidDataException("The packaged browser pin is missing or invalid.");
        return new BrowserPin(version, build);
    }

    private static (string Name, string Url, JsonElement Release)? FindBestMatchingAsset(
        JsonElement root,
        string suffix,
        string? pinnedVersion = null,
        string? pinnedBuild = null)
    {
        IEnumerable<JsonElement> releases = root.ValueKind == JsonValueKind.Array
            ? root.EnumerateArray()
            : [root];

        (string Name, string Url, JsonElement Release)? candidate = null;
        foreach (var release in releases)
        {
            if (!release.TryGetProperty("assets", out var assets) || assets.ValueKind != JsonValueKind.Array)
            {
                continue;
            }

            foreach (var asset in assets.EnumerateArray())
            {
                var name = asset.TryGetProperty("name", out var n) ? n.GetString() : null;
                var url = asset.TryGetProperty("browser_download_url", out var u) ? u.GetString() : null;
                if (string.IsNullOrEmpty(name) || string.IsNullOrEmpty(url)
                    || !name.StartsWith("crimson-", StringComparison.OrdinalIgnoreCase)
                    || !name.EndsWith(suffix, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }
                if (pinnedVersion is not null && pinnedBuild is not null
                    && !string.Equals(name, $"crimson-{pinnedVersion}-{pinnedBuild}{suffix}", StringComparison.OrdinalIgnoreCase))
                    continue;

                if (name.Contains("-slim", StringComparison.OrdinalIgnoreCase))
                {
                    return (name, url, release);
                }

                candidate ??= (name, url, release);
            }

            if (candidate is not null)
            {
                return candidate;
            }
        }

        return null;
    }

    private static async Task EnsureFontsInstalledAsync(
        HttpClient http,
        string cacheRoot,
        string targetDir,
        string? downloadUrl,
        string? licenseKey,
        string? expectedSha,
        CancellationToken cancellationToken)
    {
        var skipRaw = Environment.GetEnvironmentVariable(SkipFontsEnvVar)?.Trim().ToLowerInvariant();
        if (skipRaw is "1" or "true" or "yes" or "on")
        {
            return;
        }

        var osShort = RuntimeInformation.IsOSPlatform(OSPlatform.Windows)
            ? "win"
            : RuntimeInformation.IsOSPlatform(OSPlatform.OSX)
                ? "mac"
                : "lin";
        var macRes = Path.Combine(targetDir, "Crimson.app", "Contents", "Resources");
        var resDir = Directory.Exists(macRes) ? macRes : targetDir;
        var dstFonts = Path.Combine(resDir, "fonts");
        if (Directory.Exists(dstFonts) && Directory.EnumerateFiles(dstFonts, "*.*", SearchOption.AllDirectories)
                .Any(f => f.EndsWith(".ttf", StringComparison.OrdinalIgnoreCase)
                       || f.EndsWith(".otf", StringComparison.OrdinalIgnoreCase)
                       || f.EndsWith(".ttc", StringComparison.OrdinalIgnoreCase)))
        {
            return;
        }

        var assetName = $"crimson-fonts-{osShort}.zip";
        var baseUrl = string.IsNullOrWhiteSpace(downloadUrl)
            ? DefaultDownloadBaseUrl
            : downloadUrl.Trim().TrimEnd('/');
        if (baseUrl.EndsWith("/releases", StringComparison.OrdinalIgnoreCase))
        {
            baseUrl = baseUrl[..^"/releases".Length] + "/download";
        }
        else if (baseUrl.EndsWith(".zip", StringComparison.OrdinalIgnoreCase))
        {
            var lastSlash = baseUrl.LastIndexOf('/');
            if (lastSlash > 0)
            {
                baseUrl = baseUrl[..lastSlash];
            }
        }

        var fontCacheDir = Path.Combine(cacheRoot, "fonts-cache", osShort);
        if (expectedSha is not null)
        {
            if (expectedSha.Length != 64 || !expectedSha.All(Uri.IsHexDigit))
                throw new InvalidDataException("Invalid font digest in signed release.");
            fontCacheDir = Path.Combine(fontCacheDir, expectedSha);
        }
        var cachedFonts = Path.Combine(fontCacheDir, "fonts");
        if (!Directory.Exists(cachedFonts))
        {
            var fontUrl = $"{baseUrl}/{assetName}";
            var zipPath = Path.Combine(cacheRoot, $".fonts-{Guid.NewGuid():N}.zip");
            var stagingDir = Path.Combine(cacheRoot, $".fonts-staging-{Guid.NewGuid():N}");
            Directory.CreateDirectory(stagingDir);
            try
            {
                using var resp = await SendWithSafeRedirectsAsync(http, fontUrl, licenseKey, cancellationToken).ConfigureAwait(false);
                if (!resp.IsSuccessStatusCode)
                {
                    if (expectedSha is not null) resp.EnsureSuccessStatusCode();
                    return;
                }

                await using (var netStream = await resp.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false))
                await using (var fileStream = new FileStream(zipPath, FileMode.Create, FileAccess.Write, FileShare.None))
                {
                    await netStream.CopyToAsync(fileStream, cancellationToken).ConfigureAwait(false);
                }

                if (expectedSha is not null) VerifyFileSha256(zipPath, expectedSha);
                ExtractZipSafely(zipPath, stagingDir);
                Directory.CreateDirectory(Path.GetDirectoryName(fontCacheDir)!);
                if (Directory.Exists(fontCacheDir))
                {
                    Directory.Delete(fontCacheDir, recursive: true);
                }

                Directory.Move(stagingDir, fontCacheDir);
            }
            finally
            {
                if (File.Exists(zipPath))
                {
                    File.Delete(zipPath);
                }

                if (Directory.Exists(stagingDir))
                {
                    Directory.Delete(stagingDir, recursive: true);
                }
            }
        }

        var macCodeSig = Path.Combine(targetDir, "Crimson.app", "Contents", "_CodeSignature");
        if (resDir != targetDir && Directory.Exists(macCodeSig))
        {
            return;
        }

        if (Directory.Exists(cachedFonts) && !Directory.Exists(dstFonts))
        {
            try
            {
                Directory.CreateSymbolicLink(dstFonts, cachedFonts);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or PlatformNotSupportedException)
            {
                // Windows may deny symlinks to a normal user. Keep the pack beside the browser.
                foreach (var file in Directory.EnumerateFiles(cachedFonts, "*", SearchOption.AllDirectories))
                {
                    var target = Path.Combine(dstFonts, Path.GetRelativePath(cachedFonts, file));
                    Directory.CreateDirectory(Path.GetDirectoryName(target)!);
                    File.Copy(file, target);
                }
            }
        }
    }

    private static async Task<HttpResponseMessage> SendWithSafeRedirectsAsync(
        HttpClient http,
        string url,
        string? licenseKey,
        CancellationToken cancellationToken,
        RangeHeaderValue? range = null)
    {
        var currentUri = new Uri(url);
        var credentialOrigin = http.BaseAddress ?? new Uri(DefaultDownloadBaseUrl);
        var originalScheme = currentUri.Scheme;
        var originalHost = currentUri.Host;
        var originalPort = currentUri.Port;
        const int maxRedirects = 8;

        for (var i = 0; i <= maxRedirects; i++)
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, currentUri);
            req.Headers.Accept.ParseAdd("application/vnd.github+json, application/octet-stream, */*");
            if (range is not null)
            {
                req.Headers.Range = range;
            }

            // Strip Authorization header on any cross-origin redirect (scheme downgrade, host change, or port change).
            if (!string.IsNullOrEmpty(licenseKey)
                && currentUri.GetLeftPart(UriPartial.Authority) == credentialOrigin.GetLeftPart(UriPartial.Authority)
                && string.Equals(currentUri.Scheme, originalScheme, StringComparison.OrdinalIgnoreCase)
                && string.Equals(currentUri.Host, originalHost, StringComparison.OrdinalIgnoreCase)
                && currentUri.Port == originalPort)
            {
                ValidateLicenseUrl(credentialOrigin.AbsoluteUri);
                req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", licenseKey);
            }

            var resp = await http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
            var code = (int)resp.StatusCode;
            if (code is 301 or 302 or 303 or 307 or 308 && resp.Headers.Location is not null)
            {
                var nextUri = resp.Headers.Location.IsAbsoluteUri
                    ? resp.Headers.Location
                    : new Uri(currentUri, resp.Headers.Location);
                resp.Dispose();
                currentUri = nextUri;
                continue;
            }

            return resp;
        }

        throw new HttpRequestException($"Too many redirects while downloading Crimson from '{url}'.");
    }

    private static async Task<FileStream> AcquireDownloadLockAsync(string lockPath, CancellationToken cancellationToken)
    {
        var deadline = DateTime.UtcNow.AddMinutes(10);
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                return new FileStream(lockPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
            }
            catch (IOException) when (DateTime.UtcNow < deadline)
            {
                await Task.Delay(250, cancellationToken).ConfigureAwait(false);
            }
        }
    }

    private static void ExtractZipSafely(string zipPath, string destinationDir)
    {
        static bool SafeRelativePath(string name) =>
            name.IndexOfAny(['\\', ':', '\0']) < 0 &&
            name.Split('/').All(part => part is not ("" or "." or ".."));

        var root = new DirectoryInfo(destinationDir);
        if (root.LinkTarget is not null || root.EnumerateFileSystemInfos().Any())
            throw new InvalidDataException("ZIP extraction requires an empty staging directory.");

        // Validate the entire layout before writing. A link cannot also be a parent
        // directory, even if the ZIP lists the children before the link itself.
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var links = new Dictionary<string, string>(StringComparer.Ordinal);
        using var archive = ZipFile.OpenRead(zipPath);
        foreach (var entry in archive.Entries)
        {
            var name = entry.FullName;
            var directory = name.EndsWith('/');
            var relative = (directory ? name[..^1] : name).Normalize();
            if (!SafeRelativePath(relative) || !names.Add(relative))
                throw new InvalidDataException("Invalid or duplicate ZIP entry.");

            var kind = (entry.ExternalAttributes >> 16) & 0xF000;
            if (kind is 0 or 0x8000 or 0x4000) continue;
            if (kind != 0xA000 || directory || entry.Length is <= 0 or > 4096 ||
                !("/" + name).Contains("/Crimson.app/Contents/Frameworks/", StringComparison.Ordinal))
                throw new InvalidDataException("Unsupported ZIP entry type or framework link.");

            using var stream = entry.Open();
            var bytes = new byte[(int)entry.Length];
            stream.ReadExactly(bytes);
            string link;
            try { link = new UTF8Encoding(false, true).GetString(bytes); }
            catch (DecoderFallbackException error) { throw new InvalidDataException("Invalid framework link encoding.", error); }
            if (!SafeRelativePath(link) || stream.ReadByte() != -1)
                throw new InvalidDataException("Invalid framework link target.");
            links.Add(name, link);
        }

        var aliases = links.Keys.Select(name => name.Normalize()).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var name in names)
            for (var i = name.IndexOf('/'); i >= 0; i = name.IndexOf('/', i + 1))
                if (aliases.Contains(name[..i]))
                    throw new InvalidDataException("ZIP entry would be written through a framework link.");

        if (OperatingSystem.IsWindows() && links.Count != 0)
            throw new InvalidDataException("A macOS framework cannot be installed on Windows.");

        foreach (var entry in archive.Entries)
        {
            var target = Path.Combine(root.FullName, entry.FullName);
            if (entry.FullName.EndsWith('/'))
            {
                Directory.CreateDirectory(target);
            }
            else
            {
                Directory.CreateDirectory(Path.GetDirectoryName(target)!);
                if (links.ContainsKey(entry.FullName)) continue;
                entry.ExtractToFile(target, overwrite: false);
                var mode = (entry.ExternalAttributes >> 16) & 0x1FF;
                if (!OperatingSystem.IsWindows() && mode != 0)
                    File.SetUnixFileMode(target, (UnixFileMode)mode);
            }
        }

        // Framework aliases may point through Versions/Current, itself a link.
        // Create all aliases last, preserving their signed relative target bytes.
        foreach (var (name, link) in links)
            File.CreateSymbolicLink(Path.Combine(root.FullName, name), link);
        foreach (var name in links.Keys)
        {
            var resolved = File.ResolveLinkTarget(Path.Combine(root.FullName, name), returnFinalTarget: true);
            if (resolved is null || !Path.Exists(resolved.FullName))
                throw new InvalidDataException("Unresolved framework link.");
        }
    }

    private static void EnsureExecutablePermissions(string binaryPath)
    {
        if (!OperatingSystem.IsWindows())
        {
            try
            {
                File.SetUnixFileMode(
                    binaryPath,
                    UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute |
                    UnixFileMode.GroupRead | UnixFileMode.GroupExecute |
                    UnixFileMode.OtherRead | UnixFileMode.OtherExecute);
            }
            catch (Exception)
            {
                // Best-effort chmod when filesystem does not support POSIX permissions.
            }
        }
    }

    // ---- Runtime Licensing, Device Binding & Update Security Parity --------

    /// <summary>Result returned by <c>POST /v1/lease</c> or <c>POST /v1/heartbeat</c>.</summary>
    public sealed record LeaseResult(string Lease, string SessionId, double RefreshAfterSec);

    /// <summary>Returns the canonical OS family string matching Python &amp; TypeScript SDKs.</summary>
    private static string CanonicalOsFamily()
    {
        if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows)) return "win32";
        if (RuntimeInformation.IsOSPlatform(OSPlatform.OSX)) return "darwin";
        return "linux";
    }

    /// <summary>Returns the canonical CPU architecture matching Python &amp; TypeScript SDKs.</summary>
    private static string CanonicalArch() => RuntimeInformation.OSArchitecture switch
    {
        Architecture.X64 => "x86_64",
        Architecture.Arm64 => "arm64",
        Architecture.X86 => "x86",
        _ => RuntimeInformation.OSArchitecture.ToString().ToLowerInvariant(),
    };

    /// <summary>
    /// Reads the OS hardware/install GUID (matching Python &amp; TypeScript SDKs)
    /// with a persistent <c>~/.crimson/device.seed</c> fallback.
    /// </summary>
    public static string GetStableHostId()
    {
        var osFam = CanonicalOsFamily();
        if (osFam == "linux")
        {
            foreach (var candidate in new[] { "/etc/machine-id", "/var/lib/dbus/machine-id" })
            {
                try
                {
                    if (File.Exists(candidate))
                    {
                        var val = File.ReadAllText(candidate).Trim().ToLowerInvariant();
                        if (val.Length >= 16) return val;
                    }
                }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
            }
        }
        else if (osFam == "darwin")
        {
            try
            {
                using var proc = Process.Start(new ProcessStartInfo
                {
                    FileName = "ioreg",
                    ArgumentList = { "-rd1", "-c", "IOPlatformExpertDevice" },
                    UseShellExecute = false,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                });
                if (proc is not null)
                {
                    var stdout = proc.StandardOutput.ReadToEnd();
                    proc.WaitForExit(3000);
                    var m = System.Text.RegularExpressions.Regex.Match(stdout, "\"IOPlatformUUID\"\\s*=\\s*\"([^\"]+)\"");
                    if (m.Success && m.Groups[1].Value.Trim().Length >= 16)
                        return m.Groups[1].Value.Trim().ToLowerInvariant();
                }
            }
            catch (Exception) { }
        }
        else if (osFam == "win32")
        {
            try
            {
                using var proc = Process.Start(new ProcessStartInfo
                {
                    FileName = "reg",
                    ArgumentList = { "query", @"HKLM\SOFTWARE\Microsoft\Cryptography", "/v", "MachineGuid" },
                    UseShellExecute = false,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                });
                if (proc is not null)
                {
                    var stdout = proc.StandardOutput.ReadToEnd();
                    proc.WaitForExit(3000);
                    var m = System.Text.RegularExpressions.Regex.Match(stdout, @"MachineGuid\s+REG_SZ\s+([0-9a-fA-F-]{16,})");
                    if (m.Success && m.Groups[1].Value.Trim().Length >= 16)
                        return m.Groups[1].Value.Trim().ToLowerInvariant();
                }
            }
            catch (Exception) { }
        }

        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var seedPath = Path.Combine(home, ".crimson", "device.seed");
        try
        {
            if (File.Exists(seedPath))
            {
                var existing = File.ReadAllText(seedPath).Trim().ToLowerInvariant();
                if (System.Text.RegularExpressions.Regex.IsMatch(existing, "^[0-9a-f]{32,64}$"))
                    return existing;
            }
        }
        catch (IOException) { }

        var seed = Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(seedPath)!);
            File.WriteAllText(seedPath, seed + "\n");
        }
        catch (Exception) { }
        return seed;
    }

    /// <summary>
    /// Computes the privacy-preserving 32-hex HMAC-SHA256 device binding matching
    /// Python <c>crimson.licensing.compute_device_id</c> and TypeScript <c>computeDeviceId</c>.
    /// </summary>
    public static string ComputeDeviceId(string licenseKey, string? hostId = null)
    {
        var trimmedKey = (licenseKey ?? string.Empty).Trim();
        var prefix = trimmedKey.Length >= 14 ? trimmedKey[..14] : (trimmedKey.Length > 0 ? trimmedKey : "crimson-anon");
        var hid = (hostId ?? GetStableHostId()).Trim().ToLowerInvariant();
        var msg = $"crimson-device-v2|{CanonicalOsFamily()}|{CanonicalArch()}|{hid}";
        using var hmac = new HMACSHA256(Encoding.UTF8.GetBytes(prefix));
        var hash = hmac.ComputeHash(Encoding.UTF8.GetBytes(msg));
        return Convert.ToHexString(hash).ToLowerInvariant()[..32];
    }

    /// <summary>Writes a lease string atomically so Chromium never reads a partial file.</summary>
    public static string WriteLeaseFileAtomic(string leaseFile, string lease)
    {
        var target = Path.GetFullPath(leaseFile);
        var dir = Path.GetDirectoryName(target)!;
        Directory.CreateDirectory(dir);
        var tmp = Path.Combine(dir, $".{Path.GetFileName(target)}.{Environment.ProcessId}.{Guid.NewGuid():N}.tmp");
        try
        {
            var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };
            if (!OperatingSystem.IsWindows())
                options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            using (var file = new FileStream(tmp, options))
                file.Write(Encoding.UTF8.GetBytes(lease.Trim() + "\n"));
            File.Move(tmp, target, overwrite: true);
            return target;
        }
        catch
        {
            if (File.Exists(tmp)) File.Delete(tmp);
            throw;
        }
    }

    /// <summary>Acquires a signed Ed25519 runtime lease via <c>POST /v1/lease</c>.</summary>
    public static async Task<LeaseResult> AcquireLeaseAsync(
        string licenseKey,
        string? licenseUrl = null,
        string? clientVersion = null,
        string? hostId = null,
        HttpClient? httpClient = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(licenseKey);
        var baseUrl = (licenseUrl ?? Environment.GetEnvironmentVariable(LicenseUrlEnvVar) ?? DefaultLicenseUrl).Trim().TrimEnd('/');
        var deviceId = ComputeDeviceId(licenseKey, hostId);
        var body = JsonSerializer.Serialize(new
        {
            device_id = deviceId,
            client_version = clientVersion,
        });
        return await PostLeaseEndpointAsync(httpClient, $"{baseUrl}/v1/lease", licenseKey.Trim(), body, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Renews an active lease via <c>POST /v1/heartbeat</c>.</summary>
    public static async Task<LeaseResult> HeartbeatLeaseAsync(
        string licenseKey,
        string sessionId,
        string? licenseUrl = null,
        string? clientVersion = null,
        string? hostId = null,
        HttpClient? httpClient = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(licenseKey);
        ArgumentException.ThrowIfNullOrWhiteSpace(sessionId);
        var baseUrl = (licenseUrl ?? Environment.GetEnvironmentVariable(LicenseUrlEnvVar) ?? DefaultLicenseUrl).Trim().TrimEnd('/');
        var deviceId = ComputeDeviceId(licenseKey, hostId);
        var body = JsonSerializer.Serialize(new
        {
            session_id = sessionId,
            device_id = deviceId,
            client_version = clientVersion,
        });
        return await PostLeaseEndpointAsync(httpClient, $"{baseUrl}/v1/heartbeat", licenseKey.Trim(), body, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Releases an active seat lease via <c>POST /v1/release</c>.</summary>
    public static async Task ReleaseLeaseAsync(
        string licenseKey,
        string sessionId,
        string? licenseUrl = null,
        string? hostId = null,
        HttpClient? httpClient = null,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(licenseKey) || string.IsNullOrWhiteSpace(sessionId)) return;
        var baseUrl = (licenseUrl ?? Environment.GetEnvironmentVariable(LicenseUrlEnvVar) ?? DefaultLicenseUrl).Trim().TrimEnd('/');
        var deviceId = ComputeDeviceId(licenseKey, hostId);
        ValidateLicenseUrl(baseUrl);
        var ownsClient = httpClient is null;
        var client = httpClient ?? CreateLicenseHttpClient();
        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Post, $"{baseUrl}/v1/release")
            {
                Content = new StringContent(JsonSerializer.Serialize(new
                {
                    session_id = sessionId,
                    device_id = deviceId,
                }), Encoding.UTF8, "application/json"),
            };
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", licenseKey.Trim());
            using var resp = await client.SendAsync(req, cancellationToken).ConfigureAwait(false);
        }
        catch (HttpRequestException) { }
        finally
        {
            if (ownsClient) client.Dispose();
        }
    }

    private static async Task<LeaseResult> PostLeaseEndpointAsync(
        HttpClient? httpClient,
        string url,
        string licenseKey,
        string jsonBody,
        CancellationToken cancellationToken)
    {
        ValidateLicenseUrl(url);
        var ownsClient = httpClient is null;
        var client = httpClient ?? CreateLicenseHttpClient();
        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Post, url)
            {
                Content = new StringContent(jsonBody, Encoding.UTF8, "application/json"),
            };
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", licenseKey);
            using var resp = await client.SendAsync(req, cancellationToken).ConfigureAwait(false);
            var text = await resp.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode)
            {
                var code = resp.StatusCode == HttpStatusCode.TooManyRequests ? "rate_limited" : "error";
                var retry = string.Empty;
                try
                {
                    using var errDoc = JsonDocument.Parse(text);
                    var data = errDoc.RootElement;
                    if (data.ValueKind == JsonValueKind.Object)
                    {
                        if (data.TryGetProperty("error", out var field) && field.ValueKind == JsonValueKind.String
                            && field.GetString() is string reported && DisplayLeaseErrorCodes.Contains(reported))
                            code = reported;
                        if (data.TryGetProperty("retry_after_sec", out var delay) && delay.ValueKind == JsonValueKind.Number
                            && delay.TryGetInt32(out var seconds) && seconds >= 0)
                            retry = $" Retry after {seconds} seconds.";
                    }
                }
                catch (JsonException) { }
                throw new InvalidOperationException($"License endpoint failed with HTTP {(int)resp.StatusCode} ({code}).{retry}");
            }
            using var doc = JsonDocument.Parse(text);
            var root = doc.RootElement;
            var lease = root.GetProperty("lease").GetString() ?? throw new InvalidOperationException("Missing 'lease' in server response.");
            var sessionId = root.TryGetProperty("session_id", out var sidProp) ? (sidProp.GetString() ?? string.Empty) : string.Empty;
            var refreshAfter = root.TryGetProperty("refresh_after_sec", out var raProp) && raProp.ValueKind == JsonValueKind.Number
                ? raProp.GetDouble()
                : 300.0;
            return new LeaseResult(lease, sessionId, Math.Max(1.0, refreshAfter));
        }
        finally
        {
            if (ownsClient) client.Dispose();
        }
    }

    private static HttpClient CreateLicenseHttpClient() => new(new HttpClientHandler
    {
        AllowAutoRedirect = false,
        UseCookies = false,
        UseDefaultCredentials = false,
    });

    private static void ValidateLicenseUrl(string url)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var endpoint) || string.IsNullOrEmpty(endpoint.Host)
            || (endpoint.Scheme != "https" && !(endpoint.Scheme == "http"
                && endpoint.Host is "127.0.0.1" or "[::1]" or "localhost"))
            || endpoint.UserInfo.Length != 0 || url.Contains('?') || url.Contains('#')
            || url.Contains('\\') || url.Any(c => char.IsControl(c) || char.IsWhiteSpace(c)))
            throw new ArgumentException("Use HTTPS or a loopback test issuer without credentials, query or fragment.");
    }

    /// <summary>
    /// Background heartbeat manager that refreshes the lease file atomically
    /// and releases the seat lease on <see cref="DisposeAsync"/>.
    /// </summary>
    public sealed class LeaseRefresher : IAsyncDisposable, IDisposable
    {
        private readonly string _licenseKey;
        private readonly string _licenseUrl;
        private readonly string _leaseFile;
        private readonly string? _clientVersion;
        private readonly string? _hostId;
        private readonly HttpClient? _httpClient;
        private readonly CancellationTokenSource _cts = new();
        private LeaseResult _current;
        private Task? _loop;
        private bool _disposed;

        public LeaseResult Current => _current;
        internal bool OwnsLeaseFile { get; init; }

        public LeaseRefresher(
            string licenseKey,
            string leaseFile,
            LeaseResult initialLease,
            string? licenseUrl = null,
            string? clientVersion = null,
            string? hostId = null,
            HttpClient? httpClient = null)
        {
            _licenseKey = licenseKey;
            _leaseFile = leaseFile;
            _current = initialLease;
            _licenseUrl = (licenseUrl ?? Environment.GetEnvironmentVariable(LicenseUrlEnvVar) ?? DefaultLicenseUrl).Trim().TrimEnd('/');
            _clientVersion = clientVersion;
            _hostId = hostId;
            _httpClient = httpClient;
            WriteLeaseFileAtomic(_leaseFile, initialLease.Lease);
        }

        public void Start()
        {
            _loop ??= Task.Run(RunLoopAsync);
        }

        private async Task RunLoopAsync()
        {
            while (!_cts.IsCancellationRequested)
            {
                try
                {
                    await Task.Delay(TimeSpan.FromSeconds(Math.Max(1.0, _current.RefreshAfterSec)), _cts.Token).ConfigureAwait(false);
                    var next = await HeartbeatLeaseAsync(_licenseKey, _current.SessionId, _licenseUrl, _clientVersion, _hostId, _httpClient, _cts.Token).ConfigureAwait(false);
                    _current = next;
                    WriteLeaseFileAtomic(_leaseFile, next.Lease);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch (Exception ex) when (TerminalLeaseErrorCodes.Any(c => ex.Message.Contains(c, StringComparison.Ordinal)))
                {
                    break;
                }
                catch
                {
                    try { await Task.Delay(TimeSpan.FromSeconds(5), _cts.Token).ConfigureAwait(false); }
                    catch (OperationCanceledException) { break; }
                }
            }
        }

        public async ValueTask DisposeAsync()
        {
            if (_disposed) return;
            _disposed = true;
            await _cts.CancelAsync().ConfigureAwait(false);
            if (_loop is not null)
            {
                try { await _loop.ConfigureAwait(false); } catch { }
            }
            try
            {
                await ReleaseLeaseAsync(_licenseKey, _current.SessionId, _licenseUrl, _hostId, _httpClient).ConfigureAwait(false);
            }
            finally
            {
                _cts.Dispose();
                if (OwnsLeaseFile) File.Delete(_leaseFile);
            }
        }

        public void Dispose() => DisposeAsync().AsTask().GetAwaiter().GetResult();
    }

    /// <summary>
    /// Prepares a licensed launch matching Python/TypeScript <c>launch_options</c>:
    /// each online browser gets a separate session and renewal file. The caller
    /// retains ownership of explicitly supplied files. Starts a background
    /// <see cref="LeaseRefresher"/>, and populates <c>CRIMSON_LEASE</c>,
    /// <c>CRIMSON_LEASE_FILE</c>, and <c>CRIMSON_DEVICE_ID</c>.
    /// </summary>
    public static async Task<(BuiltLaunchOptions Options, LeaseRefresher? Refresher)> PrepareLicensedLaunchAsync(
        LaunchOptions? options = null,
        string? leaseFile = null,
        string? licenseUrl = null,
        string? clientVersion = null,
        string? hostId = null,
        HttpClient? httpClient = null,
        CancellationToken cancellationToken = default)
    {
        options ??= new LaunchOptions();
        var mergedEnv = options.Env is not null
            ? new Dictionary<string, string>(options.Env, StringComparer.Ordinal)
            : new Dictionary<string, string>(StringComparer.Ordinal);

        var licenseKey = ResolveLicenseKey(options);
        var effectiveUrl = (licenseUrl
            ?? (mergedEnv.TryGetValue(LicenseUrlEnvVar, out var envUrl) ? envUrl : null)
            ?? Environment.GetEnvironmentVariable(LicenseUrlEnvVar)
            ?? DefaultLicenseUrl).Trim().TrimEnd('/');

        if (!string.IsNullOrEmpty(licenseKey) && !mergedEnv.ContainsKey(DeviceIdEnvVar))
        {
            mergedEnv[DeviceIdEnvVar] = ComputeDeviceId(licenseKey, hostId);
        }

        var suppliedFile = leaseFile
            ?? (mergedEnv.TryGetValue(LeaseFileEnvVar, out var lf) ? lf : null)
            ?? Environment.GetEnvironmentVariable(LeaseFileEnvVar);

        string activeLease = (mergedEnv.TryGetValue(LeaseEnvVar, out var existingEnvLease) ? existingEnvLease : null)
            ?? Environment.GetEnvironmentVariable(LeaseEnvVar)
            ?? string.Empty;
        activeLease = activeLease.Trim();
        var ownFile = suppliedFile == null && activeLease.Length == 0 && !string.IsNullOrEmpty(licenseKey);
        var targetLeaseFile = suppliedFile ?? Path.Combine(GetDefaultCacheDirectory(),
            ownFile ? $"session-{Guid.NewGuid():N}.lease" : "activated.lease");

        if (!ownFile && string.IsNullOrEmpty(activeLease) && File.Exists(targetLeaseFile))
        {
            try
            {
                var candidate = File.ReadAllText(targetLeaseFile).Trim();
                if (!string.IsNullOrEmpty(licenseKey))
                {
                    if (IsLeaseUnexpired(candidate))
                    {
                        activeLease = candidate;
                    }
                }
                else
                {
                    activeLease = candidate;
                }
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }

        if (!string.IsNullOrEmpty(activeLease) && !IsLeaseUnexpired(activeLease))
            throw new InvalidOperationException("Lease duration is invalid or expired. Request a fresh lease.");

        LeaseRefresher? refresher = null;
        if (string.IsNullOrEmpty(activeLease) && !string.IsNullOrEmpty(licenseKey))
        {
            var acquired = await AcquireLeaseAsync(
                licenseKey,
                effectiveUrl,
                clientVersion,
                hostId,
                httpClient,
                cancellationToken).ConfigureAwait(false);
            activeLease = acquired.Lease;
            try
            {
                refresher = new LeaseRefresher(licenseKey, targetLeaseFile, acquired, effectiveUrl,
                    clientVersion, hostId, httpClient) { OwnsLeaseFile = ownFile };
                refresher.Start();
            }
            catch
            {
                await ReleaseLeaseAsync(licenseKey, acquired.SessionId, effectiveUrl, hostId, httpClient).ConfigureAwait(false);
                throw;
            }
        }
        else if (!string.IsNullOrEmpty(activeLease) && !File.Exists(targetLeaseFile))
        {
            WriteLeaseFileAtomic(targetLeaseFile, activeLease);
        }

        if (!string.IsNullOrEmpty(activeLease))
        {
            mergedEnv[LeaseEnvVar] = activeLease;
            mergedEnv[LeaseFileEnvVar] = Path.GetFullPath(targetLeaseFile);
        }

        var effectiveOptions = new LaunchOptions
        {
            ExecutablePath = options.ExecutablePath,
            LicenseKey = options.LicenseKey,
            DownloadUrl = options.DownloadUrl,
            Os = options.Os,
            Headless = options.Headless,
            Proxy = options.Proxy,
            ProxyUrl = options.ProxyUrl,
            WebRtcIp = options.WebRtcIp,
            Locale = options.Locale,
            Timezone = options.Timezone,
            ExtensionPaths = options.ExtensionPaths,
            UserDataDir = options.UserDataDir,
            BlockImages = options.BlockImages,
            BlockWebRtc = options.BlockWebRtc,
            BlockWebGl = options.BlockWebGl,
            DisableCoop = options.DisableCoop,
            InstantAnimations = options.InstantAnimations,
            ShowCursor = options.ShowCursor,
            AllowAddonNewTab = options.AllowAddonNewTab,
            EnableCache = options.EnableCache,
            NativeGpu = options.NativeGpu,
            Debug = options.Debug,
            Window = options.Window,
            Config = options.Config,
            Args = options.Args,
            Env = mergedEnv,
            IKnowWhatImDoing = options.IKnowWhatImDoing,
        };
        try
        {
            return (BuildLaunchOptions(effectiveOptions), refresher);
        }
        catch
        {
            if (refresher != null) await refresher.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    private static bool IsLeaseUnexpired(string lease)
    {
        var dot = lease.IndexOf('.');
        if (dot <= 0 || lease.IndexOf('.', dot + 1) != -1) return false;
        try
        {
            var payloadBytes = Base64UrlDecode(lease[..dot]);
            using var doc = JsonDocument.Parse(payloadBytes);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object) return false;
            var iat = root.GetProperty("iat").GetInt64();
            var exp = root.GetProperty("exp").GetInt64();
            var grace = root.TryGetProperty("grace", out var gProp) ? gProp.GetInt64() : 0L;
            var offline = (root.TryGetProperty("offline_enterprise", out var flag) && flag.ValueKind == JsonValueKind.True)
                || (root.TryGetProperty("tier", out var tier) && tier.GetString() == "offline_enterprise");
            if (iat <= 0 || exp <= iat || grace < 0 || checked(exp - iat + grace) > (offline ? 2_592_000 : 86_400))
                return false;
            var now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() / 1000.0;
            return now <= checked(exp + grace);
        }
        catch
        {
            return false;
        }
    }

    /// <summary>Enforces the <c>min_safe_version</c> anti-downgrade floor.</summary>
    public static void EnforceMinSafeVersion(
        string version,
        string build = "",
        string? minSafeVersion = null,
        IEnumerable<string>? approvedVersions = null)
    {
        var floor = (minSafeVersion ?? Environment.GetEnvironmentVariable(MinSafeVersionEnvVar) ?? string.Empty).Trim();
        if (string.IsNullOrEmpty(floor)) return;
        var targetParts = ParseVersionTuple(version);
        var floorParts = ParseVersionTuple(floor);
        if (targetParts.Length == 0 || floorParts.Length == 0) return;
        if (CompareVersionTuples(targetParts, floorParts) >= 0) return;

        var full = string.IsNullOrEmpty(build) ? version : $"{version}-{build}";
        var allowed = approvedVersions is null
            ? new HashSet<string>(StringComparer.Ordinal)
            : new HashSet<string>(approvedVersions, StringComparer.Ordinal);
        if (allowed.Contains(version) || allowed.Contains(full)) return;

        throw new InvalidOperationException(
            $"Refusing downgrade to Crimson {full}: below min_safe_version {floor} (not in approved_versions allowlist).");
    }

    /// <summary>Verifies a file's SHA-256 digest and deletes the file on mismatch.</summary>
    public static void VerifyFileSha256(string filePath, string expectedSha256Hex)
    {
        using var stream = File.OpenRead(filePath);
        var actual = Convert.ToHexString(SHA256.HashData(stream)).ToLowerInvariant();
        var expected = expectedSha256Hex.Trim().ToLowerInvariant();
        if (!string.Equals(actual, expected, StringComparison.Ordinal))
        {
            stream.Dispose();
            try { File.Delete(filePath); } catch { }
            throw new InvalidDataException($"SHA-256 mismatch for '{filePath}': expected {expected}, got {actual}.");
        }
    }

    private static int[] ParseVersionTuple(string version)
    {
        var head = version.Trim().Split('-', 2)[0];
        var parts = new List<int>();
        foreach (var seg in head.Split('.'))
        {
            if (int.TryParse(seg, out var num)) parts.Add(num);
            else break;
        }
        return [.. parts];
    }

    private static int CompareVersionTuples(int[] a, int[] b)
    {
        var len = Math.Max(a.Length, b.Length);
        for (var i = 0; i < len; i++)
        {
            var x = i < a.Length ? a[i] : 0;
            var y = i < b.Length ? b[i] : 0;
            if (x != y) return x.CompareTo(y);
        }
        return 0;
    }

    private static async Task<(string? Sha256, bool Resumed)> DownloadWithResumeAsync(
        HttpClient http,
        string url,
        string partPath,
        string? licenseKey,
        CancellationToken cancellationToken)
    {
        long offset = File.Exists(partPath) ? new FileInfo(partPath).Length : 0;
        for (var attempt = 0; attempt < 2; attempt++)
        {
            var range = offset > 0 ? new RangeHeaderValue(offset, null) : null;
            using var resp = await SendWithSafeRedirectsAsync(http, url, licenseKey, cancellationToken, range).ConfigureAwait(false);
            if (offset > 0 && resp.StatusCode == HttpStatusCode.RequestedRangeNotSatisfiable)
            {
                try { File.Delete(partPath); } catch { }
                offset = 0;
                continue;
            }
            resp.EnsureSuccessStatusCode();
            var resumed = offset > 0 && resp.StatusCode == HttpStatusCode.PartialContent;
            await using var netStream = await resp.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
            await using var fileStream = new FileStream(partPath, resumed ? FileMode.Append : FileMode.Create, FileAccess.Write, FileShare.None);
            await netStream.CopyToAsync(fileStream, cancellationToken).ConfigureAwait(false);
            return (null, resumed);
        }
        throw new HttpRequestException($"Failed to resume download from '{url}'.");
    }

    /// <summary>
    /// Verifies the configured release signature and enforces <c>min_safe_version</c>.
    /// </summary>
    public static void VerifyReleaseManifest(
        string manifestJson,
        string? targetVersion = null,
        string? targetBuild = null,
        string? pubkeyHex = null,
        Func<byte[], byte[], byte[], bool>? ed25519Verifier = null)
    {
        using var doc = JsonDocument.Parse(manifestJson);
        var root = doc.RootElement;
        if (root.ValueKind != JsonValueKind.Object)
            throw new InvalidDataException("Release manifest must be a JSON object.");

        var effectivePub = (pubkeyHex ?? Environment.GetEnvironmentVariable(ManifestPubkeyEnvVar)
            ?? string.Empty).Trim();
        var sigB64 = root.TryGetProperty("manifest_sig", out var sigProp) && sigProp.ValueKind == JsonValueKind.String
            ? (sigProp.GetString() ?? string.Empty).Trim()
            : string.Empty;

        if (string.IsNullOrEmpty(sigB64) && !string.IsNullOrEmpty(effectivePub))
            throw new InvalidDataException("Release manifest is unsigned (missing manifest_sig) with a configured verification key.");

        if (!string.IsNullOrEmpty(sigB64) && !string.IsNullOrEmpty(effectivePub))
        {
            var pubBytes = Convert.FromHexString(effectivePub);
            var sigBytes = Base64UrlDecode(sigB64);
            // Match the packager's sorted compact JSON, including nested asset metadata.
            static object Sorted(JsonElement value) => value.ValueKind switch
            {
                JsonValueKind.Object => value.EnumerateObject().OrderBy(p => p.Name, StringComparer.Ordinal)
                    .ToDictionary(p => p.Name, p => Sorted(p.Value)),
                JsonValueKind.Array => value.EnumerateArray().Select(Sorted).ToArray(),
                _ => value
            };
            var unsigned = root.EnumerateObject().Where(p => p.Name != "manifest_sig")
                .OrderBy(p => p.Name, StringComparer.Ordinal).ToDictionary(p => p.Name, p => Sorted(p.Value));
            var canonical = JsonSerializer.SerializeToUtf8Bytes(unsigned);
            ed25519Verifier ??= static (key, data, signature) =>
                Org.BouncyCastle.Math.EC.Rfc8032.Ed25519.Verify(signature, 0, key, 0, data, 0, data.Length);
            if (pubBytes.Length != 32 || sigBytes.Length != 64 || !ed25519Verifier(pubBytes, canonical, sigBytes))
                throw new InvalidDataException("Release manifest Ed25519 signature verification failed.");
        }

        if (!string.IsNullOrWhiteSpace(targetVersion))
        {
            var floor = root.TryGetProperty("min_safe_version", out var fProp) && fProp.ValueKind == JsonValueKind.String
                ? fProp.GetString()
                : null;
            List<string>? approved = null;
            if (root.TryGetProperty("approved_versions", out var aProp) && aProp.ValueKind == JsonValueKind.Array)
            {
                approved = aProp.EnumerateArray()
                    .Where(e => e.ValueKind == JsonValueKind.String)
                    .Select(e => e.GetString()!)
                    .ToList();
            }
            EnforceMinSafeVersion(targetVersion!, targetBuild ?? string.Empty, floor, approved);
        }
    }

    private static byte[] Base64UrlDecode(string text)
    {
        var padded = text.Replace('-', '+').Replace('_', '/');
        var mod = padded.Length % 4;
        if (mod > 0) padded += new string('=', 4 - mod);
        return Convert.FromBase64String(padded);
    }
}
