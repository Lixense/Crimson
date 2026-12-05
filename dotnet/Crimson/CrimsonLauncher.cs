using System.Collections;
using System.Diagnostics;
using System.IO.Compression;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;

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
    public const string DownloadUrlEnvVar = "CRIMSON_DOWNLOAD_URL";
    public const string DefaultReleaseApiUrl = "https://api.github.com/repos/Lixense/Crimson/releases/latest";
    public const string WebRtcBlockSwitch = "--force-webrtc-ip-handling-policy=disable_non_proxied_udp";

    private static readonly string[] GpuConfigPrefixes = ["webGl:", "webGl2:", "webGpu:"];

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
        "--disable-blink-features=AutomationControlled",
    ];

    /// <summary>Default Playwright switches stripped to avoid automation tells.</summary>
    public static readonly IReadOnlyList<string> IgnoredDefaultArgs =
    [
        "--enable-automation",
        "--disable-extensions",
        "--disable-popup-blocking",
        "--disable-ipc-flooding-protection",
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
        "ThirdPartyStoragePartitioning",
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
        "SpareRendererForSitePerProcess",
        "BackForwardCache",
        "Prerender2",
        "PreloadMediaEngagementData",
        "BackgroundTracing",
        "OptimizationGuideModelDownloading",
        "OptimizationGuideOnDeviceModel",
        "OptimizationTargetPrediction",
        "HistoryEmbeddings",
        "AutofillServerCommunication",
        "InterestFeedContentSuggestions",
        "CertificateTransparencyComponentUpdater",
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
    /// Resolves the license key from <see cref="LaunchOptions.LicenseKey"/> or
    /// <c>CRIMSON_LICENSE_KEY</c>.
    /// </summary>
    public static string? ResolveLicenseKey(LaunchOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (!string.IsNullOrWhiteSpace(options.LicenseKey))
        {
            return options.LicenseKey.Trim();
        }

        var fromEnv = Environment.GetEnvironmentVariable(LicenseKeyEnvVar);
        return string.IsNullOrWhiteSpace(fromEnv) ? null : fromEnv.Trim();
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
            var found = FindBinaryInDirectory(dir);
            if (found is not null)
            {
                return found;
            }
        }

        return null;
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
        using var handler = new HttpClientHandler { AllowAutoRedirect = false };
        using var http = new HttpClient(handler);
        http.DefaultRequestHeaders.UserAgent.ParseAdd("CrimsonBrowser-DotNet/0.2.0");

        var assetUrl = await ResolveAssetUrlAsync(http, downloadUrl, licenseKey, cancellationToken).ConfigureAwait(false);
        var stagingDir = Path.Combine(root, $".staging-{Guid.NewGuid():N}");
        var zipPath = Path.Combine(root, $".download-{Guid.NewGuid():N}.zip");
        Directory.CreateDirectory(stagingDir);

        try
        {
            using (var resp = await SendWithSafeRedirectsAsync(http, assetUrl, licenseKey, cancellationToken).ConfigureAwait(false))
            {
                resp.EnsureSuccessStatusCode();
                await using var netStream = await resp.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
                await using var fileStream = new FileStream(zipPath, FileMode.Create, FileAccess.Write, FileShare.None);
                await netStream.CopyToAsync(fileStream, cancellationToken).ConfigureAwait(false);
            }

            ExtractZipSafely(zipPath, stagingDir);
            ClearQuarantineAndMotw(stagingDir);

            var targetDir = Path.Combine(root, "versions", "downloaded");
            if (Directory.Exists(targetDir))
            {
                Directory.Delete(targetDir, recursive: true);
            }

            Directory.CreateDirectory(Path.GetDirectoryName(targetDir)!);
            Directory.Move(stagingDir, targetDir);

            var installedBinary = FindBinaryInDirectory(targetDir)
                ?? throw new InvalidOperationException($"Downloaded archive did not contain a Crimson binary under '{targetDir}'.");
            EnsureExecutablePermissions(installedBinary);
            return installedBinary;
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
            if (entry.Key is string key && entry.Value is string val)
            {
                env[key] = val;
            }
        }

        if (options.Env is not null)
        {
            foreach (var (key, value) in options.Env)
            {
                env[key] = value;
            }
        }

        var licenseKey = ResolveLicenseKey(options);
        if (!string.IsNullOrEmpty(licenseKey))
        {
            env[LicenseKeyEnvVar] = licenseKey;
        }

        var downloadUrl = ResolveDownloadUrl(options);
        if (!string.IsNullOrEmpty(downloadUrl))
        {
            env[DownloadUrlEnvVar] = downloadUrl;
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

    private static async Task<string> ResolveAssetUrlAsync(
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
                return trimmed;
            }
        }

        var apiUrl = string.IsNullOrWhiteSpace(downloadUrl)
            ? DefaultReleaseApiUrl
            : downloadUrl.Trim();
        var suffix = GetPlatformAssetSuffix();

        using var resp = await SendWithSafeRedirectsAsync(http, apiUrl, licenseKey, cancellationToken).ConfigureAwait(false);
        resp.EnsureSuccessStatusCode();
        await using var stream = await resp.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        using var doc = await JsonDocument.ParseAsync(stream, cancellationToken: cancellationToken).ConfigureAwait(false);

        if (doc.RootElement.TryGetProperty("assets", out var assets) && assets.ValueKind == JsonValueKind.Array)
        {
            foreach (var asset in assets.EnumerateArray())
            {
                var name = asset.TryGetProperty("name", out var n) ? n.GetString() : null;
                var url = asset.TryGetProperty("browser_download_url", out var u) ? u.GetString() : null;
                if (!string.IsNullOrEmpty(name) && !string.IsNullOrEmpty(url)
                    && name.StartsWith("crimson-", StringComparison.OrdinalIgnoreCase)
                    && name.EndsWith(suffix, StringComparison.OrdinalIgnoreCase))
                {
                    return url;
                }
            }
        }

        throw new InvalidOperationException($"No Crimson release asset matching '*{suffix}' found at '{apiUrl}'.");
    }

    private static async Task<HttpResponseMessage> SendWithSafeRedirectsAsync(
        HttpClient http,
        string url,
        string? licenseKey,
        CancellationToken cancellationToken)
    {
        var currentUri = new Uri(url);
        var originalHost = currentUri.Host;
        const int maxRedirects = 8;

        for (var i = 0; i <= maxRedirects; i++)
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, currentUri);
            req.Headers.Accept.ParseAdd("application/vnd.github+json, application/octet-stream, */*");

            // Strip Authorization header on cross-host redirects (e.g. GitHub/CDN -> S3/Azure Blob).
            if (!string.IsNullOrEmpty(licenseKey)
                && string.Equals(currentUri.Host, originalHost, StringComparison.OrdinalIgnoreCase))
            {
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
        var destFull = Path.GetFullPath(destinationDir);
        if (!destFull.EndsWith(Path.DirectorySeparatorChar))
        {
            destFull += Path.DirectorySeparatorChar;
        }

        using var archive = ZipFile.OpenRead(zipPath);
        foreach (var entry in archive.Entries)
        {
            var target = Path.GetFullPath(Path.Combine(destFull, entry.FullName));
            if (!target.StartsWith(destFull, StringComparison.Ordinal))
            {
                throw new InvalidDataException($"Archive entry '{entry.FullName}' escapes extraction directory.");
            }

            if (string.IsNullOrEmpty(entry.Name))
            {
                Directory.CreateDirectory(target);
            }
            else
            {
                Directory.CreateDirectory(Path.GetDirectoryName(target)!);
                entry.ExtractToFile(target, overwrite: true);
            }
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

    private static void ClearQuarantineAndMotw(string installDir)
    {
        if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
        {
            foreach (var file in Directory.EnumerateFiles(installDir, "*", SearchOption.AllDirectories))
            {
                if (file.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
                    || file.EndsWith(".dll", StringComparison.OrdinalIgnoreCase))
                {
                    try
                    {
                        File.Delete(file + ":Zone.Identifier");
                    }
                    catch (IOException)
                    {
                        // Ignore when Mark-of-the-Web ADS is absent.
                    }
                    catch (UnauthorizedAccessException)
                    {
                        // Best-effort cleanup.
                    }
                }
            }
        }
        else if (RuntimeInformation.IsOSPlatform(OSPlatform.OSX))
        {
            try
            {
                using var proc = Process.Start(new ProcessStartInfo
                {
                    FileName = "xattr",
                    ArgumentList = { "-dr", "com.apple.quarantine", installDir },
                    UseShellExecute = false,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                });
                proc?.WaitForExit(15_000);
            }
            catch (Exception)
            {
                // Best-effort cleanup when xattr is unavailable.
            }
        }
    }
}
