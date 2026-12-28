using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Crimson;

var failures = new List<string>();
await Check("browser environment excludes launcher credentials", () =>
{
    Environment.SetEnvironmentVariable("CRIMSON_LICENSE_KEY", "fixture-account-key");
    Environment.SetEnvironmentVariable("AUDIT_SECRET", "fixture-secret");
    var built = CrimsonLauncher.BuildLaunchOptions(new LaunchOptions
    {
        ExecutablePath = Environment.ProcessPath,
        LicenseKey = "fixture-account-key",
        Env = new Dictionary<string, string>
        {
            ["CRIMSON_LICENSE_KEY"] = "fixture-override",
            ["CRIMSON_LICENSE_URL"] = "https://issuer.example",
            ["CRIMSON_LEASE"] = "fixture-lease",
            ["APP_TOKEN"] = "fixture-token",
            ["APP_SETTING"] = "fixture-setting",
        },
    });
    Require(!built.Env.ContainsKey("CRIMSON_LICENSE_KEY"));
    Require(!built.Env.ContainsKey("CRIMSON_LICENSE_URL"));
    Require(!built.Env.ContainsKey("AUDIT_SECRET"));
    Require(!built.Env.ContainsKey("APP_TOKEN"));
    Require(built.Env["CRIMSON_LEASE"] == "fixture-lease");
    Require(built.Env["APP_SETTING"] == "fixture-setting");
    return Task.CompletedTask;
});

foreach (var operation in new[] { "acquire", "heartbeat", "release" })
{
    await Check($"{operation} rejects credential redirects", async () =>
    {
        using var listener = new HttpListener();
        using var port = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
        port.Start();
        var endpoint = $"http://127.0.0.1:{((IPEndPoint)port.LocalEndpoint).Port}";
        port.Stop();
        listener.Prefixes.Add(endpoint + "/");
        listener.Start();
        var received = new List<string>();
        var bodyContainsAccountKey = false;
        var serve = Task.Run(async () =>
        {
            try
            {
                while (listener.IsListening)
                {
                    var context = await listener.GetContextAsync();
                    using var reader = new StreamReader(context.Request.InputStream);
                    var body = await reader.ReadToEndAsync();
                    received.Add(context.Request.RawUrl ?? "");
                    bodyContainsAccountKey |= body.Contains("fixture-account-key", StringComparison.Ordinal);
                    context.Response.StatusCode = 307;
                    context.Response.RedirectLocation = endpoint + "/sink";
                    context.Response.Close();
                }
            }
            catch (HttpListenerException) when (!listener.IsListening) { }
            catch (ObjectDisposedException) when (!listener.IsListening) { }
        });
        try
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            try
            {
                switch (operation)
                {
                    case "acquire":
                        await CrimsonLauncher.AcquireLeaseAsync("fixture-account-key", endpoint,
                            hostId: "fixture-host", cancellationToken: timeout.Token);
                        throw new Exception("Redirect accepted");
                    case "heartbeat":
                        await CrimsonLauncher.HeartbeatLeaseAsync("fixture-account-key", "fixture-session", endpoint,
                            hostId: "fixture-host", cancellationToken: timeout.Token);
                        throw new Exception("Redirect accepted");
                    default:
                        await CrimsonLauncher.ReleaseLeaseAsync("fixture-account-key", "fixture-session", endpoint,
                            hostId: "fixture-host", cancellationToken: timeout.Token);
                        break;
                }
            }
            catch (InvalidOperationException) { }
        }
        finally
        {
            listener.Stop();
            await serve;
        }
        Require(received.Count == 1 && received[0] != "/sink");
        Require(!bodyContainsAccountKey);
    });
}

foreach (var url in new[] { "http://issuer.example", "https://user:password@issuer.example", "https://issuer.example?key=value" })
{
    await Check("issuer address rejected before transport", async () =>
    {
        using var handler = new CountingHandler();
        using var client = new HttpClient(handler);
        try
        {
            await CrimsonLauncher.AcquireLeaseAsync("fixture-account-key", url,
                hostId: "fixture-host", httpClient: client);
        }
        catch (ArgumentException) { }
        catch (InvalidOperationException) { }
        Require(handler.Calls == 0);
    });
}

await Check("terminal renewal errors retain their code and redact response data", async () =>
{
    using var handler = new CountingHandler { Body = "{\"error\":\"license_revoked\",\"message\":\"fixture-secret\"}" };
    using var client = new HttpClient(handler);
    try
    {
        await CrimsonLauncher.HeartbeatLeaseAsync("fixture-account-key", "session", "https://issuer.example",
            hostId: "fixture-host", httpClient: client);
        throw new Exception("Rejected renewal accepted");
    }
    catch (InvalidOperationException error)
    {
        Require(error.Message.Contains("license_revoked", StringComparison.Ordinal));
        Require(!error.Message.Contains("fixture-secret", StringComparison.Ordinal));
    }
});

await Check("download credentials stay on the configured origin", async () =>
{
    using var handler = new CountingHandler();
    using var client = new HttpClient(handler) { BaseAddress = new Uri("https://license.crimsonbrowser.com/v1/download") };
    var send = typeof(CrimsonLauncher).GetMethod("SendWithSafeRedirectsAsync",
        System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static)
        ?? throw new Exception("Missing download transport");
    foreach (var url in new[] { "https://unrelated.example/asset", "https://trusted.example:8443/asset", "http://trusted.example/asset" })
    {
        using var response = await (Task<HttpResponseMessage>)send.Invoke(null,
            [client, url, "fixture-account-key", CancellationToken.None, null])!;
        Require(handler.Authorization == null);
    }
    Require(handler.Authorization == null);
    using var authorized = await (Task<HttpResponseMessage>)send.Invoke(null,
        [client, "https://license.crimsonbrowser.com/v1/download/asset", "fixture-account-key", CancellationToken.None, null])!;
    Require(handler.Authorization == "Bearer fixture-account-key");
});

await Check("untrusted TLS receives zero application bytes", async () =>
{
    using var key = RSA.Create(2048);
    var request = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
    using var listener = new TcpListener(IPAddress.Loopback, 0);
    listener.Start();
    using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
    var bytes = 0;
    var server = Task.Run(async () =>
    {
        using var socket = await listener.AcceptTcpClientAsync(timeout.Token);
        using var tls = new SslStream(socket.GetStream());
        try
        {
            await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions { ServerCertificate = certificate }, timeout.Token);
            bytes = await tls.ReadAsync(new byte[4096], timeout.Token);
        }
        catch (AuthenticationException) { }
        catch (IOException) { }
    });
    try
    {
        await CrimsonLauncher.AcquireLeaseAsync("fixture-account-key",
            $"https://127.0.0.1:{((IPEndPoint)listener.LocalEndpoint).Port}", hostId: "fixture-host",
            cancellationToken: timeout.Token);
        throw new Exception("Untrusted TLS accepted");
    }
    catch (HttpRequestException) { }
    await server;
    Require(bytes == 0);
});

Environment.ExitCode = failures.Count == 0 ? 0 : 1;
Console.WriteLine($"Failures {failures.Count}");

async Task Check(string name, Func<Task> test)
{
    try { await test(); Console.WriteLine($"PASS {name}"); }
    catch (Exception error) { failures.Add(name); Console.WriteLine($"FAIL {name} ({error.GetType().Name}: {error.Message})"); }
}

void Require(bool condition)
{
    if (!condition) throw new Exception("Security assertion failed");
}

sealed class CountingHandler : HttpMessageHandler
{
    public int Calls { get; private set; }
    public string Body { get; init; } = "{}";
    public string? Authorization { get; private set; }
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        Calls++;
        Authorization = request.Headers.Authorization?.ToString();
        return Task.FromResult(new HttpResponseMessage(HttpStatusCode.Forbidden) { Content = new StringContent(Body) });
    }
}
