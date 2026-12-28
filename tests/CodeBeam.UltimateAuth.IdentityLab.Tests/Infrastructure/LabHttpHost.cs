using CodeBeam.UltimateAuth.Core.Defaults;
using CodeBeam.UltimateAuth.IdentityLab.Authorization;
using CodeBeam.UltimateAuth.IdentityLab.Endpoints;
using CodeBeam.UltimateAuth.IdentityLab.Services;
using CodeBeam.UltimateAuth.Server.Abstractions;
using CodeBeam.UltimateAuth.Server.Contracts;
using CodeBeam.UltimateAuth.Server.Extensions;
using CodeBeam.UltimateAuth.Server.Infrastructure;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.Tokens;
using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;

namespace CodeBeam.UltimateAuth.IdentityLab.Tests.Infrastructure;

internal sealed class LabHttpHost(WebApplication app) : IAsyncDisposable
{
    private int _disposed;

    public IServiceProvider Services => app.Services;
    public static async Task<LabHttpHost> CreateAsync(
        LabDatabase database, Action<IServiceCollection>? configureServices = null)
    {
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        LabRuntime.ConfigureServices(builder.Services, database);

        var key = new SymmetricSecurityKey(RandomNumberGenerator.GetBytes(32))
        {
            KeyId = "identitylab-test-key"
        };

        builder.Services.AddSingleton<IJwtSigningKeyProvider>(new TestJwtSigningKeyProvider(key));
        builder.Services.AddSingleton<IJwtVerificationKeyProvider>(new StaticJwtVerificationKeyProvider([key]));

        builder.Services.AddDataProtection().UseEphemeralDataProtectionProvider();
        builder.Services.AddScoped<LabAccessContextProvider>();
        builder.Services.AddScoped<LabManagementAuthorizationFilter>();
        builder.Services.AddScoped<LabAdminAuthorizationFilter>();
        builder.Services.AddScoped<ILabAdminGuard, LabAdminGuard>();
        builder.Services.AddScoped<SandboxService>();
        builder.Services.AddScoped<SandboxAdminService>();
        builder.Services.AddScoped<SandboxAccessService>();
        builder.Services.AddScoped<LabUserProvisioningService>();
        builder.Services.AddScoped<SandboxUserService>();
        builder.Services.AddScoped<ActivityLogService>();
        builder.Services.AddScoped<LabRepairService>();
        builder.Services.AddScoped<LabOwnerRepairService>();
        builder.Services.AddScoped<LabDemoRoleService>();
        builder.Services.AddScoped<LabDemoStoreService>();
        // SandboxUserService's delete path uses the SDK; these tests never invoke it.
        builder.Services.AddSingleton(Moq.Mock.Of<CodeBeam.UltimateAuth.Client.IUAuthClient>());
        configureServices?.Invoke(builder.Services);
        var app = builder.Build();
        var startAttempted = false;
        try
        {
            app.UseDeveloperExceptionPage();
            app.UseUltimateAuthWithAspNetCore();
            app.UseAntiforgery();
            app.MapUltimateAuthEndpoints();
            app.MapLabManagementEndpoints();
            app.MapLabAdminEndpoints();
            await LabRuntime.SeedAsync(app.Services);
            startAttempted = true;
            await app.StartAsync();
            return new(app);
        }
        catch (Exception failure)
        {
            await StopAndDisposeAsync(app, startAttempted, failure);
            throw;
        }
    }

    public HttpClient Browser(string? device = "identitylab-browser")
    {
        var address = new Uri(app.Urls.Single());
        var client = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false, CookieContainer = new CookieContainer() });
        try
        {
            client.BaseAddress = address;
            client.DefaultRequestHeaders.Add("X-UAuth-ApplicationProfile", "BlazorServer");
            if (device is not null)
                client.DefaultRequestHeaders.Add("X-UDID", device);
            return client;
        }
        catch (Exception failure)
        {
            try
            {
                client.Dispose();
            }
            catch (Exception cleanupFailure)
            {
                failure.Data["BrowserClientDisposal"] = cleanupFailure;
            }

            throw;
        }
    }

    public static async Task<HttpResponseMessage> PostAsync(HttpClient client, string path, object? payload = null)
    {
        var ct = TestContext.Current.CancellationToken;
        using var tokenResponse = await client.GetAsync("/auth/antiforgery/token", ct);
        Assert.True(tokenResponse.IsSuccessStatusCode, await tokenResponse.Content.ReadAsStringAsync(ct));
        var token = await tokenResponse.Content.ReadFromJsonAsync<Token>(ct);
        using var request = new HttpRequestMessage(HttpMethod.Post, path) { Content = JsonContent.Create(payload ?? new { }) };
        request.Headers.Add(token!.HeaderName, token.RequestToken);
        return await client.SendAsync(request, ct);
    }

    public static async Task<string> LoginAsync(HttpClient client, string identifier, string secret)
    {
        using var response = await PostAsync(client, "/auth/login", new { identifier, secret });
        Assert.True(response.StatusCode == HttpStatusCode.Found,
            $"Login returned {response.StatusCode}: {await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken)}");
        var session = response.Headers.GetValues("Set-Cookie").Select(x => x.Split(';', 2)[0]).Single(x => x.StartsWith(UAuthConstants.Cookies.SessionId));
        // Kestrel is HTTP in this fixture; explicitly send the Secure session cookie,
        // as the repository's other HTTP integration clients do. Production stays Secure.
        client.DefaultRequestHeaders.Remove("Cookie");
        client.DefaultRequestHeaders.Add("Cookie", session);
        return session;
    }

    private sealed record Token(string HeaderName, string RequestToken);
    public ValueTask DisposeAsync()
        => Interlocked.Exchange(ref _disposed, 1) == 0
            ? StopAndDisposeAsync(app, stop: true)
            : ValueTask.CompletedTask;

    private static async ValueTask StopAndDisposeAsync(WebApplication app, bool stop, Exception? failure = null)
    {
        try
        {
            if (stop)
                await app.StopAsync();
        }
        catch (Exception stopFailure)
        {
            if (failure is null)
            {
                await LabTestCleanup.DisposeAfterFailureAsync(app, stopFailure, "LabApplicationDisposal");
                throw;
            }

            failure.Data["LabApplicationStop"] = stopFailure;
        }

        if (failure is null)
            await app.DisposeAsync();
        else
            await LabTestCleanup.DisposeAfterFailureAsync(app, failure, "LabApplicationDisposal");
    }

    private sealed class TestJwtSigningKeyProvider(SymmetricSecurityKey key) : IJwtSigningKeyProvider
    {
        public JwtSigningKey Resolve(string? keyId)
        {
            if (keyId is not null && !string.Equals(keyId, key.KeyId, StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"Unknown JWT signing key ID: '{keyId}'.");
            }

            return new JwtSigningKey
            {
                KeyId = key.KeyId!,
                Algorithm = SecurityAlgorithms.HmacSha256,
                Key = key
            };
        }
    }
}
