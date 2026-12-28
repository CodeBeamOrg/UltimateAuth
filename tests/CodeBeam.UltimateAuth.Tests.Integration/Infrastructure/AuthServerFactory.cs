using CodeBeam.UltimateAuth.Authorization;
using CodeBeam.UltimateAuth.Authorization.Contracts;
using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Defaults;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.Core.Options;
using CodeBeam.UltimateAuth.Credentials.Contracts;
using CodeBeam.UltimateAuth.Credentials.Reference;
using CodeBeam.UltimateAuth.Server.Domain;
using CodeBeam.UltimateAuth.Server.Infrastructure;
using CodeBeam.UltimateAuth.Server.Options;
using CodeBeam.UltimateAuth.Tests.Infrastructure.Time;
using CodeBeam.UltimateAuth.Users.Contracts;
using CodeBeam.UltimateAuth.Users.Reference;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace CodeBeam.UltimateAuth.Tests.Integration.Infrastructure;

public class AuthServerFactory : WebApplicationFactory<Program>
{
    private readonly Action<UAuthServerOptions>? _configureServer;
    private readonly Action<IServiceCollection>? _configureServices;

    internal const string SampleClientOrigin = "https://localhost:6130";

    public ManualClock Clock { get; } = new();

    public AuthServerFactory()
    {
    }

    private AuthServerFactory(Action<UAuthServerOptions>? configureServer, Action<IServiceCollection>? configureServices)
    {
        _configureServer = configureServer;
        _configureServices = configureServices;
    }

    public static AuthServerFactory CreateWithServices(Action<IServiceCollection> configureServices)
    {
        ArgumentNullException.ThrowIfNull(configureServices);

        return new AuthServerFactory(configureServer: null, configureServices);
    }

    public static AuthServerFactory Create(Action<UAuthServerOptions> configureServer)
    {
        ArgumentNullException.ThrowIfNull(configureServer);

        return new AuthServerFactory(configureServer, configureServices: null);
    }

    public static AuthServerFactory Create(Action<UAuthServerOptions>? configureServer, Action<IServiceCollection>? configureServices)
    {
        return new AuthServerFactory(configureServer, configureServices);
    }

    internal static AuthServerFactory CreateForMode(
        UAuthMode mode,
        Action<UAuthServerOptions>? configureServer = null,
        Action<IServiceCollection>? configureServices = null)
        => Create(options =>
        {
            options.AuthMode = mode;
            configureServer?.Invoke(options);
        }, configureServices);

    // The caller receives a fresh client that exposes redirects and manages its own cookies.
    // Null header values leave the corresponding request header absent.
    internal HttpClient CreateManualCookieClient(
        string? deviceId,
        string? origin,
        string? applicationProfile = null,
        Uri? baseAddress = null)
    {
        var options = new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
            HandleCookies = false
        };

        if (baseAddress is not null)
            options.BaseAddress = baseAddress;

        var client = CreateClient(options);
        try
        {
            if (origin is not null)
                client.DefaultRequestHeaders.Add("Origin", origin);
            if (deviceId is not null)
                client.DefaultRequestHeaders.Add(UAuthConstants.Headers.DeviceId, deviceId);
            if (applicationProfile is not null)
                client.DefaultRequestHeaders.Add(UAuthConstants.Headers.ApplicationProfile, applicationProfile);

            return client;
        }
        catch
        {
            client.Dispose();
            throw;
        }
    }

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment("Development");

        builder.ConfigureServices(services =>
        {
            services.RemoveAll<IClock>();
            services.AddSingleton<IClock>(Clock);

            // Apply the sample business-flow defaults before any scenario overrides, including DI overrides.
            services.PostConfigure<UAuthServerOptions>(ApplyBusinessFlowDefaults);

            if (_configureServer is not null)
            {
                services.PostConfigure<UAuthServerOptions>(options => _configureServer(options));
            }

            _configureServices?.Invoke(services);
        });
    }

    private static void ApplyBusinessFlowDefaults(UAuthServerOptions options)
    {
        options.Transport.Default = SurrogateTransport.Cookie;
        options.RateLimiting.Enabled = false;
        options.Login.IncludeFailureDetails = false;
        options.DeviceLimits.MaxDevices = null;
        options.DeviceLimits.TypeLimits.Clear();
    }

    internal async Task<IntegrationTestUser> CreateLoginUserAsync(string? identifier = null, string? secret = null, TenantKey? tenant = null, CancellationToken ct = default)
    {
        using var scope = Services.CreateScope();

        var services = scope.ServiceProvider;

        var lifecycleFactory =
            services.GetRequiredService<IUserLifecycleStoreFactory>();

        var identifierFactory =
            services.GetRequiredService<IUserIdentifierStoreFactory>();

        var credentialFactory =
            services.GetRequiredService<IPasswordCredentialStoreFactory>();

        var normalizer =
            services.GetRequiredService<IIdentifierNormalizer>();

        var hasher =
            services.GetRequiredService<IUAuthPasswordHasher>();

        var clock =
            services.GetRequiredService<IClock>();

        var effectiveTenant =
            tenant ?? TenantKeys.Single;

        var userKey =
            UserKey.New();

        identifier ??=
            $"test-{Guid.NewGuid():N}";

        secret ??=
            $"Test-{Guid.NewGuid():N}!";

        var now =
            clock.UtcNow;

        var lifecycleStore =
            lifecycleFactory.Create(effectiveTenant);

        var identifierStore =
            identifierFactory.Create(effectiveTenant);

        var credentialStore =
            credentialFactory.Create(effectiveTenant);

        await lifecycleStore.AddAsync(
            UserLifecycle.Create(
                effectiveTenant,
                userKey,
                now),
            ct);

        var normalized =
            normalizer
                .Normalize(
                    UserIdentifierType.Username,
                    identifier)
                .Normalized;

        await identifierStore.AddAsync(
            UserIdentifier.Create(
                Guid.NewGuid(),
                effectiveTenant,
                userKey,
                UserIdentifierType.Username,
                identifier,
                normalized,
                now,
                isPrimary: true,
                verifiedAt: now),
            ct);

        await credentialStore.AddAsync(
            PasswordCredential.Create(
                Guid.NewGuid(),
                effectiveTenant,
                userKey,
                hasher.Hash(secret),
                CredentialSecurityState.Active(),
                new CredentialMetadata(),
                now),
            ct);

        return new IntegrationTestUser(
            userKey,
            identifier,
            secret);
    }

    internal async Task GrantPermissionsAsync(UserKey userKey, IEnumerable<string> permissions, CancellationToken ct = default)
    {
        using var scope = Services.CreateScope();

        var services = scope.ServiceProvider;

        var roleStoreFactory =
            services.GetRequiredService<IRoleStoreFactory>();

        var userRoleStoreFactory =
            services.GetRequiredService<IUserRoleStoreFactory>();

        var clock =
            services.GetRequiredService<IClock>();

        var tenant = TenantKeys.Single;
        var now = clock.UtcNow;

        var roleStore = roleStoreFactory.Create(tenant);
        var userRoleStore = userRoleStoreFactory.Create(tenant);

        var role = Role.Create(
            id: null,
            tenant: tenant,
            name: $"integration-test-{Guid.NewGuid():N}",
            permissions: permissions.Select(Permission.From),
            now: now);

        await roleStore.AddAsync(role, ct);

        await userRoleStore.AssignAsync(
            userKey,
            role.Id,
            now,
            ct);
    }
}
