using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Extensions;
using CodeBeam.UltimateAuth.Core.Infrastructure;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.Credentials.Contracts;
using CodeBeam.UltimateAuth.Credentials.Reference;
using CodeBeam.UltimateAuth.InMemory;
using CodeBeam.UltimateAuth.Sample.Seed.Extensions;
using CodeBeam.UltimateAuth.Server.Auth;
using CodeBeam.UltimateAuth.Server.Extensions;
using CodeBeam.UltimateAuth.Server.Flows;
using CodeBeam.UltimateAuth.Server.Infrastructure;
using CodeBeam.UltimateAuth.Server.Options;
using CodeBeam.UltimateAuth.Server.Services;
using CodeBeam.UltimateAuth.Users.Contracts;
using CodeBeam.UltimateAuth.Users.Reference;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

namespace CodeBeam.UltimateAuth.Tests.Unit.Helpers;

internal sealed class TestAuthRuntime : IAsyncDisposable
{
    private readonly ServiceProvider _provider;

    public TestClock Clock { get; }

    private TestAuthRuntime(ServiceProvider provider, TestClock clock)
    {
        _provider = provider;
        Clock = clock;
    }

    public static async Task<TestAuthRuntime> CreateAsync(
        Action<UAuthServerOptions>? configureServer = null,
        Action<IServiceCollection>? configureServices = null)
    {
        var clock = new TestClock();
        var services = new ServiceCollection();

        services.AddSingleton<IHostEnvironment>(
            new TestHostEnvironment
            {
                EnvironmentName = Environments.Development
            });

        services.AddLogging();
        // ASP.NET Core authorization registers a policy cache that depends on routing.
        services.AddRouting();

        services.AddUltimateAuth();
        services.AddUltimateAuthServer(options => configureServer?.Invoke(options));
        services.AddUltimateAuthSampleSeed();
        services.AddSingleton<IUAuthPasswordHasher, TestPasswordHasher>();
        services.AddUltimateAuthInMemory();

        services.AddSingleton<IConfiguration>(_ => new ConfigurationBuilder().AddInMemoryCollection().Build());
        services.AddSingleton<IClock>(clock);

        configureServices?.Invoke(services);

        var provider = services.BuildServiceProvider(new ServiceProviderOptions
        {
            ValidateScopes = true,
            ValidateOnBuild = true
        });

        try
        {
            var scope = provider.CreateAsyncScope();

            try
            {
                var seedRunner = scope.ServiceProvider.GetRequiredService<SeedRunner>();
                await seedRunner.RunAsync(null);
            }
            catch (Exception initializationError)
            {
                await DisposeAfterFailureAsync(scope, initializationError, "SeedScopeDisposal");
                throw;
            }

            await scope.DisposeAsync();
            return new TestAuthRuntime(provider, clock);
        }
        catch (Exception initializationError)
        {
            await DisposeAfterFailureAsync(provider, initializationError, "RuntimeProviderDisposal");
            throw;
        }
    }

    private static async ValueTask DisposeAfterFailureAsync(
        IAsyncDisposable resource, Exception initializationError, string cleanupStage)
    {
        try
        {
            await resource.DisposeAsync();
        }
        catch (Exception cleanupError)
        {
            // Keep the initialization exception and retain the cleanup failure for diagnosis.
            initializationError.Data[cleanupStage] = cleanupError;
        }
    }

    public AsyncServiceScope CreateAsyncScope()
        => _provider.CreateAsyncScope();

    public ValueTask DisposeAsync()
        => _provider.DisposeAsync();

    public async ValueTask<AuthFlowContext> CreateLoginFlowAsync(TenantKey? tenant = null)
    {
        await using var scope = CreateAsyncScope();
        var factory = scope.ServiceProvider.GetRequiredService<IAuthFlowContextFactory>();
        return await factory.CreateAsync(TestHttpContext.Create(tenant), AuthFlowType.Login);
    }

    public async Task<LoginResult> LoginAsync(AuthFlowContext flow, AuthExecutionContext execution, LoginRequest request, CancellationToken ct = default)
    {
        await using var scope = CreateAsyncScope();
        var flowService = scope.ServiceProvider.GetRequiredService<IUAuthFlowService>();

        return await flowService.LoginAsync(flow, execution, request, ct);
    }

    public async Task<TestLoginUser> CreateLoginUserAsync(string? identifier = null, string? secret = null, CancellationToken ct = default)
    {
        await using var scope = CreateAsyncScope();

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

        var tenant = TenantKeys.Single;
        var userKey = UserKey.New();

        identifier ??= $"unit-{Guid.NewGuid():N}";
        secret ??= $"Test-{Guid.NewGuid():N}!";

        var now = Clock.UtcNow;

        var lifecycleStore = lifecycleFactory.Create(tenant);
        var identifierStore = identifierFactory.Create(tenant);
        var credentialStore = credentialFactory.Create(tenant);

        await lifecycleStore.AddAsync(
            UserLifecycle.Create(
                tenant,
                userKey,
                now),
            ct);

        var normalized = normalizer.Normalize(
            UserIdentifierType.Username,
            identifier).Normalized;

        await identifierStore.AddAsync(
            UserIdentifier.Create(
                Guid.NewGuid(),
                tenant,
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
                tenant,
                userKey,
                hasher.Hash(secret),
                CredentialSecurityState.Active(),
                new CredentialMetadata(),
                now),
            ct);

        return new TestLoginUser(userKey, identifier, secret);
    }

    public async Task<LoginResult> LoginAsync(AuthFlowContext flow)
    {
        await using var scope = CreateAsyncScope();

        var orchestrator = scope.ServiceProvider
            .GetRequiredService<ILoginOrchestrator>();

        return await orchestrator.LoginAsync(flow, new LoginRequest
        {
            Identifier = "user",
            Secret = "user"
        });
    }

    public async Task<UserIdentifier> AddIdentifierAsync(UserKey userKey, UserIdentifierType type, string value, TenantKey? tenant = null,
                                      bool isPrimary = true, bool isVerified = true, CancellationToken ct = default)
    {
        await using var scope = CreateAsyncScope();
        var services = scope.ServiceProvider;
        var identifierFactory = services.GetRequiredService<IUserIdentifierStoreFactory>();
        var normalizer = services.GetRequiredService<IIdentifierNormalizer>();

        var effectiveTenant = tenant ?? TenantKeys.Single;
        var now = Clock.UtcNow;

        var normalized = normalizer.Normalize(type, value);

        if (!normalized.IsValid)
            throw new InvalidOperationException($"Test identifier could not be normalized: {normalized.ErrorCode}");

        var identifier = UserIdentifier.Create(
            id: Guid.NewGuid(),
            tenant: effectiveTenant,
            userKey: userKey,
            type: type,
            value: value,
            normalizedValue: normalized.Normalized,
            now: now,
            isPrimary: isPrimary,
            verifiedAt: isVerified ? now : null);

        var store = identifierFactory.Create(effectiveTenant);
        await store.AddAsync(identifier, ct);

        return identifier;
    }

    internal sealed record TestLoginUser(UserKey UserKey, string Identifier, string Secret);
}
