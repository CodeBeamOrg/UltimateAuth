using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.EntityFrameworkCore;
using CodeBeam.UltimateAuth.EntityFrameworkCore.Extensions;
using CodeBeam.UltimateAuth.Server.Extensions;
using CodeBeam.UltimateAuth.Tests.Infrastructure.Time;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using System.Security.Cryptography;

namespace CodeBeam.UltimateAuth.Tests.Integration.EfCore;

internal sealed class EfCoreTestRuntime : IAsyncDisposable
{
    private readonly SqliteConnection _connection;

    private ServiceProvider? _provider;

    public IServiceProvider Services => _provider ?? throw new ObjectDisposedException(nameof(EfCoreTestRuntime));

    public ManualClock Clock { get; }

    private EfCoreTestRuntime(
        SqliteConnection connection,
        ServiceProvider provider,
        ManualClock clock)
    {
        _connection = connection;
        _provider = provider;
        Clock = clock;
    }

    public static Task<EfCoreTestRuntime> CreateAsync(
        Action<IServiceCollection>? configureServices = null)
        => CreateWithOwnedConnectionAsync(new SqliteConnection("Data Source=:memory:"), configureServices);

    internal static async Task<EfCoreTestRuntime> CreateWithOwnedConnectionAsync(
        SqliteConnection connection,
        Action<IServiceCollection>? configureServices = null)
    {
        ServiceProvider? provider = null;
        try
        {
            await connection.OpenAsync();

            var services = new ServiceCollection();

            services.AddLogging();

            // AddUltimateAuthServer registers ASP.NET Core authorization services.
            // The test runtime therefore also needs the routing infrastructure
            // normally supplied by WebApplication.
            services.AddRouting();

            services.AddSingleton<IConfiguration>(_ => new ConfigurationBuilder().AddInMemoryCollection().Build());

            services
                .AddUltimateAuthServer(options =>
                {
                    options.Cryptography.JwtSigningKey = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
                    options.Cryptography.TokenHashingKey = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
                })
                .AddUltimateAuthEntityFrameworkCore(db =>
                {
                    db.UseSqlite(connection);
                });

            // Replace the production clock with a deterministic test clock.
            var clock = new ManualClock();

            services.RemoveAll<IClock>();
            services.AddSingleton<IClock>(clock);

            // Apply fault injection / test-specific overrides last.
            configureServices?.Invoke(services);

            provider = await TestDatabaseInitialization.CreateProviderAsync<UAuthDbContext>(
                services,
                new ServiceProviderOptions { ValidateScopes = true, ValidateOnBuild = true });

            return new EfCoreTestRuntime(connection, provider, clock);
        }
        catch (Exception failure)
        {
            if (provider is not null)
                await TestDatabaseInitialization.DisposeAfterFailureAsync(provider, failure, "RuntimeProviderDisposal");

            await TestDatabaseInitialization.DisposeAfterFailureAsync(connection, failure, "SqliteConnectionDisposal");
            throw;
        }
    }

    public async ValueTask DisposeAsync()
    {
        var provider = Interlocked.Exchange(ref _provider, null);
        if (provider is null)
            return;

        try
        {
            await provider.DisposeAsync();
        }
        catch (Exception failure)
        {
            await TestDatabaseInitialization.DisposeAfterFailureAsync(_connection, failure, "SqliteConnectionDisposal");
            throw;
        }

        await _connection.DisposeAsync();
    }
}
