using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.EntityFrameworkCore;
using CodeBeam.UltimateAuth.EntityFrameworkCore.Extensions;
using CodeBeam.UltimateAuth.IdentityLab.Authorization;
using CodeBeam.UltimateAuth.IdentityLab.Persistence;
using CodeBeam.UltimateAuth.IdentityLab.Policy;
using CodeBeam.UltimateAuth.IdentityLab.Seed;
using CodeBeam.UltimateAuth.IdentityLab.Services;
using CodeBeam.UltimateAuth.Server.Extensions;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using System.Security.Cryptography;

namespace CodeBeam.UltimateAuth.IdentityLab.Tests.Infrastructure;

internal sealed class LabRuntime(ServiceProvider provider) : IAsyncDisposable
{
    public ServiceProvider Services => provider;

    public static async Task<LabRuntime> CreateAsync(
        LabDatabase database, Action<IServiceCollection>? configureServices = null)
    {
        var services = new ServiceCollection();
        ConfigureServices(services, database);
        configureServices?.Invoke(services);
        var provider = services.BuildServiceProvider(new ServiceProviderOptions { ValidateScopes = true, ValidateOnBuild = true });
        try
        {
            await SeedAsync(provider);
            return new LabRuntime(provider);
        }
        catch (Exception failure)
        {
            await LabTestCleanup.DisposeAfterFailureAsync(provider, failure, "LabProviderDisposal");
            throw;
        }
    }

    internal static void ConfigureServices(IServiceCollection services, LabDatabase database)
    {
        services.AddLogging();
        services.AddRouting();
        services.AddSingleton<IConfiguration>(_ => new ConfigurationBuilder().AddInMemoryCollection().Build());
        services.AddUltimateAuthServer(options =>
            {
                options.Cryptography.JwtSigningKey =
                    Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));

                options.Cryptography.TokenHashingKey =
                    Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
            })
            .AddUltimateAuthEntityFrameworkCore(options =>
                options.UseNpgsql(database.ConnectionString, pg =>
                    pg.MigrationsAssembly(typeof(LabDbContext).Assembly.FullName)));
        services.RemoveAll<IClock>();
        services.AddSingleton<IClock, FixedClock>();
        services.AddSingleton<IDbContextFactory<LabDbContext>>(database);
        services.AddScoped<ILabRootResolver, LabRootResolver>();
        services.AddScoped<LabProvisioningRollbackGate>();
        services.AddScoped<IAccessPolicy, SandboxUAuthAccessPolicy>();
        services.AddScoped<IAccessPolicy, LabApplicationPolicy>();
        services.Configure<LabAdminOptions>(options =>
        {
            options.Username = "lab-admin";
            options.Email = "lab-admin@example.test";
            options.Password = "Lab-admin-test-password-8!";
        });
    }

    internal static async Task SeedAsync(IServiceProvider provider)
    {
        var scope = provider.CreateAsyncScope();
        try
        {
            await scope.ServiceProvider.GetRequiredService<UAuthDbContext>().Database.MigrateAsync();
            await ActivatorUtilities.CreateInstance<LabAdminSeedContributor>(scope.ServiceProvider).SeedAsync(TenantKeys.Single);
            await ActivatorUtilities.CreateInstance<LabDemoRoleSeedContributor>(scope.ServiceProvider).SeedAsync(TenantKeys.Single);
        }
        catch (Exception failure)
        {
            await LabTestCleanup.DisposeAfterFailureAsync(scope, failure, "LabSeedScopeDisposal");
            throw;
        }

        await scope.DisposeAsync();
    }

    public ValueTask DisposeAsync() => provider.DisposeAsync();

    private sealed class FixedClock : IClock
    {
        public DateTimeOffset UtcNow => new(2030, 1, 1, 0, 0, 0, TimeSpan.Zero);
    }
}
