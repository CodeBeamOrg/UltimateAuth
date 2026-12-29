using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace CodeBeam.UltimateAuth.Tests.Integration.EfCore;

internal static class TestDatabaseInitialization
{
    public static Task<ServiceProvider> CreateScopeValidatedProviderAsync<TContext>(
        IServiceCollection services, CancellationToken ct) where TContext : DbContext
        => CreateProviderAsync<TContext>(services, new ServiceProviderOptions { ValidateScopes = true }, ct);

    public static async Task<ServiceProvider> CreateProviderAsync<TContext>(
        IServiceCollection services,
        ServiceProviderOptions options,
        CancellationToken ct = default)
        where TContext : DbContext
    {
        var provider = services.BuildServiceProvider(options);
        try
        {
            var scope = provider.CreateAsyncScope();
            try
            {
                var db = scope.ServiceProvider.GetRequiredService<TContext>();
                await db.Database.EnsureCreatedAsync(ct);
            }
            catch (Exception failure)
            {
                await DisposeAfterFailureAsync(scope, failure, "SchemaScopeDisposal");
                throw;
            }

            await scope.DisposeAsync();
            return provider;
        }
        catch (Exception failure)
        {
            await DisposeAfterFailureAsync(provider, failure, "SchemaProviderDisposal");
            throw;
        }
    }

    public static async ValueTask DisposeAfterFailureAsync(
        IAsyncDisposable resource, Exception failure, string cleanupStage)
    {
        try
        {
            await resource.DisposeAsync();
        }
        catch (Exception cleanupFailure)
        {
            failure.Data[cleanupStage] = cleanupFailure;
        }
    }
}
