using System.Data;
using System.Data.Common;
using System.Runtime.CompilerServices;
using CodeBeam.UltimateAuth.EntityFrameworkCore;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;

namespace CodeBeam.UltimateAuth.Tests.Integration.EfCore;

public sealed class EfCoreTestRuntimeCleanupTests
{
    [Fact]
    public async Task ConfigurationFailureClosesOwnedConnection()
    {
        var connection = new SqliteConnection("Data Source=:memory:");
        var failure = new InvalidOperationException("Injected configuration failure");

        var actual = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            EfCoreTestRuntime.CreateWithOwnedConnectionAsync(connection, _ =>
            {
                Assert.Equal(ConnectionState.Open, connection.State);
                throw failure;
            }));

        Assert.Same(failure, actual);
        Assert.Equal(ConnectionState.Closed, connection.State);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task SchemaInitializationFailureDisposesScopeProviderAndConnection(bool failDuringSchema)
    {
        var connection = new SqliteConnection("Data Source=:memory:");
        var failure = new InvalidOperationException("Injected initialization failure");
        var disposalFailure = new InvalidOperationException("Injected scope disposal failure");
        var providerDisposalFailure = new InvalidOperationException("Injected provider disposal failure");
        var events = new List<string>();

        var actual = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            EfCoreTestRuntime.CreateWithOwnedConnectionAsync(connection, services =>
            {
                services.AddSingleton(_ => new ProviderProbe(events, providerDisposalFailure));
                services.AddScoped(_ => new DisposalProbe(events, "scope", disposalFailure));
                services.ConfigureDbContext<UAuthDbContext>(options =>
                    options.AddInterceptors(new FailingCommand(failure)));
                services.AddScoped<UAuthDbContext>(sp =>
                {
                    _ = sp.GetRequiredService<ProviderProbe>();
                    _ = sp.GetRequiredService<DisposalProbe>();
                    if (!failDuringSchema)
                        ThrowAtInitializationBoundary(failure);

                    return new UAuthDbContext(sp.GetRequiredService<DbContextOptions<UAuthDbContext>>());
                });
            }));

        Assert.Same(failure, actual);
        Assert.Contains(nameof(ThrowAtInitializationBoundary), actual.StackTrace, StringComparison.Ordinal);
        Assert.Same(disposalFailure, actual.Data["SchemaScopeDisposal"]);
        Assert.Same(providerDisposalFailure, actual.Data["SchemaProviderDisposal"]);
        Assert.Equal(new[] { "scope", "provider" }, events);
        Assert.Equal(ConnectionState.Closed, connection.State);
    }

    [Fact]
    public async Task SuccessfulInitializationKeepsSqliteDatabaseUntilRuntimeDisposal()
    {
        var connection = new SqliteConnection("Data Source=:memory:");
        var runtime = await EfCoreTestRuntime.CreateWithOwnedConnectionAsync(connection);
        await using (runtime)
        {
            await using var scope = runtime.Services.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<UAuthDbContext>();
            Assert.Same(connection, db.Database.GetDbConnection());
            Assert.Equal(ConnectionState.Open, connection.State);

            await using var command = connection.CreateCommand();
            command.CommandText = "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table'";
            var tableCount = Assert.IsType<long>(await command.ExecuteScalarAsync(TestContext.Current.CancellationToken));
            Assert.True(tableCount > 0);
        }

        await runtime.DisposeAsync();
        Assert.Equal(ConnectionState.Closed, connection.State);
    }

    private class DisposalProbe(List<string> events, string name, Exception? failure = null) : IAsyncDisposable
    {
        public ValueTask DisposeAsync()
        {
            events.Add(name);
            return failure is null ? ValueTask.CompletedTask : ValueTask.FromException(failure);
        }
    }

    private sealed class ProviderProbe(List<string> events, Exception failure)
        : DisposalProbe(events, "provider", failure);

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ThrowAtInitializationBoundary(Exception failure) => throw failure;

    private sealed class FailingCommand(Exception failure) : DbCommandInterceptor
    {
        public override ValueTask<InterceptionResult<int>> NonQueryExecutingAsync(
            DbCommand command, CommandEventData eventData, InterceptionResult<int> result,
            CancellationToken cancellationToken = default)
        {
            ThrowAtInitializationBoundary(failure);
            return ValueTask.FromResult(result);
        }
    }
}
