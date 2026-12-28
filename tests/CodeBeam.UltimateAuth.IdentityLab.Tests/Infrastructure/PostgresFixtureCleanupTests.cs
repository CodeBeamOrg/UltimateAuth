using CodeBeam.UltimateAuth.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using System.Data.Common;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Npgsql;

namespace CodeBeam.UltimateAuth.IdentityLab.Tests.Infrastructure;

public sealed class PostgresFixtureCleanupTests(PostgresFixture fixture) : IClassFixture<PostgresFixture>
{
    [Fact]
    public async Task FailedMigrationDropsOnlyItsOwnDatabase()
    {
        await using var peer = await fixture.CreateAsync();
        var failure = new InvalidOperationException("Injected migration connection failure");
        var interceptor = new FailingMigrationConnection(failure);

        var actual = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            fixture.CreateAsync(options => options.AddInterceptors(interceptor)));

        Assert.Same(failure, actual);
        Assert.NotNull(interceptor.DatabaseName);
        Assert.StartsWith("identitylab_test_", interceptor.DatabaseName);

        var ct = TestContext.Current.CancellationToken;
        await using var connection = new NpgsqlConnection(peer.ConnectionString);
        await connection.OpenAsync(ct);
        Assert.NotEqual(connection.Database, interceptor.DatabaseName);
        Assert.False(await DatabaseExistsAsync(connection, interceptor.DatabaseName, ct));
        Assert.True(await DatabaseExistsAsync(connection, connection.Database, ct));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task FailedSeedDisposesScopeAndProviderAndLeavesDatabaseOwnedByTest(bool httpHost)
    {
        await using var database = await fixture.CreateAsync();
        var events = new List<string>();
        var failure = new InvalidOperationException("Injected Lab seed resolution failure");

        void ConfigureServices(IServiceCollection services)
        {
            services.AddScoped(_ => new SeedScopeProbe(events));
            services.AddSingleton(_ => new ProviderProbe(events));
            services.AddScoped<UAuthDbContext>(sp =>
            {
                _ = sp.GetRequiredService<SeedScopeProbe>();
                _ = sp.GetRequiredService<ProviderProbe>();
                throw failure;
            });
        }

        var actual = await Assert.ThrowsAsync<InvalidOperationException>(async () =>
        {
            if (httpHost)
            {
                await using var host = await LabHttpHost.CreateAsync(database, ConfigureServices);
            }
            else
            {
                await using var runtime = await LabRuntime.CreateAsync(database, ConfigureServices);
            }
        });

        Assert.Same(failure, actual);
        Assert.Equal(new[] { "scope", "provider" }, events);
        await using var db = database.CreateDbContext();
        Assert.True(await db.Database.CanConnectAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task FailedCleanupCanRetryTheOwnedDatabase()
    {
        var failure = new InvalidOperationException("Injected failure before the DROP");
        var attempts = 0;
        var ct = TestContext.Current.CancellationToken;

        await using var peer = await fixture.CreateAsync();
        await using var database = await fixture.CreateAsync(configureMigration: null, beforeDrop: () =>
            ++attempts == 1 ? ValueTask.FromException(failure) : ValueTask.CompletedTask);
        await using var connection = new NpgsqlConnection(peer.ConnectionString);
        await connection.OpenAsync(ct);
        var name = new NpgsqlConnectionStringBuilder(database.ConnectionString).Database!;

        var actual = await Assert.ThrowsAsync<InvalidOperationException>(() => database.DisposeAsync().AsTask());
        Assert.Same(failure, actual);
        Assert.True(await DatabaseExistsAsync(connection, name, ct));

        await database.DisposeAsync();
        await database.DisposeAsync();
        Assert.Equal(2, attempts);
        Assert.False(await DatabaseExistsAsync(connection, name, ct));
        Assert.True(await DatabaseExistsAsync(connection, connection.Database, ct));
    }

    private sealed class SeedScopeProbe(List<string> events) : IAsyncDisposable
    {
        public ValueTask DisposeAsync()
        {
            events.Add("scope");
            return ValueTask.CompletedTask;
        }
    }

    private sealed class ProviderProbe(List<string> events) : IAsyncDisposable
    {
        public ValueTask DisposeAsync()
        {
            events.Add("provider");
            return ValueTask.CompletedTask;
        }
    }

    private static async Task<bool> DatabaseExistsAsync(NpgsqlConnection connection, string name, CancellationToken ct)
    {
        await using var command = new NpgsqlCommand(
            "SELECT EXISTS (SELECT 1 FROM pg_database WHERE datname = @name)", connection);
        command.Parameters.AddWithValue("name", name);
        return Assert.IsType<bool>(await command.ExecuteScalarAsync(ct));
    }

    private sealed class FailingMigrationConnection(Exception failure) : DbConnectionInterceptor
    {
        public string? DatabaseName { get; private set; }

        public override ValueTask<InterceptionResult> ConnectionOpeningAsync(
            DbConnection connection, ConnectionEventData eventData, InterceptionResult result,
            CancellationToken cancellationToken = default)
        {
            DatabaseName = connection.Database;
            return ValueTask.FromException<InterceptionResult>(failure);
        }
    }
}
