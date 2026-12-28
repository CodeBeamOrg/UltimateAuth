using Npgsql;

namespace CodeBeam.UltimateAuth.Tests.Integration.EfCore;

public sealed class PostgresTestDatabaseCleanupTests(PostgresFixture fixture) : IClassFixture<PostgresFixture>
{
    [Fact]
    public async Task FailedDropCanBeRetriedWhileOtherDisposersWait()
    {
        var failure = new InvalidOperationException("Injected failure before the DROP");
        var retryEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseRetry = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var attempts = 0;
        var ct = TestContext.Current.CancellationToken;

        async ValueTask BeforeDropAsync()
        {
            var attempt = Interlocked.Increment(ref attempts);
            if (attempt == 1)
                throw failure;

            if (attempt == 2)
            {
                retryEntered.SetResult();
                await releaseRetry.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);
            }
        }

        await using var peer = await fixture.CreateDatabaseAsync();
        await using var database = await fixture.CreateDatabaseAsync(BeforeDropAsync);
        await using var connection = new NpgsqlConnection(peer.ConnectionString);
        await connection.OpenAsync(ct);
        var name = new NpgsqlConnectionStringBuilder(database.ConnectionString).Database!;

        var actual = await Assert.ThrowsAsync<InvalidOperationException>(() => database.DisposeAsync().AsTask());
        Assert.Same(failure, actual);
        Assert.True(await DatabaseExistsAsync(connection, name, ct));

        var retry = database.DisposeAsync().AsTask();
        Task? concurrent = null;
        try
        {
            await retryEntered.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);
            concurrent = database.DisposeAsync().AsTask();
            Assert.False(concurrent.IsCompleted);
            Assert.Equal(2, Volatile.Read(ref attempts));
        }
        finally
        {
            releaseRetry.TrySetResult();
            await (concurrent is null ? retry : Task.WhenAll(retry, concurrent));
        }

        await database.DisposeAsync();
        Assert.Equal(2, Volatile.Read(ref attempts));
        Assert.False(await DatabaseExistsAsync(connection, name, ct));
        Assert.True(await DatabaseExistsAsync(connection, connection.Database, ct));
    }

    private static async Task<bool> DatabaseExistsAsync(NpgsqlConnection connection, string name, CancellationToken ct)
    {
        await using var command = new NpgsqlCommand(
            "SELECT EXISTS (SELECT 1 FROM pg_database WHERE datname = @name)", connection);
        command.Parameters.AddWithValue("name", name);
        return Assert.IsType<bool>(await command.ExecuteScalarAsync(ct));
    }
}
