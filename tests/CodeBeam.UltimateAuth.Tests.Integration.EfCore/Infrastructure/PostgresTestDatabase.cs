using Npgsql;
using Testcontainers.PostgreSql;

namespace CodeBeam.UltimateAuth.Tests.Integration.EfCore;

public sealed class PostgresFixture : IAsyncLifetime
{
    private PostgreSqlContainer? _container;

    public string ConnectionString { get; private set; } = "";

    public async ValueTask InitializeAsync()
    {
        ConnectionString =
            Environment.GetEnvironmentVariable("UAUTH_TEST_POSTGRES") ?? "";

        if (!string.IsNullOrWhiteSpace(ConnectionString))
            return;

        var container = new PostgreSqlBuilder("postgres:17-alpine").Build();
        try
        {
            await container.StartAsync();
            ConnectionString = container.GetConnectionString();
            _container = container;
        }
        catch (Exception failure)
        {
            await TestDatabaseInitialization.DisposeAfterFailureAsync(container, failure, "PostgresContainerDisposal");
            throw;
        }
    }

    public async ValueTask DisposeAsync()
    {
        var container = Interlocked.Exchange(ref _container, null);
        if (container is not null)
            await container.DisposeAsync();
    }

    public Task<PostgresTestDatabase> CreateDatabaseAsync() => CreateDatabaseAsync(beforeDrop: null);

    internal async Task<PostgresTestDatabase> CreateDatabaseAsync(Func<ValueTask>? beforeDrop)
    {
        var name = "uauth_test_" + Guid.NewGuid().ToString("N");

        var builder = new NpgsqlConnectionStringBuilder(ConnectionString)
        {
            Database = name,
            Pooling = false
        };
        var database = new PostgresTestDatabase(builder.ConnectionString, ConnectionString, name, beforeDrop);
        var created = false;

        try
        {
            await using var connection = new NpgsqlConnection(ConnectionString);
            await connection.OpenAsync();

            await using var command = new NpgsqlCommand($"CREATE DATABASE {name}", connection);
            await command.ExecuteNonQueryAsync();
            created = true;

            return database;
        }
        catch (Exception failure)
        {
            if (created)
                await TestDatabaseInitialization.DisposeAfterFailureAsync(database, failure, "PostgresDatabaseDisposal");

            throw;
        }
    }
}

public sealed class PostgresTestDatabase : IAsyncDisposable
{
    private readonly string _adminConnectionString;
    private readonly string _name;
    private readonly Func<ValueTask>? _beforeDrop;
    private readonly SemaphoreSlim _dropLock = new(1, 1);
    private bool _dropped;

    internal PostgresTestDatabase(
        string connectionString, string adminConnectionString, string name, Func<ValueTask>? beforeDrop)
    {
        ConnectionString = connectionString;
        _adminConnectionString = adminConnectionString;
        _name = name;
        _beforeDrop = beforeDrop;
    }

    public string ConnectionString { get; }


    public async ValueTask DisposeAsync()
    {
        await _dropLock.WaitAsync();
        try
        {
            if (_dropped)
                return;

            if (_beforeDrop is not null)
                await _beforeDrop();

            await using var connection = new NpgsqlConnection(_adminConnectionString);
            await connection.OpenAsync();
            // The exact owned name can already be absent if an earlier DROP lost its acknowledgement.
            await using var command = new NpgsqlCommand($"DROP DATABASE IF EXISTS {_name} WITH (FORCE)", connection);
            await command.ExecuteNonQueryAsync();
            _dropped = true;
        }
        finally
        {
            _dropLock.Release();
        }
    }
}
