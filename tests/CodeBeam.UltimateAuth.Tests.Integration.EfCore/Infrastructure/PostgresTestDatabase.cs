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

    public async Task<PostgresTestDatabase> CreateDatabaseAsync()
    {
        var name = "uauth_test_" + Guid.NewGuid().ToString("N");

        var builder = new NpgsqlConnectionStringBuilder(ConnectionString)
        {
            Database = name,
            Pooling = false
        };
        var database = new PostgresTestDatabase(builder.ConnectionString, ConnectionString, name);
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
    private int _disposed;

    internal PostgresTestDatabase(string connectionString, string adminConnectionString, string name)
    {
        ConnectionString = connectionString;
        _adminConnectionString = adminConnectionString;
        _name = name;
    }

    public string ConnectionString { get; }


    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
            return;

        await using var connection = new NpgsqlConnection(_adminConnectionString);

        await connection.OpenAsync();

        await using var command = new NpgsqlCommand($"DROP DATABASE {_name} WITH (FORCE)", connection);

        await command.ExecuteNonQueryAsync();
    }
}
