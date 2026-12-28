using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.IdentityLab.Domain;
using CodeBeam.UltimateAuth.IdentityLab.Persistence;
using CodeBeam.UltimateAuth.IdentityLab.Services;
using Microsoft.EntityFrameworkCore;
using Npgsql;
using Testcontainers.PostgreSql;

namespace CodeBeam.UltimateAuth.IdentityLab.Tests.Infrastructure;

public sealed class PostgresFixture : IAsyncLifetime
{
    private PostgreSqlContainer? _container;
    private string _connectionString = "";

    public async ValueTask InitializeAsync()
    {
        _connectionString = Environment.GetEnvironmentVariable("IDENTITYLAB_TEST_POSTGRES") ?? "";
        if (!string.IsNullOrWhiteSpace(_connectionString))
            return;

        var container = new PostgreSqlBuilder("postgres:17-alpine").Build();
        try
        {
            await container.StartAsync();
            _connectionString = container.GetConnectionString();
            _container = container;
        }
        catch (Exception failure)
        {
            await LabTestCleanup.DisposeAfterFailureAsync(container, failure, "PostgresContainerDisposal");
            throw;
        }
    }

    public Task<LabDatabase> CreateAsync() => CreateAsync(configureMigration: null);

    internal async Task<LabDatabase> CreateAsync(
        Action<DbContextOptionsBuilder<LabDbContext>>? configureMigration,
        Func<ValueTask>? beforeDrop = null)
    {
        var name = "identitylab_test_" + Guid.NewGuid().ToString("N");
        var builder = new NpgsqlConnectionStringBuilder(_connectionString) { Database = name, Pooling = false };
        var database = new LabDatabase(builder.ConnectionString, _connectionString, name, beforeDrop);
        var created = false;

        try
        {
            await using (var connection = new NpgsqlConnection(_connectionString))
            {
                await connection.OpenAsync();
                await using var command = new NpgsqlCommand($"CREATE DATABASE {name}", connection);
                await command.ExecuteNonQueryAsync();
                created = true;
            }

            await MigrateAsync(database, configureMigration);
            return database;
        }
        catch (Exception failure)
        {
            if (created)
                await LabTestCleanup.DisposeAfterFailureAsync(database, failure, "LabDatabaseDisposal");

            throw;
        }
    }

    private static async Task MigrateAsync(
        LabDatabase database, Action<DbContextOptionsBuilder<LabDbContext>>? configureMigration)
    {
        var db = database.CreateDbContext(configureMigration);
        try
        {
            await db.Database.MigrateAsync();
        }
        catch (Exception failure)
        {
            await LabTestCleanup.DisposeAfterFailureAsync(db, failure, "LabMigrationContextDisposal");
            throw;
        }

        await db.DisposeAsync();
    }

    public async ValueTask DisposeAsync()
    {
        var container = Interlocked.Exchange(ref _container, null);
        if (container is not null)
            await container.DisposeAsync();
    }
}

public sealed class LabDatabase : IDbContextFactory<LabDbContext>, IAsyncDisposable
{
    private readonly string _adminConnection;
    private readonly string _name;
    private readonly Func<ValueTask>? _beforeDrop;
    private readonly SemaphoreSlim _dropLock = new(1, 1);
    private bool _dropped;

    internal LabDatabase(
        string connectionString, string adminConnection, string name, Func<ValueTask>? beforeDrop)
    {
        ConnectionString = connectionString;
        _adminConnection = adminConnection;
        _name = name;
        _beforeDrop = beforeDrop;
    }

    public string ConnectionString { get; }
    public static readonly UserKey OwnerA = UserKey.FromString("owner-a");
    public static readonly UserKey OwnerB = UserKey.FromString("owner-b");
    public static readonly UserKey MemberA = UserKey.FromString("member-a");
    public static readonly UserKey MemberB = UserKey.FromString("member-b");
    public LabDbContext CreateDbContext() => CreateDbContext(configure: null);

    internal LabDbContext CreateDbContext(Action<DbContextOptionsBuilder<LabDbContext>>? configure)
    {
        var options = new DbContextOptionsBuilder<LabDbContext>()
            .UseNpgsql(ConnectionString, pg => pg.MigrationsHistoryTable("__IdentityLabMigrationsHistory"));
        configure?.Invoke(options);
        return new LabDbContext(options.Options);
    }

    public Task<LabDbContext> CreateDbContextAsync(CancellationToken ct = default)
        => Task.FromResult(CreateDbContext());
    public async Task SeedAsync()
    {
        var service = new SandboxService(this);
        await service.CreateAsync(OwnerA, "Sandbox A");
        await service.CreateAsync(OwnerB, "Sandbox B");
        await service.AddMemberAsync(OwnerA, MemberA);
        await service.AddMemberAsync(OwnerB, MemberB);
    }
    public async Task SetStatusAsync(SandboxStatus status)
    {
        await using var db = CreateDbContext();
        var sandbox = await db.Sandboxes.SingleAsync(x => x.OwnerUserKey == OwnerA);
        sandbox.Status = status;
        await db.SaveChangesAsync();
    }
    public async Task<string[]> SnapshotAsync()
    {
        await using var db = CreateDbContext();
        var sandboxes = await db.Sandboxes.AsNoTracking().OrderBy(x => x.Name).ToListAsync();
        var members = await db.SandboxMembers.AsNoTracking().OrderBy(x => x.UserKey).ToListAsync();
        var settings = await db.SandboxSettings.AsNoTracking().OrderBy(x => x.SandboxId).ToListAsync();
        return sandboxes.Select(x => $"S:{x.Id}:{x.OwnerUserKey}:{x.Name}:{x.Status}")
            .Concat(members.Select(x => $"M:{x.Id}:{x.SandboxId}:{x.UserKey}:{x.Role}"))
            .Concat(settings.Select(x => $"C:{x.SandboxId}:{x.MaxUsers}")).ToArray();
    }
    public async ValueTask DisposeAsync()
    {
        await _dropLock.WaitAsync();
        try
        {
            if (_dropped)
                return;

            if (_beforeDrop is not null)
                await _beforeDrop();

            await using var connection = new NpgsqlConnection(_adminConnection);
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
