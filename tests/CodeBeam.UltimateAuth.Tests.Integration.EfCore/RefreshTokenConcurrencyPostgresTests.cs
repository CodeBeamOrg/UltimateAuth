using CodeBeam.UltimateAuth.Tests.Infrastructure.Data;
﻿using CodeBeam.UltimateAuth.Tests.Infrastructure.Concurrency;
using System.Diagnostics;
using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.Core.Options;
using CodeBeam.UltimateAuth.EntityFrameworkCore;
using CodeBeam.UltimateAuth.Sessions.EntityFrameworkCore.Extensions;
using CodeBeam.UltimateAuth.Tokens.EntityFrameworkCore;
using CodeBeam.UltimateAuth.Users.EntityFrameworkCore.Extensions;
using CodeBeam.UltimateAuth.Users.Reference;
using CodeBeam.UltimateAuth.Users.Reference.Extensions;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;

namespace CodeBeam.UltimateAuth.Tests.Integration.EfCore;

public sealed class RefreshTokenConcurrencyPostgresTests(PostgresFixture postgres) : IClassFixture<PostgresFixture>
{

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ConcurrentRotationAndLogout_ShouldNeverLeaveActiveRefreshToken(bool rotationFirst)
    {
        var ct = TestContext.Current.CancellationToken;

        await using var database =
            await postgres.CreateDatabaseAsync();

        await using var provider =
            await CreateProviderAsync(database.ConnectionString);

        var tenant = TenantKey.FromExternal("refresh-concurrency");
        var userKey = new TestData().Users.Create(tenant).UserKey;
        var refreshChainId = RefreshChainId.New();

        var now = new DateTimeOffset(2026, 12, 9, 12, 0, 0, TimeSpan.Zero);

        var securityVersion = await CreateUserAsync(
            provider,
            tenant,
            userKey,
            now,
            ct);

        var deviceId = DeviceId.Create(
            "refresh-concurrency-device-00001");

        var original = RefreshToken.Create(
            tokenId: TokenId.New(),
            tokenHash: "original-refresh-token",
            tenant: tenant,
            userKey: userKey,
            sessionId: null,
            sessionChainId: null,
            createdAt: now,
            authenticatedAt: now,
            expiresAt: now.AddDays(7),
            refreshChainId: refreshChainId,
            deviceId: deviceId)
            with
        {
            OwnerSecurityVersion = securityVersion
        };

        var successor = RefreshToken.Create(
            tokenId: TokenId.New(),
            tokenHash: "successor-refresh-token",
            tenant: tenant,
            userKey: userKey,
            sessionId: null,
            sessionChainId: null,
            createdAt: now.AddMinutes(1),
            authenticatedAt: now,
            expiresAt: now.AddDays(7),
            refreshChainId: refreshChainId,
            deviceId: deviceId)
            with
        {
            OwnerSecurityVersion = securityVersion
        };

        // Persist the original refresh credential.

        await using (var setupScope = provider.CreateAsyncScope())
        {
            var setupDb = setupScope.ServiceProvider
                .GetRequiredService<UAuthDbContext>();

            var setupStore = CreateStore(setupDb, tenant);

            await setupStore.ExecuteAsync(
                innerCt => setupStore.StoreAsync(original, innerCt),
                ct);
        }

        await using var rotationScope =
            provider.CreateAsyncScope();

        await using var logoutScope =
            provider.CreateAsyncScope();

        var rotationServices = rotationScope.ServiceProvider;
        var logoutServices = logoutScope.ServiceProvider;

        var rotationDb = rotationServices
            .GetRequiredService<UAuthDbContext>();

        var logoutDb = logoutServices
            .GetRequiredService<UAuthDbContext>();

        await rotationDb.Database.OpenConnectionAsync(ct);
        await logoutDb.Database.OpenConnectionAsync(ct);

        var rotationPid =
            ((NpgsqlConnection)rotationDb.Database.GetDbConnection())
                .ProcessID;

        var logoutPid =
            ((NpgsqlConnection)logoutDb.Database.GetDbConnection())
                .ProcessID;

        var rotationStore = CreateStore(rotationDb, tenant);
        var logoutStore = CreateStore(logoutDb, tenant);

        // Both requests initially observe a valid credential.

        var rotationCredential = await rotationStore.FindByHashAsync(
            original.TokenHash, ct);

        var logoutCredential = await logoutStore.FindByHashAsync(
            original.TokenHash, ct);

        Assert.NotNull(rotationCredential);
        Assert.NotNull(logoutCredential);

        Assert.False(rotationCredential.IsRevoked);
        Assert.False(logoutCredential.IsRevoked);

        var raceTimeout = TimeSpan.FromSeconds(30);
        var gate = new AsyncOperationGate("first PostgreSQL transaction holds its lock", raceTimeout);

        using var timeout =
            CancellationTokenSource.CreateLinkedTokenSource(ct);

        timeout.CancelAfter(raceTimeout);

        var raceCt = timeout.Token;

        var rotationSucceeded = false;

        async Task<bool> RotateAsync()
        {
            return await ExecuteWithOwnerFenceAsync(
                rotationServices,
                tenant,
                userKey,
                securityVersion,
                async atomicCt =>
                {
                    await rotationStore.ExecuteAsync(
                        async innerCt =>
                        {
                            rotationSucceeded =
                                await rotationStore.TryConsumeAsync(
                                    original.TokenHash,
                                    now.AddMinutes(1),
                                    successor.TokenHash,
                                    innerCt);

                            if (rotationFirst)
                            {
                                await gate.ReachAsync(innerCt);
                            }

                            if (!rotationSucceeded)
                                return;

                            await rotationStore.StoreAsync(
                                successor,
                                innerCt);
                        },
                        atomicCt);
                },
                raceCt);
        }

        async Task<bool> LogoutAsync()
        {
            return await ExecuteWithOwnerFenceAsync(
                logoutServices,
                tenant,
                userKey,
                securityVersion,
                async atomicCt =>
                {
                    await logoutStore.ExecuteAsync(
                        async innerCt =>
                        {
                            await logoutStore.RevokeByRefreshChainAsync(
                                refreshChainId,
                                now.AddMinutes(1),
                                innerCt);

                            if (!rotationFirst)
                            {
                                await gate.ReachAsync(innerCt);
                            }
                        },
                        atomicCt);
                },
                raceCt);
        }

        var firstTask = rotationFirst
            ? RotateAsync()
            : LogoutAsync();

        Task<bool>? secondTask = null;
        Exception? failure = null;

        try
        {
            await gate.WaitUntilReachedAsync(raceCt);

            secondTask = rotationFirst
                ? LogoutAsync()
                : RotateAsync();

            // The second operation must wait for the first
            // operation's transaction to complete.

            await WaitUntilBlockedAsync(
                database.ConnectionString,
                blockedPid: rotationFirst
                    ? logoutPid
                    : rotationPid,
                blockingPid: rotationFirst
                    ? rotationPid
                    : logoutPid,
                raceTimeout,
                raceCt);
        }
        catch (Exception ex)
        {
            failure = ex;
            throw;
        }
        finally
        {
            gate.Release();
            if (failure is not null)
                timeout.CancelAfter(TimeSpan.FromSeconds(5));

            await TestOperation.DrainAsync(
                secondTask is null ? firstTask : Task.WhenAll(firstTask, secondTask),
                "PostgreSQL refresh rotation and logout", raceTimeout + TimeSpan.FromSeconds(5), failure);
        }

        Assert.True(await firstTask);
        Assert.NotNull(secondTask);
        Assert.True(await secondTask);

        Assert.Equal(rotationFirst, rotationSucceeded);

        // Verify durable state from an independent scope.

        await using var verificationScope =
            provider.CreateAsyncScope();

        var verificationDb = verificationScope.ServiceProvider
            .GetRequiredService<UAuthDbContext>();

        var verificationStore =
            CreateStore(verificationDb, tenant);

        var persistedOriginal =
            await verificationStore.FindByHashAsync(
                original.TokenHash,
                ct);

        var persistedSuccessor =
            await verificationStore.FindByHashAsync(
                successor.TokenHash,
                ct);

        Assert.NotNull(persistedOriginal);
        Assert.True(persistedOriginal.IsRevoked);

        if (rotationFirst)
        {
            Assert.NotNull(persistedSuccessor);

            Assert.True(
                persistedSuccessor.IsRevoked,
                "Logout must revoke the successor committed " +
                "by the concurrent rotation.");
        }
        else
        {
            Assert.Null(persistedSuccessor);
        }
    }


    private static IRefreshTokenStore CreateStore(UAuthDbContext db, TenantKey tenant)
    {
        return new EfCoreRefreshTokenStore<UAuthDbContext>(db,
            new TenantExecutionContext(tenant));
    }

    private static async Task WaitUntilBlockedAsync(
        string connectionString,
        int blockedPid,
        int blockingPid,
        TimeSpan timeout,
        CancellationToken ct)
    {
        var elapsed = Stopwatch.StartNew();
        object? lastResult = null;
        string Diagnostic() =>
            $"After {elapsed.Elapsed}, PID {blockedPid} did not report PID {blockingPid} as its blocker " +
            $"(last pg_blocking_pids match: {lastResult ?? "no observation"}).";

        try
        {
            await using var connection =
                new NpgsqlConnection(connectionString);

            await connection.OpenAsync(ct);

            const string sql = """
                SELECT @blocking_pid =
                    ANY(pg_blocking_pids(@blocked_pid));
                """;

            await using var command =
                new NpgsqlCommand(sql, connection);

            command.Parameters.AddWithValue(
                "blocking_pid",
                blockingPid);

            command.Parameters.AddWithValue(
                "blocked_pid",
                blockedPid);

            while (elapsed.Elapsed < timeout)
            {
                lastResult = await command.ExecuteScalarAsync(ct);

                if (lastResult is true)
                    return;

                await Task.Delay(
                    TimeSpan.FromMilliseconds(25),
                    ct);
            }
        }
        catch (OperationCanceledException ex) when (ct.IsCancellationRequested)
        {
            throw new OperationCanceledException(Diagnostic(), ex, ct);
        }

        throw new TimeoutException(Diagnostic());
    }

    private static Task<ServiceProvider> CreateProviderAsync(string connectionString)
    {
        var services = new ServiceCollection();

        services.AddLogging();

        services.AddDbContext<UAuthDbContext>(
            options => options.UseNpgsql(connectionString));

        services.AddSingleton<IUAuthPaginationPolicy>(
            new UAuthPaginationOptions());

        services.AddUltimateAuthSessionsEntityFrameworkCore<UAuthDbContext>();
        services.AddUltimateAuthUsersEntityFrameworkCore<UAuthDbContext>();
        services.AddUltimateAuthUsersReference();

        return TestDatabaseInitialization.CreateScopeValidatedProviderAsync<UAuthDbContext>(
            services,
            TestContext.Current.CancellationToken);
    }

    private static async Task<long> CreateUserAsync(
        IServiceProvider provider,
        TenantKey tenant,
        UserKey userKey,
        DateTimeOffset now,
        CancellationToken ct)
    {
        await using var scope = provider.CreateAsyncScope();

        var factory = scope.ServiceProvider.GetRequiredService<IUserLifecycleStoreFactory>();

        var store = factory.Create(tenant);

        await store.AddAsync(
            UserLifecycle.Create(
                tenant,
                userKey,
                now),
            ct);

        var users = scope.ServiceProvider.GetRequiredService<IUserRuntimeStateProvider>();

        var owner = await users.GetAsync(
            tenant,
            userKey,
            ct);

        Assert.NotNull(owner);
        Assert.True(owner.CanAuthenticate);

        return owner.SecurityVersion;
    }

    private static Task<bool> ExecuteWithOwnerFenceAsync(
        IServiceProvider services,
        TenantKey tenant,
        UserKey userKey,
        long securityVersion,
        Func<CancellationToken, Task> operation,
        CancellationToken ct)
    {
        var atomicExecutor = services.GetRequiredService<IUAuthAtomicExecutor>();

        var users = services.GetRequiredService<IUserRuntimeStateProvider>();

        return atomicExecutor.ExecuteAsync(
            async atomicCt =>
            {
                var acquired =
                    await users.TryAcquireAuthenticationFenceAsync(
                        tenant,
                        userKey,
                        securityVersion,
                        atomicCt);

                if (!acquired)
                    return false;

                await operation(atomicCt);

                return true;
            },
            ct);
    }
}
