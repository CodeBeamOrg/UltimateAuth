using CodeBeam.UltimateAuth.Tests.Infrastructure.Concurrency;
using CodeBeam.UltimateAuth.Authentication.EntityFrameworkCore;
using CodeBeam.UltimateAuth.Authorization;
using CodeBeam.UltimateAuth.Authorization.Contracts;
using CodeBeam.UltimateAuth.Authorization.EntityFrameworkCore;
using CodeBeam.UltimateAuth.Core;
using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Defaults;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Errors;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.Core.Options;
using CodeBeam.UltimateAuth.Core.Security;
using CodeBeam.UltimateAuth.Credentials.Contracts;
using CodeBeam.UltimateAuth.Credentials.EntityFrameworkCore;
using CodeBeam.UltimateAuth.Credentials.Reference;
using CodeBeam.UltimateAuth.EntityFrameworkCore;
using CodeBeam.UltimateAuth.EntityFrameworkCore.Extensions;
using CodeBeam.UltimateAuth.Server.Abstractions;
using CodeBeam.UltimateAuth.Server.Auth;
using CodeBeam.UltimateAuth.Server.Extensions;
using CodeBeam.UltimateAuth.Server.Flows;
using CodeBeam.UltimateAuth.Server.Infrastructure;
using CodeBeam.UltimateAuth.Server.Options;
using CodeBeam.UltimateAuth.Server.Services;
using CodeBeam.UltimateAuth.Sessions.EntityFrameworkCore;
using CodeBeam.UltimateAuth.Tokens.EntityFrameworkCore;
using CodeBeam.UltimateAuth.Users.Contracts;
using CodeBeam.UltimateAuth.Users.EntityFrameworkCore;
using CodeBeam.UltimateAuth.Users.Reference;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Npgsql;
using System.Security;
using System.Security.Cryptography;

namespace CodeBeam.UltimateAuth.Tests.Integration.EfCore;

public sealed class AccountLifecyclePostgresTests(PostgresFixture postgres) : IClassFixture<PostgresFixture>
{
    [Fact]
    public async Task DeleteAccount_PreservesLifecycleAndRevokesSessions()
    {
        await using var database = await postgres.CreateDatabaseAsync();

        await using var provider = await CreateProviderAsync(database.ConnectionString);

        var admin = await CreateAdminAsync(provider);
        var target = await CreateUserAsync(provider);
        var unrelated = await CreateUserAsync(provider);

        var first = await IssueSessionAsync(
            provider, target, Now.AddMinutes(-10));

        var second = await IssueSessionAsync(
            provider, target, Now.AddMinutes(-5));

        var foreign = await IssueSessionAsync(
            provider, unrelated, Now.AddMinutes(-5));

        var before = await ReadLifecycleAsync(provider, target);

        Assert.NotNull(before);
        Assert.False(before.IsDeleted);

        await DeleteAsync(provider, admin, target);

        var after = await ReadLifecycleAsync(provider, target);

        Assert.NotNull(after);
        Assert.True(after.IsDeleted);
        Assert.False(after.IsActive);
        Assert.Equal(Now, after.DeletedAt);

        Assert.True(
            after.SecurityVersion > before.SecurityVersion);

        Assert.True(after.Version > before.Version);

        await using var verification =
            provider.CreateAsyncScope();

        var ct = TestContext.Current.CancellationToken;

        var store = verification.ServiceProvider
            .GetRequiredService<ISessionStoreFactory>()
            .Create(Tenant);

        var firstSession = await store.GetSessionAsync(
            first.Session.SessionId, ct);

        var secondSession = await store.GetSessionAsync(
            second.Session.SessionId, ct);

        Assert.NotNull(firstSession);
        Assert.NotNull(secondSession);

        Assert.True(firstSession.IsRevoked);
        Assert.True(secondSession.IsRevoked);

        var chains = await store.GetChainsByUserAsync(target, includeHistoricalRoots: true, ct: ct);

        Assert.Equal(2, chains.Count);

        Assert.All(chains, chain =>
            Assert.True(chain.IsRevoked));

        var currentChains = await store.GetChainsByUserAsync(
            target,
            ct: ct);

        Assert.Empty(currentChains);

        var foreignSession = await store.GetSessionAsync(
            foreign.Session.SessionId, ct);

        Assert.NotNull(foreignSession);
        Assert.False(foreignSession.IsRevoked);

        var foreignLifecycle =
            await ReadLifecycleAsync(provider, unrelated);

        Assert.NotNull(foreignLifecycle);
        Assert.False(foreignLifecycle.IsDeleted);
    }

    [Fact]
    public async Task RestoreAccount_DoesNotReactivateRevokedSessions()
    {
        await using var database = await postgres.CreateDatabaseAsync();

        await using var provider = await CreateProviderAsync(database.ConnectionString);

        var admin = await CreateAdminAsync(provider);
        var target = await CreateUserAsync(provider);

        var original = await IssueSessionAsync(
            provider, target, Now.AddMinutes(-10));

        var before = await ReadLifecycleAsync(provider, target);

        Assert.NotNull(before);

        await DeleteAsync(provider, admin, target);

        var deleted = await ReadLifecycleAsync(provider, target);

        Assert.NotNull(deleted);
        Assert.True(deleted.IsDeleted);

        await RestoreAsync(provider, admin, target);

        var restored = await ReadLifecycleAsync(provider, target);

        Assert.NotNull(restored);
        Assert.False(restored.IsDeleted);
        Assert.Null(restored.DeletedAt);
        Assert.True(restored.IsActive);

        Assert.Equal(
            deleted.SecurityVersion,
            restored.SecurityVersion);

        Assert.True(
            restored.SecurityVersion > before.SecurityVersion);

        Assert.True(restored.Version > deleted.Version);

        await using var verification =
            provider.CreateAsyncScope();

        var ct = TestContext.Current.CancellationToken;

        var store = verification.ServiceProvider
            .GetRequiredService<ISessionStoreFactory>()
            .Create(Tenant);

        var previous = await store.GetSessionAsync(
            original.Session.SessionId, ct);

        Assert.NotNull(previous);
        Assert.True(previous.IsRevoked);

        var chains = await store.GetChainsByUserAsync(target, includeHistoricalRoots: true, ct: ct);

        Assert.Single(chains);

        Assert.All(chains, chain =>
            Assert.True(chain.IsRevoked));

        var currentChains = await store.GetChainsByUserAsync(
            target,
            ct: ct);

        Assert.Empty(currentChains);
    }

    [Fact]
    public async Task RestoredAccount_CanEstablishNewSession()
    {
        await using var database =
            await postgres.CreateDatabaseAsync();

        await using var provider =
            await CreateProviderAsync(database.ConnectionString);

        var admin = await CreateAdminAsync(provider);
        var target = await CreateUserAsync(provider);

        var original = await IssueSessionAsync(
            provider, target, Now.AddMinutes(-10));

        await DeleteAsync(provider, admin, target);

        await RestoreAsync(provider, admin, target);

        var issued = await IssueSessionAsync(
            provider, target, Now.AddMinutes(1));

        Assert.NotEqual(
            original.Session.SessionId,
            issued.Session.SessionId);

        await using var verification =
            provider.CreateAsyncScope();

        var ct = TestContext.Current.CancellationToken;

        var store = verification.ServiceProvider
            .GetRequiredService<ISessionStoreFactory>()
            .Create(Tenant);

        var previous = await store.GetSessionAsync(
            original.Session.SessionId, ct);

        var current = await store.GetSessionAsync(
            issued.Session.SessionId, ct);

        Assert.NotNull(previous);
        Assert.True(previous.IsRevoked);

        Assert.NotNull(current);
        Assert.False(current.IsRevoked);

        var chains = await store.GetChainsByUserAsync(target, includeHistoricalRoots: true, ct: ct);

        Assert.Equal(2, chains.Count);

        var activeChain = Assert.Single(
            chains, x => !x.IsRevoked);

        var revokedChain = Assert.Single(
            chains, x => x.IsRevoked);

        Assert.NotEqual(
            revokedChain.RootId,
            activeChain.RootId);

        var currentChains = await store.GetChainsByUserAsync(
            target,
            ct: ct);

        Assert.Equal(
            activeChain.ChainId,
            Assert.Single(currentChains).ChainId);
    }

    [Fact]
    public async Task PurgeAccount_RemovesLifecycleAndSessionLineage()
    {
        await using var database =
            await postgres.CreateDatabaseAsync();

        await using var provider =
            await CreateProviderAsync(database.ConnectionString);

        var admin = await CreateAdminAsync(provider);
        var target = await CreateUserAsync(provider);
        var unrelated = await CreateUserAsync(provider);

        var first = await IssueSessionAsync(
            provider, target, Now.AddMinutes(-10));

        var second = await IssueSessionAsync(
            provider, target, Now.AddMinutes(-5));

        var foreign = await IssueSessionAsync(
            provider, unrelated, Now.AddMinutes(-5));

        await DeleteAsync(provider, admin, target);

        await PurgeAsync(provider, admin, target);

        Assert.Null(
            await ReadLifecycleAsync(provider, target));

        Assert.NotNull(
            await ReadLifecycleAsync(provider, unrelated));

        Assert.NotNull(
            await ReadLifecycleAsync(provider, admin));

        await using var verification =
            provider.CreateAsyncScope();

        var ct = TestContext.Current.CancellationToken;

        var store = verification.ServiceProvider
            .GetRequiredService<ISessionStoreFactory>()
            .Create(Tenant);

        Assert.Null(await store.GetSessionAsync(
            first.Session.SessionId, ct));

        Assert.Null(await store.GetSessionAsync(
            second.Session.SessionId, ct));

        Assert.Empty(await store.GetChainsByUserAsync(target, includeHistoricalRoots: true, ct: ct));

        var foreignSession = await store.GetSessionAsync(
            foreign.Session.SessionId, ct);

        Assert.NotNull(foreignSession);
        Assert.False(foreignSession.IsRevoked);

        Assert.Single(await store.GetChainsByUserAsync(
            unrelated, ct: ct));
    }

    [Fact]
    public async Task PurgeActiveAccount_RejectsWithoutChangingState()
    {
        await using var database =
            await postgres.CreateDatabaseAsync();

        await using var provider =
            await CreateProviderAsync(database.ConnectionString);

        var admin = await CreateAdminAsync(provider);
        var target = await CreateUserAsync(provider);

        var issued = await IssueSessionAsync(
            provider, target, Now.AddMinutes(-5));

        var before = await ReadLifecycleAsync(provider, target);

        Assert.NotNull(before);

        var exception = await Assert.ThrowsAsync<UAuthConflictException>(
            () => PurgeAsync(provider, admin, target));

        Assert.Equal("entity_not_deleted", exception.Code);

        var after = await ReadLifecycleAsync(provider, target);

        Assert.NotNull(after);
        Assert.False(after.IsDeleted);
        Assert.Equal(before.Version, after.Version);

        Assert.Equal(
            before.SecurityVersion,
            after.SecurityVersion);

        await using var verification =
            provider.CreateAsyncScope();

        var store = verification.ServiceProvider
            .GetRequiredService<ISessionStoreFactory>()
            .Create(Tenant);

        var session = await store.GetSessionAsync(
            issued.Session.SessionId,
            TestContext.Current.CancellationToken);

        Assert.NotNull(session);
        Assert.False(session.IsRevoked);
    }

    [Fact]
    public async Task PurgeAccount_BeforeRetentionExpires_PreservesDeletedState()
    {
        await using var database =
            await postgres.CreateDatabaseAsync();

        await using var provider = await CreateProviderAsync(
            database.ConnectionString,
            minimumPurgeAge: TimeSpan.FromDays(30));

        var admin = await CreateAdminAsync(provider);
        var target = await CreateUserAsync(provider);

        var issued = await IssueSessionAsync(
            provider, target, Now.AddMinutes(-5));

        await DeleteAsync(provider, admin, target);

        var before = await ReadLifecycleAsync(provider, target);

        Assert.NotNull(before);
        Assert.True(before.IsDeleted);

        var exception = await Assert.ThrowsAsync<UAuthConflictException>(
            () => PurgeAsync(provider, admin, target));

        Assert.Equal(
            "purge_retention_period_not_elapsed",
            exception.Code);

        var after = await ReadLifecycleAsync(provider, target);

        Assert.NotNull(after);
        Assert.True(after.IsDeleted);
        Assert.Equal(before.DeletedAt, after.DeletedAt);
        Assert.Equal(before.Version, after.Version);

        Assert.Equal(
            before.SecurityVersion,
            after.SecurityVersion);

        await using var verification =
            provider.CreateAsyncScope();

        var store = verification.ServiceProvider
            .GetRequiredService<ISessionStoreFactory>()
            .Create(Tenant);

        var session = await store.GetSessionAsync(
            issued.Session.SessionId,
            TestContext.Current.CancellationToken);

        Assert.NotNull(session);
        Assert.True(session.IsRevoked);
    }

    [Fact]
    public async Task DeleteAccount_PreservesOwnedPersistenceData()
    {
        await using var database =
            await postgres.CreateDatabaseAsync();

        await using var provider =
            await CreateProviderAsync(database.ConnectionString);

        var admin = await CreateAdminAsync(provider);
        var target = await CreateUserAsync(provider);
        var unrelated = await CreateUserAsync(provider);

        var sharedRole = await CreateSharedRoleAsync(provider);

        await SeedOwnedDataAsync(
            provider, target, sharedRole);

        await SeedOwnedDataAsync(
            provider, unrelated, sharedRole);

        await IssueSessionAsync(
            provider, target, Now.AddMinutes(-5));

        await IssueSessionAsync(
            provider, unrelated, Now.AddMinutes(-5));

        var before = await ReadPersistenceSnapshotAsync(
            provider, target);

        var foreignBefore = await ReadPersistenceSnapshotAsync(
            provider, unrelated);

        Assert.Equal(2, before.Profiles);
        Assert.Equal(1, before.DeletedProfiles);

        Assert.Equal(2, before.Identifiers);
        Assert.Equal(1, before.DeletedIdentifiers);

        Assert.Equal(2, before.Credentials);
        Assert.Equal(1, before.DeletedCredentials);

        Assert.Equal(2, before.PasswordHistory);
        Assert.Equal(1, before.RoleAssignments);
        Assert.Equal(1, before.AuthenticationSecurityStates);

        await DeleteAsync(provider, admin, target);

        var after = await ReadPersistenceSnapshotAsync(
            provider, target);

        var foreignAfter = await ReadPersistenceSnapshotAsync(
            provider, unrelated);

        Assert.Equal(before, after);
        Assert.Equal(foreignBefore, foreignAfter);

        var lifecycle = await ReadLifecycleAsync(
            provider, target);

        Assert.NotNull(lifecycle);
        Assert.True(lifecycle.IsDeleted);

        await AssertSharedRoleExistsAsync(
            provider, sharedRole);
    }

    [Fact]
    public async Task RestoreAccount_DoesNotRestoreIndividuallyDeletedEntities()
    {
        await using var database =
            await postgres.CreateDatabaseAsync();

        await using var provider =
            await CreateProviderAsync(database.ConnectionString);

        var admin = await CreateAdminAsync(provider);
        var target = await CreateUserAsync(provider);

        var sharedRole = await CreateSharedRoleAsync(provider);

        await SeedOwnedDataAsync(
            provider, target, sharedRole);

        var before = await ReadPersistenceSnapshotAsync(
            provider, target);

        await DeleteAsync(provider, admin, target);

        await RestoreAsync(provider, admin, target);

        var after = await ReadPersistenceSnapshotAsync(
            provider, target);

        Assert.Equal(before, after);

        var lifecycle = await ReadLifecycleAsync(
            provider, target);

        Assert.NotNull(lifecycle);
        Assert.False(lifecycle.IsDeleted);
        Assert.True(lifecycle.IsActive);

        await using var verification =
            provider.CreateAsyncScope();

        var db = verification.ServiceProvider
            .GetRequiredService<UAuthDbContext>();

        var ct = TestContext.Current.CancellationToken;

        var deletedProfile = await db.UserProfiles
            .IgnoreQueryFilters()
            .SingleAsync(x =>
                x.Tenant == Tenant &&
                x.UserKey == target &&
                x.DeletedAt != null, ct);

        var deletedIdentifier = await db.UserIdentifiers
            .IgnoreQueryFilters()
            .SingleAsync(x =>
                x.Tenant == Tenant &&
                x.UserKey == target &&
                x.DeletedAt != null, ct);

        var deletedCredential = await db.PasswordCredentials
            .IgnoreQueryFilters()
            .SingleAsync(x =>
                x.Tenant == Tenant &&
                x.UserKey == target &&
                x.DeletedAt != null, ct);

        var expectedDeletedAt = Now.AddDays(-5);

        Assert.Equal(
            expectedDeletedAt,
            deletedProfile.DeletedAt);

        Assert.Equal(
            expectedDeletedAt,
            deletedIdentifier.DeletedAt);

        Assert.Equal(
            expectedDeletedAt,
            deletedCredential.DeletedAt);

        Assert.Equal(
            expectedDeletedAt,
            deletedCredential.RevokedAt);

        Assert.Equal(1L, deletedProfile.Version);
        Assert.Equal(1L, deletedIdentifier.Version);
        Assert.Equal(1L, deletedCredential.Version);
    }

    [Fact]
    public async Task PurgeAccount_RemovesAllSeededOwnedPersistenceData()
    {
        await using var database = await postgres.CreateDatabaseAsync();

        await using var provider = await CreateProviderAsync(database.ConnectionString);

        var admin = await CreateAdminAsync(provider);
        var target = await CreateUserAsync(provider);
        var unrelated = await CreateUserAsync(provider);

        var sharedRole = await CreateSharedRoleAsync(provider);

        await SeedOwnedDataAsync(
            provider, target, sharedRole);

        await SeedOwnedDataAsync(
            provider, unrelated, sharedRole);

        await IssueSessionAsync(
            provider, target, Now.AddMinutes(-10));

        await IssueSessionAsync(
            provider, target, Now.AddMinutes(-5));

        await IssueSessionAsync(
            provider, unrelated, Now.AddMinutes(-5));

        await SeedRefreshTokensAsync(provider, target);
        await SeedRefreshTokensAsync(provider, unrelated);

        var before = await ReadPersistenceSnapshotAsync(
            provider, target);

        var foreignBefore = await ReadPersistenceSnapshotAsync(
            provider, unrelated);

        var adminBefore = await ReadPersistenceSnapshotAsync(
            provider, admin);

        Assert.Equal(1, before.Lifecycles);

        Assert.Equal(2, before.Profiles);
        Assert.Equal(1, before.DeletedProfiles);

        Assert.Equal(2, before.Identifiers);
        Assert.Equal(1, before.DeletedIdentifiers);

        Assert.Equal(2, before.Credentials);
        Assert.Equal(1, before.DeletedCredentials);

        Assert.Equal(2, before.PasswordHistory);
        Assert.Equal(1, before.RoleAssignments);

        Assert.Equal(1, before.Roots);
        Assert.Equal(2, before.Chains);
        Assert.Equal(2, before.Sessions);

        Assert.Equal(1, before.AuthenticationSecurityStates);

        await DeleteAsync(provider, admin, target);

        var deleted = await ReadPersistenceSnapshotAsync(
            provider, target);

        Assert.Equal(before, deleted);

        await PurgeAsync(provider, admin, target);

        var after = await ReadPersistenceSnapshotAsync(
            provider, target);

        var foreignAfter = await ReadPersistenceSnapshotAsync(
            provider, unrelated);

        var adminAfter = await ReadPersistenceSnapshotAsync(
            provider, admin);

        Assert.Equal(
            UserPersistenceSnapshot.Empty,
            after);

        Assert.Equal(
            foreignBefore,
            foreignAfter);

        Assert.Equal(
            adminBefore,
            adminAfter);

        Assert.Equal(3, before.RefreshTokens);
        Assert.Equal(3, foreignBefore.RefreshTokens);

        await AssertSharedRoleExistsAsync(
            provider, sharedRole);
    }

    [Fact]
    public async Task PurgeAccount_WhenRetentionNotElapsed_PreservesAllOwnedData()
    {
        await using var database =
            await postgres.CreateDatabaseAsync();

        await using var provider = await CreateProviderAsync(
            database.ConnectionString,
            minimumPurgeAge: TimeSpan.FromDays(30));

        var admin = await CreateAdminAsync(provider);
        var target = await CreateUserAsync(provider);

        var sharedRole = await CreateSharedRoleAsync(provider);

        await SeedOwnedDataAsync(
            provider, target, sharedRole);

        await IssueSessionAsync(
            provider, target, Now.AddMinutes(-5));

        await DeleteAsync(provider, admin, target);

        var before = await ReadPersistenceSnapshotAsync(
            provider, target);

        var exception =
            await Assert.ThrowsAsync<UAuthConflictException>(
                () => PurgeAsync(provider, admin, target));

        Assert.Equal(
            "purge_retention_period_not_elapsed",
            exception.Code);

        var after = await ReadPersistenceSnapshotAsync(
            provider, target);

        Assert.Equal(before, after);

        var lifecycle = await ReadLifecycleAsync(
            provider, target);

        Assert.NotNull(lifecycle);
        Assert.True(lifecycle.IsDeleted);

        await AssertSharedRoleExistsAsync(
            provider, sharedRole);
    }

    [Fact]
    public async Task PurgeAccount_WhenLifecycleDeleteFails_RollsBackAllOwnedData()
    {
        await using var database =
            await postgres.CreateDatabaseAsync();

        await using var provider =
            await CreateProviderAsync(database.ConnectionString);

        var admin = await CreateAdminAsync(provider);
        var target = await CreateUserAsync(provider);
        var unrelated = await CreateUserAsync(provider);

        var sharedRole = await CreateSharedRoleAsync(provider);

        await SeedOwnedDataAsync(
            provider, target, sharedRole);

        await SeedOwnedDataAsync(
            provider, unrelated, sharedRole);

        var first = await IssueSessionAsync(
            provider, target, Now.AddMinutes(-10));

        var second = await IssueSessionAsync(
            provider, target, Now.AddMinutes(-5));

        var foreign = await IssueSessionAsync(
            provider, unrelated, Now.AddMinutes(-5));

        await DeleteAsync(provider, admin, target);

        var before = await ReadPersistenceSnapshotAsync(
            provider, target);

        var foreignBefore = await ReadPersistenceSnapshotAsync(
            provider, unrelated);

        var adminBefore = await ReadPersistenceSnapshotAsync(
            provider, admin);

        var lifecycleBefore = await ReadLifecycleAsync(
            provider, target);

        Assert.NotNull(lifecycleBefore);
        Assert.True(lifecycleBefore.IsDeleted);

        Assert.Equal(2, before.Profiles);
        Assert.Equal(2, before.Identifiers);
        Assert.Equal(2, before.Credentials);
        Assert.Equal(2, before.PasswordHistory);
        Assert.Equal(1, before.RoleAssignments);
        Assert.Equal(1, before.Roots);
        Assert.Equal(2, before.Chains);
        Assert.Equal(2, before.Sessions);
        Assert.Equal(1, before.AuthenticationSecurityStates);

        await SetPurgeFailureAsync<UserLifecycleProjection>(
            provider, enabled: true);

        var exception = await Record.ExceptionAsync(
            () => PurgeAsync(provider, admin, target));

        AssertInjectedPurgeFailure(exception);

        var after = await ReadPersistenceSnapshotAsync(
            provider, target);

        var foreignAfter = await ReadPersistenceSnapshotAsync(
            provider, unrelated);

        var adminAfter = await ReadPersistenceSnapshotAsync(
            provider, admin);

        Assert.Equal(before, after);
        Assert.Equal(foreignBefore, foreignAfter);
        Assert.Equal(adminBefore, adminAfter);

        var lifecycleAfter = await ReadLifecycleAsync(
            provider, target);

        Assert.NotNull(lifecycleAfter);
        Assert.True(lifecycleAfter.IsDeleted);

        Assert.Equal(
            lifecycleBefore.DeletedAt,
            lifecycleAfter.DeletedAt);

        Assert.Equal(
            lifecycleBefore.Version,
            lifecycleAfter.Version);

        Assert.Equal(
            lifecycleBefore.SecurityVersion,
            lifecycleAfter.SecurityVersion);

        await AssertSharedRoleExistsAsync(
            provider, sharedRole);

        await using var verification =
            provider.CreateAsyncScope();

        var store = verification.ServiceProvider
            .GetRequiredService<ISessionStoreFactory>()
            .Create(Tenant);

        var ct = TestContext.Current.CancellationToken;

        var firstSession = await store.GetSessionAsync(
            first.Session.SessionId, ct);

        var secondSession = await store.GetSessionAsync(
            second.Session.SessionId, ct);

        var foreignSession = await store.GetSessionAsync(
            foreign.Session.SessionId, ct);

        Assert.NotNull(firstSession);
        Assert.NotNull(secondSession);
        Assert.NotNull(foreignSession);

        Assert.True(firstSession.IsRevoked);
        Assert.True(secondSession.IsRevoked);
        Assert.False(foreignSession.IsRevoked);
    }

    [Theory]
    [InlineData("sessions")]
    [InlineData("chains")]
    [InlineData("roots")]
    [InlineData("authentication")]
    [InlineData("password_history")]
    [InlineData("credentials")]
    [InlineData("role_assignments")]
    [InlineData("identifiers")]
    [InlineData("profiles")]
    [InlineData("lifecycle")]
    public async Task PurgeAccount_WhenDatabaseStageFails_RollsBackAndCanRetry(
    string stage)
    {
        await using var database =
            await postgres.CreateDatabaseAsync();

        await using var provider =
            await CreateProviderAsync(database.ConnectionString);

        var admin = await CreateAdminAsync(provider);
        var target = await CreateUserAsync(provider);
        var unrelated = await CreateUserAsync(provider);

        var sharedRole = await CreateSharedRoleAsync(provider);

        await SeedOwnedDataAsync(
            provider, target, sharedRole);

        await SeedOwnedDataAsync(
            provider, unrelated, sharedRole);

        await IssueSessionAsync(
            provider, target, Now.AddMinutes(-5));

        await IssueSessionAsync(
            provider, unrelated, Now.AddMinutes(-5));

        await DeleteAsync(provider, admin, target);

        var before = await ReadPersistenceSnapshotAsync(
            provider, target);

        var foreignBefore = await ReadPersistenceSnapshotAsync(
            provider, unrelated);

        await SetPurgeFailureAsync(
            provider, stage, enabled: true);

        var exception = await Record.ExceptionAsync(
            () => PurgeAsync(provider, admin, target));

        AssertInjectedPurgeFailure(exception);

        var afterFailure =
            await ReadPersistenceSnapshotAsync(
                provider, target);

        Assert.Equal(before, afterFailure);

        Assert.Equal(
            foreignBefore,
            await ReadPersistenceSnapshotAsync(
                provider, unrelated));

        var lifecycle = await ReadLifecycleAsync(
            provider, target);

        Assert.NotNull(lifecycle);
        Assert.True(lifecycle.IsDeleted);

        // Remove the injected database failure.
        await SetPurgeFailureAsync(
            provider, stage, enabled: false);

        // The operation must remain retryable.
        await PurgeAsync(provider, admin, target);

        Assert.Equal(
            UserPersistenceSnapshot.Empty,
            await ReadPersistenceSnapshotAsync(
                provider, target));

        Assert.Equal(
            foreignBefore,
            await ReadPersistenceSnapshotAsync(
                provider, unrelated));

        await AssertSharedRoleExistsAsync(
            provider, sharedRole);
    }

    [Fact]
    public async Task PurgeAccount_WhenTransactionFails_CanRetryInSameScope()
    {
        await using var database =
            await postgres.CreateDatabaseAsync();

        await using var provider =
            await CreateProviderAsync(database.ConnectionString);

        var admin = await CreateAdminAsync(provider);
        var target = await CreateUserAsync(provider);

        var sharedRole = await CreateSharedRoleAsync(provider);

        await SeedOwnedDataAsync(
            provider, target, sharedRole);

        await IssueSessionAsync(
            provider, target, Now.AddMinutes(-5));

        await DeleteAsync(provider, admin, target);

        var before = await ReadPersistenceSnapshotAsync(
            provider, target);

        await SetPurgeFailureAsync<UserLifecycleProjection>(
            provider, enabled: true);

        await using var operationScope =
            provider.CreateAsyncScope();

        var sp = operationScope.ServiceProvider;

        var db = sp.GetRequiredService<UAuthDbContext>();

        var service = sp
            .GetRequiredService<IUserApplicationService>();

        var context = Context(
            UAuthActions.Users.PurgeAdmin,
            admin,
            target);

        var ct = TestContext.Current.CancellationToken;

        var exception = await Record.ExceptionAsync(
            () => service.PurgeUserAsync(context, ct));

        AssertInjectedPurgeFailure(exception);

        Assert.Null(db.Database.CurrentTransaction);

        Assert.Empty(db.ChangeTracker.Entries());

        Assert.Equal(
            before,
            await ReadPersistenceSnapshotAsync(
                provider, target));

        await SetPurgeFailureAsync<UserLifecycleProjection>(
            provider, enabled: false);

        // Same application service, same scope, same DbContext.
        await service.PurgeUserAsync(context, ct);

        Assert.Null(db.Database.CurrentTransaction);

        Assert.Equal(
            UserPersistenceSnapshot.Empty,
            await ReadPersistenceSnapshotAsync(
                provider, target));
    }

    [Fact]
    public async Task DeleteAccount_RevokesAllRefreshTokens()
    {
        await using var database =
            await postgres.CreateDatabaseAsync();

        await using var provider =
            await CreateProviderAsync(database.ConnectionString);

        var admin = await CreateAdminAsync(provider);
        var target = await CreateUserAsync(provider);
        var unrelated = await CreateUserAsync(provider);

        await IssueSessionAsync(
            provider, target, Now.AddMinutes(-10));

        await IssueSessionAsync(
            provider, unrelated, Now.AddMinutes(-10));

        await SeedRefreshTokensAsync(provider, target);
        await SeedRefreshTokensAsync(provider, unrelated);

        var before = await ReadRefreshTokensAsync(
            provider, target);

        var foreignBefore = await ReadRefreshTokensAsync(
            provider, unrelated);

        Assert.Equal(3, before.Length);

        Assert.Equal(
            2, before.Count(x => x.RevokedAt is null));

        Assert.Single(
            before, x => x.SessionId is null);

        await DeleteAsync(provider, admin, target);

        var after = await ReadRefreshTokensAsync(
            provider, target);

        Assert.Equal(3, after.Length);

        foreach (var original in before)
        {
            var current = Assert.Single(
                after,
                x => x.TokenId == original.TokenId);

            Assert.Equal(
                original.RevokedAt ?? Now,
                current.RevokedAt);

            Assert.Equal(
                original.TokenHash,
                current.TokenHash);

            Assert.Equal(
                original.ExpiresAt,
                current.ExpiresAt);

            Assert.Equal(
                original.RefreshChainId,
                current.RefreshChainId);

            Assert.Equal(
                original.OwnerSecurityVersion,
                current.OwnerSecurityVersion);
        }

        Assert.Equal(
            foreignBefore,
            await ReadRefreshTokensAsync(
                provider, unrelated));
    }

    [Fact]
    public async Task RestoreAccount_DoesNotReactivateRefreshTokens()
    {
        await using var database =
            await postgres.CreateDatabaseAsync();

        await using var provider =
            await CreateProviderAsync(database.ConnectionString);

        var admin = await CreateAdminAsync(provider);
        var target = await CreateUserAsync(provider);

        await IssueSessionAsync(
            provider, target, Now.AddMinutes(-10));

        await SeedRefreshTokensAsync(provider, target);

        await DeleteAsync(provider, admin, target);

        var deleted = await ReadRefreshTokensAsync(
            provider, target);

        Assert.Equal(3, deleted.Length);

        Assert.All(deleted, token =>
            Assert.NotNull(token.RevokedAt));

        await RestoreAsync(provider, admin, target);

        var restored = await ReadRefreshTokensAsync(
            provider, target);

        Assert.Equal(deleted, restored);

        var lifecycle = await ReadLifecycleAsync(
            provider, target);

        Assert.NotNull(lifecycle);
        Assert.False(lifecycle.IsDeleted);
        Assert.True(lifecycle.IsActive);

        Assert.All(restored, token =>
        {
            Assert.NotNull(token.RevokedAt);

            Assert.True(
                token.OwnerSecurityVersion <
                lifecycle.SecurityVersion);
        });
    }

    [Fact]
    public async Task PurgeAccount_RemovesAllRefreshTokens()
    {
        await using var database =
            await postgres.CreateDatabaseAsync();

        await using var provider =
            await CreateProviderAsync(database.ConnectionString);

        var admin = await CreateAdminAsync(provider);
        var target = await CreateUserAsync(provider);
        var unrelated = await CreateUserAsync(provider);

        await IssueSessionAsync(
            provider, target, Now.AddMinutes(-10));

        await IssueSessionAsync(
            provider, unrelated, Now.AddMinutes(-10));

        await SeedRefreshTokensAsync(provider, target);
        await SeedRefreshTokensAsync(provider, unrelated);

        var foreignBefore = await ReadRefreshTokensAsync(
            provider, unrelated);

        await DeleteAsync(provider, admin, target);

        var deleted = await ReadRefreshTokensAsync(
            provider, target);

        Assert.Equal(3, deleted.Length);

        await PurgeAsync(provider, admin, target);

        Assert.Empty(
            await ReadRefreshTokensAsync(
                provider, target));

        Assert.Equal(
            foreignBefore,
            await ReadRefreshTokensAsync(
                provider, unrelated));

        Assert.Null(
            await ReadLifecycleAsync(
                provider, target));
    }

    [Fact]
    public async Task PurgeRole_WhenRoleDeleteFails_RollsBackAssignmentsAndCanRetry()
    {
        await using var database =
            await postgres.CreateDatabaseAsync();

        await using var provider =
            await CreateProviderAsync(database.ConnectionString);

        var admin = await CreateAdminAsync(provider);
        var firstUser = await CreateUserAsync(provider);
        var secondUser = await CreateUserAsync(provider);

        var targetRole = await CreateSharedRoleAsync(provider);
        var unrelatedRole = await CreateSharedRoleAsync(provider);

        var ct = TestContext.Current.CancellationToken;

        await using (var seedScope = provider.CreateAsyncScope())
        {
            var assignments = seedScope.ServiceProvider
                .GetRequiredService<IUserRoleStoreFactory>()
                .Create(Tenant);

            await assignments.AssignAsync(
                firstUser, targetRole, Now, ct);

            await assignments.AssignAsync(
                secondUser, targetRole, Now, ct);

            await assignments.AssignAsync(
                firstUser, unrelatedRole, Now, ct);

            await assignments.AssignAsync(
                secondUser, unrelatedRole, Now, ct);
        }

        await using (var deleteScope = provider.CreateAsyncScope())
        {
            var service = deleteScope.ServiceProvider
                .GetRequiredService<IRoleService>();

            var result = await service.DeleteAsync(
                RoleContext(
                    UAuthActions.Authorization.Roles.DeleteAdmin,
                    admin),
                targetRole,
                ct);

            Assert.Equal(0, result.RemovedAssignments);
        }

        var before = await ReadRolePersistenceAsync(
            provider, targetRole);

        var unrelatedBefore = await ReadRolePersistenceAsync(
            provider, unrelatedRole);

        Assert.Equal(
            new RolePersistenceSnapshot(1, 1, 2, 2),
            before);

        Assert.Equal(
            new RolePersistenceSnapshot(1, 0, 2, 2),
            unrelatedBefore);

        await SetPurgeFailureAsync<RoleProjection>(
            provider, enabled: true);

        await using var operationScope =
            provider.CreateAsyncScope();

        var sp = operationScope.ServiceProvider;

        var db = sp.GetRequiredService<UAuthDbContext>();
        var roleService = sp.GetRequiredService<IRoleService>();

        var context = RoleContext(
            UAuthActions.Authorization.Roles.PurgeAdmin,
            admin);

        var exception = await Record.ExceptionAsync(
            () => roleService.PurgeAsync(
                context, targetRole, ct));

        AssertInjectedPurgeFailure(exception);

        Assert.Null(db.Database.CurrentTransaction);
        Assert.Empty(db.ChangeTracker.Entries());

        Assert.Equal(
            before,
            await ReadRolePersistenceAsync(
                provider, targetRole));

        Assert.Equal(
            unrelatedBefore,
            await ReadRolePersistenceAsync(
                provider, unrelatedRole));

        // Remove the database failure.
        await SetPurgeFailureAsync<RoleProjection>(
            provider, enabled: false);

        // Retry in the same DI scope.
        await roleService.PurgeAsync(
            context, targetRole, ct);

        Assert.Null(db.Database.CurrentTransaction);

        Assert.Equal(
            new RolePersistenceSnapshot(0, 0, 0, 0),
            await ReadRolePersistenceAsync(
                provider, targetRole));

        Assert.Equal(
            unrelatedBefore,
            await ReadRolePersistenceAsync(
                provider, unrelatedRole));
    }

    [Theory]
    [InlineData("password_history")]
    [InlineData("credentials")]
    public async Task PurgeCredential_WhenDatabaseStageFails_RollsBackAndCanRetry(
    string stage)
    {
        await using var database =
            await postgres.CreateDatabaseAsync();

        await using var provider =
            await CreateProviderAsync(database.ConnectionString);

        var admin = await CreateAdminAsync(provider);
        var target = await CreateUserAsync(provider);
        var unrelated = await CreateUserAsync(provider);

        var sharedRole = await CreateSharedRoleAsync(provider);

        await SeedOwnedDataAsync(
            provider, target, sharedRole);

        await SeedOwnedDataAsync(
            provider, unrelated, sharedRole);

        var (activeId, deletedId) =
            await ReadCredentialIdsAsync(provider, target);

        var (foreignActiveId, foreignDeletedId) =
            await ReadCredentialIdsAsync(provider, unrelated);

        var credentialBefore =
            await ReadCredentialPersistenceAsync(
                provider, deletedId);

        var historyBefore =
            await ReadPasswordHistoryAsync(
                provider, deletedId);

        var activeBefore =
            await ReadCredentialPersistenceAsync(
                provider, activeId);

        var activeHistoryBefore =
            await ReadPasswordHistoryAsync(
                provider, activeId);

        var foreignBefore =
            await ReadPersistenceSnapshotAsync(
                provider, unrelated);

        var foreignActiveBefore =
            await ReadCredentialPersistenceAsync(
                provider, foreignActiveId);

        var foreignDeletedBefore =
            await ReadCredentialPersistenceAsync(
                provider, foreignDeletedId);

        Assert.NotNull(credentialBefore);
        Assert.NotNull(credentialBefore.DeletedAt);
        Assert.NotNull(credentialBefore.RevokedAt);

        Assert.Single(historyBefore);
        Assert.Single(activeHistoryBefore);

        var ownerBefore = await ReadLifecycleAsync(
            provider, target);

        Assert.NotNull(ownerBefore);
        Assert.True(ownerBefore.IsActive);

        await SetPurgeFailureAsync(
            provider, stage, enabled: true);

        await using var operationScope =
            provider.CreateAsyncScope();

        var sp = operationScope.ServiceProvider;

        var db = sp.GetRequiredService<UAuthDbContext>();

        var service = sp
            .GetRequiredService<ICredentialManagementService>();

        var context = Context(
            UAuthActions.Credentials.PurgeAdmin,
            admin,
            target);

        var ct = TestContext.Current.CancellationToken;

        var exception = await Record.ExceptionAsync(
            () => service.PurgeAsync(
                context, deletedId, ct));

        AssertInjectedPurgeFailure(exception);

        Assert.Null(db.Database.CurrentTransaction);
        Assert.Empty(db.ChangeTracker.Entries());

        // The deleted credential and its history must survive.
        Assert.Equal(
            credentialBefore,
            await ReadCredentialPersistenceAsync(
                provider, deletedId));

        Assert.Equal(
            historyBefore,
            await ReadPasswordHistoryAsync(
                provider, deletedId));

        // The active credential must remain untouched.
        Assert.Equal(
            activeBefore,
            await ReadCredentialPersistenceAsync(
                provider, activeId));

        Assert.Equal(
            activeHistoryBefore,
            await ReadPasswordHistoryAsync(
                provider, activeId));

        Assert.Equal(
            foreignBefore,
            await ReadPersistenceSnapshotAsync(
                provider, unrelated));

        // Remove the database failure.
        await SetPurgeFailureAsync(
            provider, stage, enabled: false);

        // Retry in the same DI scope.
        var result = await service.PurgeAsync(
            context, deletedId, ct);

        Assert.True(result.IsSuccess);

        Assert.Null(db.Database.CurrentTransaction);

        // Only the requested credential and its history
        // must be physically removed.
        Assert.Null(
            await ReadCredentialPersistenceAsync(
                provider, deletedId));

        Assert.Empty(
            await ReadPasswordHistoryAsync(
                provider, deletedId));

        Assert.Equal(
            activeBefore,
            await ReadCredentialPersistenceAsync(
                provider, activeId));

        Assert.Equal(
            activeHistoryBefore,
            await ReadPasswordHistoryAsync(
                provider, activeId));

        Assert.Equal(
            foreignBefore,
            await ReadPersistenceSnapshotAsync(
                provider, unrelated));

        Assert.Equal(
            foreignActiveBefore,
            await ReadCredentialPersistenceAsync(
                provider, foreignActiveId));

        Assert.Equal(
            foreignDeletedBefore,
            await ReadCredentialPersistenceAsync(
                provider, foreignDeletedId));

        var ownerAfter = await ReadLifecycleAsync(
            provider, target);

        Assert.NotNull(ownerAfter);
        Assert.True(ownerAfter.IsActive);

        Assert.Equal(
            ownerBefore.SecurityVersion,
            ownerAfter.SecurityVersion);

        Assert.Equal(
            ownerBefore.Version,
            ownerAfter.Version);
    }

    [Fact]
    public async Task PurgeCredential_WhenCredentialIsActive_PreservesHistory()
    {
        await using var database =
            await postgres.CreateDatabaseAsync();

        await using var provider =
            await CreateProviderAsync(database.ConnectionString);

        var admin = await CreateAdminAsync(provider);
        var target = await CreateUserAsync(provider);

        var sharedRole = await CreateSharedRoleAsync(provider);

        await SeedOwnedDataAsync(
            provider, target, sharedRole);

        var (activeId, _) =
            await ReadCredentialIdsAsync(provider, target);

        var credentialBefore =
            await ReadCredentialPersistenceAsync(
                provider, activeId);

        var historyBefore =
            await ReadPasswordHistoryAsync(
                provider, activeId);

        Assert.NotNull(credentialBefore);
        Assert.Null(credentialBefore.DeletedAt);
        Assert.Single(historyBefore);

        await using var scope =
            provider.CreateAsyncScope();

        var service = scope.ServiceProvider
            .GetRequiredService<ICredentialManagementService>();

        var context = Context(
            UAuthActions.Credentials.PurgeAdmin,
            admin,
            target);

        var ct = TestContext.Current.CancellationToken;

        var exception =
            await Assert.ThrowsAsync<UAuthConflictException>(
                () => service.PurgeAsync(
                    context, activeId, ct));

        Assert.Equal(
            "entity_not_deleted",
            exception.Code);

        Assert.Equal(
            credentialBefore,
            await ReadCredentialPersistenceAsync(
                provider, activeId));

        Assert.Equal(
            historyBefore,
            await ReadPasswordHistoryAsync(
                provider, activeId));
    }

    [Theory]
    [InlineData(UAuthMode.PureOpaque)]
    [InlineData(UAuthMode.Hybrid)]
    [InlineData(UAuthMode.SemiHybrid)]
    public async Task IssueSession_WhenAccountDeleted_RejectsStaleSecurityVersion(
    UAuthMode mode)
    {
        await using var database =
            await postgres.CreateDatabaseAsync();

        await using var provider =
            await CreateProviderAsync(database.ConnectionString);

        var admin = await CreateAdminAsync(provider);
        var target = await CreateUserAsync(provider);

        // Authentication observes the account before deletion.
        var original = await ReadLifecycleAsync(
            provider, target);

        Assert.NotNull(original);
        Assert.True(original.IsActive);

        var staleSecurityVersion =
            original.SecurityVersion;

        await DeleteAsync(provider, admin, target);

        var deleted = await ReadLifecycleAsync(
            provider, target);

        Assert.NotNull(deleted);
        Assert.True(deleted.IsDeleted);

        Assert.True(
            deleted.SecurityVersion >
            staleSecurityVersion);

        // Authentication attempts to complete using its old snapshot.
        var exception =
            await Assert.ThrowsAsync<UAuthConflictException>(
                () => IssueSessionAsync(
                    provider,
                    target,
                    Now.AddMinutes(1),
                    expectedSecurityVersion: staleSecurityVersion,
                    mode: mode));

        Assert.Equal(
            "authentication_security_state_changed",
            exception.Code);

        var persisted = await ReadPersistenceSnapshotAsync(
            provider, target);

        Assert.Equal(0, persisted.Roots);
        Assert.Equal(0, persisted.Chains);
        Assert.Equal(0, persisted.Sessions);
        Assert.Equal(0, persisted.RefreshTokens);
    }

    [Theory]
    [InlineData(UAuthMode.PureOpaque)]
    [InlineData(UAuthMode.Hybrid)]
    [InlineData(UAuthMode.SemiHybrid)]
    public async Task IssueSession_WhenAccountDeleted_RejectsCurrentSecurityVersion(
    UAuthMode mode)
    {
        await using var database =
            await postgres.CreateDatabaseAsync();

        await using var provider =
            await CreateProviderAsync(database.ConnectionString);

        var admin = await CreateAdminAsync(provider);
        var target = await CreateUserAsync(provider);

        await DeleteAsync(provider, admin, target);

        var deleted = await ReadLifecycleAsync(
            provider, target);

        Assert.NotNull(deleted);
        Assert.True(deleted.IsDeleted);

        var exception =
            await Assert.ThrowsAsync<UAuthConflictException>(
                () => IssueSessionAsync(
                    provider,
                    target,
                    Now.AddMinutes(1),
                    expectedSecurityVersion: deleted.SecurityVersion,
                    mode: mode));

        Assert.Equal(
            "authentication_security_state_changed",
            exception.Code);

        var persisted = await ReadPersistenceSnapshotAsync(
            provider, target);

        Assert.Equal(0, persisted.Roots);
        Assert.Equal(0, persisted.Chains);
        Assert.Equal(0, persisted.Sessions);
    }

    [Theory]
    [InlineData(UAuthMode.PureOpaque)]
    [InlineData(UAuthMode.Hybrid)]
    [InlineData(UAuthMode.SemiHybrid)]
    public async Task IssueSession_AfterAccountRestore_RejectsOldSecurityVersion(
    UAuthMode mode)
    {
        await using var database =
            await postgres.CreateDatabaseAsync();

        await using var provider =
            await CreateProviderAsync(database.ConnectionString);

        var admin = await CreateAdminAsync(provider);
        var target = await CreateUserAsync(provider);

        var original = await ReadLifecycleAsync(
            provider, target);

        Assert.NotNull(original);

        var staleSecurityVersion =
            original.SecurityVersion;

        await DeleteAsync(provider, admin, target);

        await RestoreAsync(provider, admin, target);

        var restored = await ReadLifecycleAsync(
            provider, target);

        Assert.NotNull(restored);
        Assert.False(restored.IsDeleted);
        Assert.True(restored.IsActive);

        Assert.True(
            restored.SecurityVersion >
            staleSecurityVersion);

        // The old authentication attempt must not survive restore.
        var exception =
            await Assert.ThrowsAsync<UAuthConflictException>(
                () => IssueSessionAsync(
                    provider,
                    target,
                    Now.AddMinutes(1),
                    expectedSecurityVersion: staleSecurityVersion,
                    mode: mode));

        Assert.Equal(
            "authentication_security_state_changed",
            exception.Code);

        var afterFailure =
            await ReadPersistenceSnapshotAsync(
                provider, target);

        Assert.Equal(0, afterFailure.Roots);
        Assert.Equal(0, afterFailure.Chains);
        Assert.Equal(0, afterFailure.Sessions);

        // A fresh authentication attempt must succeed.
        var issued = await IssueSessionAsync(
            provider,
            target,
            Now.AddMinutes(2),
            expectedSecurityVersion: restored.SecurityVersion,
            mode: mode);

        Assert.NotNull(issued);

        var afterSuccess =
            await ReadPersistenceSnapshotAsync(
                provider, target);

        Assert.Equal(1, afterSuccess.Roots);
        Assert.Equal(1, afterSuccess.Chains);
        Assert.Equal(1, afterSuccess.Sessions);
    }

    [Theory]
    [InlineData(UAuthMode.PureOpaque)]
    [InlineData(UAuthMode.Hybrid)]
    [InlineData(UAuthMode.SemiHybrid)]
    public async Task IssueSession_WhenAccountPurged_DoesNotRecreateAuthenticationData(
    UAuthMode mode)
    {
        await using var database =
            await postgres.CreateDatabaseAsync();

        await using var provider =
            await CreateProviderAsync(database.ConnectionString);

        var admin = await CreateAdminAsync(provider);
        var target = await CreateUserAsync(provider);

        var original = await ReadLifecycleAsync(
            provider, target);

        Assert.NotNull(original);

        await IssueSessionAsync(
            provider,
            target,
            Now.AddMinutes(-5),
            mode: mode);

        await DeleteAsync(provider, admin, target);

        await PurgeAsync(provider, admin, target);

        Assert.Null(
            await ReadLifecycleAsync(
                provider, target));

        var exception =
            await Assert.ThrowsAsync<UAuthConflictException>(
                () => IssueSessionAsync(
                    provider,
                    target,
                    Now.AddMinutes(1),
                    expectedSecurityVersion: original.SecurityVersion,
                    mode: mode));

        Assert.Equal(
            "authentication_security_state_changed",
            exception.Code);

        Assert.Equal(
            UserPersistenceSnapshot.Empty,
            await ReadPersistenceSnapshotAsync(
                provider, target));
    }

    [Theory]
    [InlineData(UAuthMode.PureOpaque)]
    [InlineData(UAuthMode.Hybrid)]
    [InlineData(UAuthMode.SemiHybrid)]
    public async Task ConcurrentDeleteAndSessionIssuance_NeverLeavesActiveSession(
    UAuthMode mode)
    {
        await using var database =
            await postgres.CreateDatabaseAsync();

        await using var provider =
            await CreateProviderAsync(database.ConnectionString);

        var admin = await CreateAdminAsync(provider);
        var target = await CreateUserAsync(provider);

        var original = await ReadLifecycleAsync(
            provider, target);

        Assert.NotNull(original);

        var ct = TestContext.Current.CancellationToken;

        var start = new TaskCompletionSource<bool>(
            TaskCreationOptions.RunContinuationsAsynchronously);

        async Task<Exception?> AttemptIssuanceAsync()
        {
            await start.Task.WaitAsync(ct);

            return await Record.ExceptionAsync(
                () => IssueSessionAsync(
                    provider,
                    target,
                    Now,
                    expectedSecurityVersion: original.SecurityVersion,
                    mode: mode));
        }

        async Task<Exception?> AttemptDeleteAsync()
        {
            await start.Task.WaitAsync(ct);

            return await Record.ExceptionAsync(
                () => DeleteAsync(
                    provider, admin, target));
        }

        var issuanceTask = AttemptIssuanceAsync();
        var deleteTask = AttemptDeleteAsync();

        start.SetResult(true);

        await Task.WhenAll(
            issuanceTask, deleteTask);

        var issuanceError = await issuanceTask;
        var deleteError = await deleteTask;

        // Delete must complete successfully.
        Assert.Null(deleteError);

        // Issuance may succeed before deletion, or safely fail.
        if (issuanceError is not null)
        {
            AssertAuthenticationConcurrencyFailure(
                issuanceError);
        }

        var lifecycle = await ReadLifecycleAsync(
            provider, target);

        Assert.NotNull(lifecycle);
        Assert.True(lifecycle.IsDeleted);

        Assert.True(
            lifecycle.SecurityVersion >
            original.SecurityVersion);

        await using var verification =
            provider.CreateAsyncScope();

        var db = verification.ServiceProvider
            .GetRequiredService<UAuthDbContext>();

        var roots = await db.Roots
            .IgnoreQueryFilters()
            .AsNoTracking()
            .Where(x =>
                x.Tenant == Tenant &&
                x.UserKey == target)
            .ToListAsync(ct);

        var chains = await db.Chains
            .IgnoreQueryFilters()
            .AsNoTracking()
            .Where(x =>
                x.Tenant == Tenant &&
                x.UserKey == target)
            .ToListAsync(ct);

        var sessions = await db.Sessions
            .IgnoreQueryFilters()
            .AsNoTracking()
            .Where(x =>
                x.Tenant == Tenant &&
                x.UserKey == target)
            .ToListAsync(ct);

        Assert.All(roots, root =>
            Assert.NotNull(root.RevokedAt));

        Assert.All(chains, chain =>
            Assert.NotNull(chain.RevokedAt));

        Assert.All(sessions, session =>
            Assert.NotNull(session.RevokedAt));

        if (issuanceError is null)
        {
            Assert.Single(roots);
            Assert.Single(chains);
            Assert.Single(sessions);
        }
        else
        {
            Assert.Empty(roots);
            Assert.Empty(chains);
            Assert.Empty(sessions);
        }
    }

    [Theory]
    [InlineData(UAuthMode.PureOpaque)]
    [InlineData(UAuthMode.Hybrid)]
    [InlineData(UAuthMode.SemiHybrid)]
    public async Task RotateSession_WhenAccountActive_PreservesLineage(UAuthMode mode)
    {
        await using var database =
            await postgres.CreateDatabaseAsync();

        await using var provider =
            await CreateProviderAsync(database.ConnectionString);

        var target = await CreateUserAsync(provider);

        var original = await IssueSessionAsync(
            provider,
            target,
            Now.AddMinutes(-5),
            mode: mode);

        var rotated = await RotateSessionAsync(
            provider,
            target,
            original.Session.SessionId,
            original.Session.Device,
            mode,
            Now);

        Assert.NotEqual(
            original.Session.SessionId,
            rotated.Session.SessionId);

        Assert.Equal(0L, rotated.Session.Version);

        Assert.Equal(
            original.Session.ChainId,
            rotated.Session.ChainId);

        await using var verification =
            provider.CreateAsyncScope();

        var store = verification.ServiceProvider
            .GetRequiredService<ISessionStoreFactory>()
            .Create(Tenant);

        var ct = TestContext.Current.CancellationToken;

        var oldSession = await store.GetSessionAsync(
            original.Session.SessionId, ct);

        var newSession = await store.GetSessionAsync(
            rotated.Session.SessionId, ct);

        var chain = await store.GetChainAsync(
            original.Session.ChainId, ct);

        Assert.NotNull(oldSession);
        Assert.NotNull(newSession);
        Assert.NotNull(chain);

        Assert.True(oldSession.IsRevoked);
        Assert.False(newSession.IsRevoked);
        Assert.False(chain.IsRevoked);

        Assert.Equal(
            newSession.SessionId,
            chain.ActiveSessionId);

        Assert.Equal(0L, newSession.Version);

        Assert.Equal(
            original.Session.Version + 1,
            oldSession.Version);

        var snapshot = await ReadPersistenceSnapshotAsync(
            provider, target);

        Assert.Equal(1, snapshot.Roots);
        Assert.Equal(1, snapshot.Chains);
        Assert.Equal(2, snapshot.Sessions);
    }

    [Theory]
    [InlineData(UAuthMode.PureOpaque)]
    [InlineData(UAuthMode.Hybrid)]
    [InlineData(UAuthMode.SemiHybrid)]
    public async Task RotateSession_WhenAccountDeleted_RejectsRotation(
    UAuthMode mode)
    {
        await using var database =
            await postgres.CreateDatabaseAsync();

        await using var provider =
            await CreateProviderAsync(database.ConnectionString);

        var admin = await CreateAdminAsync(provider);
        var target = await CreateUserAsync(provider);

        var original = await IssueSessionAsync(
            provider,
            target,
            Now.AddMinutes(-5),
            mode: mode);

        await DeleteAsync(provider, admin, target);

        var before = await ReadPersistenceSnapshotAsync(
            provider, target);

        var exception =
            await Assert.ThrowsAsync<SecurityException>(
                () => RotateSessionAsync(
                    provider,
                    target,
                    original.Session.SessionId,
                    original.Session.Device,
                    mode,
                    Now.AddMinutes(1)));

        Assert.Equal(
            "Session root not found or revoked.",
            exception.Message);

        Assert.Equal(
            before,
            await ReadPersistenceSnapshotAsync(
                provider, target));

        await using var verification =
            provider.CreateAsyncScope();

        var store = verification.ServiceProvider
            .GetRequiredService<ISessionStoreFactory>()
            .Create(Tenant);

        var ct = TestContext.Current.CancellationToken;

        var session = await store.GetSessionAsync(
            original.Session.SessionId, ct);

        Assert.NotNull(session);
        Assert.True(session.IsRevoked);

        Assert.Null(
            await store.GetActiveRootByUserAsync(
                target, ct));
    }

    [Theory]
    [InlineData(UAuthMode.PureOpaque, false)]
    [InlineData(UAuthMode.PureOpaque, true)]
    [InlineData(UAuthMode.Hybrid, false)]
    [InlineData(UAuthMode.Hybrid, true)]
    [InlineData(UAuthMode.SemiHybrid, false)]
    [InlineData(UAuthMode.SemiHybrid, true)]
    public async Task RotateSession_AfterAccountRestore_RejectsHistoricalSession(
    UAuthMode mode,
    bool establishNewRoot)
    {
        await using var database =
            await postgres.CreateDatabaseAsync();

        await using var provider =
            await CreateProviderAsync(database.ConnectionString);

        var admin = await CreateAdminAsync(provider);
        var target = await CreateUserAsync(provider);

        var original = await IssueSessionAsync(
            provider,
            target,
            Now.AddMinutes(-5),
            mode: mode);

        await DeleteAsync(provider, admin, target);
        await RestoreAsync(provider, admin, target);

        IssuedSession? fresh = null;

        if (establishNewRoot)
        {
            fresh = await IssueSessionAsync(
                provider,
                target,
                Now.AddMinutes(1),
                mode: mode);
        }

        var before = await ReadPersistenceSnapshotAsync(
            provider, target);

        var exception =
            await Assert.ThrowsAsync<SecurityException>(
                () => RotateSessionAsync(
                    provider,
                    target,
                    original.Session.SessionId,
                    original.Session.Device,
                    mode,
                    Now.AddMinutes(2)));

        Assert.Equal(
            establishNewRoot
                ? "Session is not valid."
                : "Session root not found or revoked.",
            exception.Message);

        Assert.Equal(
            before,
            await ReadPersistenceSnapshotAsync(
                provider, target));

        await using var verification =
            provider.CreateAsyncScope();

        var store = verification.ServiceProvider
            .GetRequiredService<ISessionStoreFactory>()
            .Create(Tenant);

        var ct = TestContext.Current.CancellationToken;

        var historical = await store.GetSessionAsync(
            original.Session.SessionId, ct);

        Assert.NotNull(historical);
        Assert.True(historical.IsRevoked);

        if (fresh is not null)
        {
            var current = await store.GetSessionAsync(
                fresh.Session.SessionId, ct);

            Assert.NotNull(current);
            Assert.False(current.IsRevoked);

            // The new lineage must still support rotation.
            var rotated = await RotateSessionAsync(
                provider,
                target,
                fresh.Session.SessionId,
                fresh.Session.Device,
                mode,
                Now.AddMinutes(3));

            Assert.Equal(
                fresh.Session.ChainId,
                rotated.Session.ChainId);

            Assert.NotEqual(
                fresh.Session.SessionId,
                rotated.Session.SessionId);

            Assert.NotEqual(
                original.Session.ChainId,
                rotated.Session.ChainId);
        }
    }

    [Theory]
    [InlineData(UAuthMode.PureOpaque)]
    [InlineData(UAuthMode.Hybrid)]
    [InlineData(UAuthMode.SemiHybrid)]
    public async Task RotateSession_WhenAccountPurged_DoesNotRecreateLineage(
    UAuthMode mode)
    {
        await using var database =
            await postgres.CreateDatabaseAsync();

        await using var provider =
            await CreateProviderAsync(database.ConnectionString);

        var admin = await CreateAdminAsync(provider);
        var target = await CreateUserAsync(provider);

        var original = await IssueSessionAsync(
            provider,
            target,
            Now.AddMinutes(-5),
            mode: mode);

        await DeleteAsync(provider, admin, target);
        await PurgeAsync(provider, admin, target);

        var exception =
            await Assert.ThrowsAsync<SecurityException>(
                () => RotateSessionAsync(
                    provider,
                    target,
                    original.Session.SessionId,
                    original.Session.Device,
                    mode,
                    Now.AddMinutes(1)));

        Assert.Equal(
            "Session root not found or revoked.",
            exception.Message);

        Assert.Equal(
            UserPersistenceSnapshot.Empty,
            await ReadPersistenceSnapshotAsync(
                provider, target));
    }

    [Theory]
    [InlineData(UAuthMode.PureOpaque)]
    [InlineData(UAuthMode.Hybrid)]
    [InlineData(UAuthMode.SemiHybrid)]
    public async Task ConcurrentDeleteAndRotation_NeverLeavesActiveSession(
    UAuthMode mode)
    {
        await using var database =
            await postgres.CreateDatabaseAsync();

        await using var provider =
            await CreateProviderAsync(database.ConnectionString);

        var admin = await CreateAdminAsync(provider);
        var target = await CreateUserAsync(provider);

        var original = await IssueSessionAsync(
            provider,
            target,
            Now.AddMinutes(-5),
            mode: mode);

        var ct = TestContext.Current.CancellationToken;

        var start = new TaskCompletionSource<bool>(
            TaskCreationOptions.RunContinuationsAsynchronously);

        async Task<Exception?> AttemptRotationAsync()
        {
            await start.Task.WaitAsync(ct);

            return await Record.ExceptionAsync(
                () => RotateSessionAsync(
                    provider,
                    target,
                    original.Session.SessionId,
                    original.Session.Device,
                    mode,
                    Now));
        }

        async Task<Exception?> AttemptDeleteAsync()
        {
            await start.Task.WaitAsync(ct);

            return await Record.ExceptionAsync(
                () => DeleteAsync(
                    provider, admin, target));
        }

        var rotationTask = AttemptRotationAsync();
        var deleteTask = AttemptDeleteAsync();

        start.SetResult(true);

        await Task.WhenAll(rotationTask, deleteTask);

        var rotationError = await rotationTask;
        var deleteError = await deleteTask;

        Assert.Null(deleteError);

        if (rotationError is not null)
        {
            AssertRotationConcurrencyFailure(
                rotationError);
        }

        var lifecycle = await ReadLifecycleAsync(
            provider, target);

        Assert.NotNull(lifecycle);
        Assert.True(lifecycle.IsDeleted);

        await using var verification =
            provider.CreateAsyncScope();

        var db = verification.ServiceProvider
            .GetRequiredService<UAuthDbContext>();

        var roots = await db.Roots
            .IgnoreQueryFilters()
            .AsNoTracking()
            .Where(x =>
                x.Tenant == Tenant &&
                x.UserKey == target)
            .ToListAsync(ct);

        var chains = await db.Chains
            .IgnoreQueryFilters()
            .AsNoTracking()
            .Where(x =>
                x.Tenant == Tenant &&
                x.UserKey == target)
            .ToListAsync(ct);

        var sessions = await db.Sessions
            .IgnoreQueryFilters()
            .AsNoTracking()
            .Where(x =>
                x.Tenant == Tenant &&
                x.UserKey == target)
            .ToListAsync(ct);

        Assert.Single(roots);
        Assert.Single(chains);

        Assert.All(roots, root =>
            Assert.NotNull(root.RevokedAt));

        Assert.All(chains, chain =>
            Assert.NotNull(chain.RevokedAt));

        Assert.All(sessions, session =>
            Assert.NotNull(session.RevokedAt));

        Assert.Contains(
            sessions,
            x => x.SessionId == original.Session.SessionId);

        if (rotationError is null)
        {
            Assert.Equal(2, sessions.Count);
        }
        else
        {
            Assert.Single(sessions);
        }
    }

    [Theory]
    [InlineData(UAuthMode.PureOpaque)]
    [InlineData(UAuthMode.Hybrid)]
    [InlineData(UAuthMode.SemiHybrid)]
    [InlineData(UAuthMode.PureJwt)]
    public async Task Refresh_WhenAccountActive_Succeeds(
    UAuthMode mode)
    {
        await using var database =
            await postgres.CreateDatabaseAsync();

        await using var provider =
            await CreateProviderAsync(database.ConnectionString);

        var target = await CreateUserAsync(provider);

        var state = await CreateRefreshStateAsync(
            provider, target, mode);

        var before = await ReadRefreshTokensAsync(
            provider, target);

        var result = await RefreshAsync(provider, state);

        Assert.True(result.IsSuccess);

        if (mode == UAuthMode.PureOpaque)
        {
            Assert.Equal(state.SessionId, result.SessionId);
            Assert.Null(result.AccessToken);
            Assert.Null(result.RefreshToken);
            Assert.Empty(before);

            Assert.Empty(
                await ReadRefreshTokensAsync(
                    provider, target));

            return;
        }

        Assert.Equal(
            RefreshOutcome.Rotated,
            result.Outcome);

        Assert.NotNull(result.AccessToken);
        Assert.NotNull(result.RefreshToken);

        Assert.NotEqual(
            state.RefreshToken,
            result.RefreshToken.Token);

        Assert.Single(before);

        var after = await ReadRefreshTokensAsync(
            provider, target);

        Assert.Equal(2, after.Length);

        var consumed = Assert.Single(
            after,
            x => x.TokenId == before[0].TokenId);

        var replacement = Assert.Single(
            after,
            x => x.TokenId != before[0].TokenId);

        Assert.NotNull(consumed.RevokedAt);
        Assert.Null(replacement.RevokedAt);

        Assert.Equal(
            replacement.TokenHash,
            consumed.ReplacedByTokenHash);

        Assert.Equal(
            consumed.RefreshChainId,
            replacement.RefreshChainId);

        Assert.Equal(
            consumed.OwnerSecurityVersion,
            replacement.OwnerSecurityVersion);

        Assert.Equal(
            consumed.SessionId,
            replacement.SessionId);

        Assert.Equal(
            consumed.SessionChainId,
            replacement.SessionChainId);

        if (mode == UAuthMode.PureJwt)
        {
            Assert.Null(replacement.SessionId);
            Assert.Null(replacement.SessionChainId);

            var snapshot = await ReadPersistenceSnapshotAsync(
                provider, target);

            Assert.Equal(0, snapshot.Roots);
            Assert.Equal(0, snapshot.Chains);
            Assert.Equal(0, snapshot.Sessions);
        }

        if (mode is UAuthMode.PureJwt or UAuthMode.SemiHybrid)
        {
            Assert.Equal(
                TokenFormat.Jwt,
                result.AccessToken.Format);
        }
    }

    [Theory]
    [InlineData(UAuthMode.PureOpaque)]
    [InlineData(UAuthMode.Hybrid)]
    [InlineData(UAuthMode.SemiHybrid)]
    [InlineData(UAuthMode.PureJwt)]
    public async Task Refresh_WhenAccountDeleted_RejectsAuthentication(
    UAuthMode mode)
    {
        await using var database =
            await postgres.CreateDatabaseAsync();

        await using var provider =
            await CreateProviderAsync(database.ConnectionString);

        var admin = await CreateAdminAsync(provider);
        var target = await CreateUserAsync(provider);

        var state = await CreateRefreshStateAsync(
            provider, target, mode);

        await DeleteAsync(provider, admin, target);

        var before = await ReadPersistenceSnapshotAsync(
            provider, target);

        var tokensBefore = await ReadRefreshTokensAsync(
            provider, target);

        if (mode != UAuthMode.PureOpaque)
        {
            Assert.Single(tokensBefore);

            Assert.All(tokensBefore, token =>
                Assert.NotNull(token.RevokedAt));
        }

        var result = await RefreshAsync(provider, state);

        AssertRefreshRejected(result);

        Assert.Equal(
            before,
            await ReadPersistenceSnapshotAsync(
                provider, target));

        Assert.Equal(
            tokensBefore,
            await ReadRefreshTokensAsync(
                provider, target));
    }

    [Theory]
    [InlineData(UAuthMode.PureOpaque)]
    [InlineData(UAuthMode.Hybrid)]
    [InlineData(UAuthMode.SemiHybrid)]
    [InlineData(UAuthMode.PureJwt)]
    public async Task Refresh_AfterAccountRestore_RejectsHistoricalAuthentication(
    UAuthMode mode)
    {
        await using var database =
            await postgres.CreateDatabaseAsync();

        await using var provider =
            await CreateProviderAsync(database.ConnectionString);

        var admin = await CreateAdminAsync(provider);
        var target = await CreateUserAsync(provider);

        var historical = await CreateRefreshStateAsync(
            provider, target, mode);

        await DeleteAsync(provider, admin, target);
        await RestoreAsync(provider, admin, target);

        // Establish fresh authentication after restore.
        var fresh = await CreateRefreshStateAsync(
            provider, target, mode);

        var before = await ReadPersistenceSnapshotAsync(
            provider, target);

        var tokensBefore = await ReadRefreshTokensAsync(
            provider, target);

        var historicalResult = await RefreshAsync(
            provider, historical);

        AssertRefreshRejected(historicalResult);

        Assert.Equal(
            before,
            await ReadPersistenceSnapshotAsync(
                provider, target));

        Assert.Equal(
            tokensBefore,
            await ReadRefreshTokensAsync(
                provider, target));

        // Historical authentication must not invalidate
        // the newly established authentication state.
        var freshResult = await RefreshAsync(
            provider, fresh);

        Assert.True(freshResult.IsSuccess);

        if (mode != UAuthMode.PureOpaque)
        {
            Assert.NotNull(freshResult.RefreshToken);

            Assert.NotEqual(
                historical.RefreshToken,
                freshResult.RefreshToken.Token);

            var tokens = await ReadRefreshTokensAsync(
                provider, target);

            var lifecycle = await ReadLifecycleAsync(
                provider, target);

            Assert.NotNull(lifecycle);

            var active = Assert.Single(
                tokens, x => x.RevokedAt is null);

            Assert.Equal(
                lifecycle.SecurityVersion,
                active.OwnerSecurityVersion);

            Assert.All(
                tokens.Where(x =>
                    x.OwnerSecurityVersion <
                    lifecycle.SecurityVersion),
                token => Assert.NotNull(token.RevokedAt));
        }
    }

    [Theory]
    [InlineData(UAuthMode.PureOpaque)]
    [InlineData(UAuthMode.Hybrid)]
    [InlineData(UAuthMode.SemiHybrid)]
    [InlineData(UAuthMode.PureJwt)]
    public async Task Refresh_WhenAccountPurged_DoesNotRecreateAuthenticationData(
    UAuthMode mode)
    {
        await using var database =
            await postgres.CreateDatabaseAsync();

        await using var provider =
            await CreateProviderAsync(database.ConnectionString);

        var admin = await CreateAdminAsync(provider);
        var target = await CreateUserAsync(provider);

        var state = await CreateRefreshStateAsync(
            provider, target, mode);

        await DeleteAsync(provider, admin, target);
        await PurgeAsync(provider, admin, target);

        Assert.Equal(
            UserPersistenceSnapshot.Empty,
            await ReadPersistenceSnapshotAsync(
                provider, target));

        var result = await RefreshAsync(provider, state);

        AssertRefreshRejected(result);

        Assert.Equal(
            UserPersistenceSnapshot.Empty,
            await ReadPersistenceSnapshotAsync(
                provider, target));
    }

    [Theory]
    [InlineData(UAuthMode.PureOpaque)]
    [InlineData(UAuthMode.Hybrid)]
    [InlineData(UAuthMode.SemiHybrid)]
    [InlineData(UAuthMode.PureJwt)]
    public async Task ConcurrentDeleteAndRefresh_NeverLeavesActiveAuthenticationData(UAuthMode mode)
    {
        await using var database =
            await postgres.CreateDatabaseAsync();

        await using var provider =
            await CreateProviderAsync(database.ConnectionString);

        var admin = await CreateAdminAsync(provider);
        var target = await CreateUserAsync(provider);

        var state = await CreateRefreshStateAsync(
            provider, target, mode);

        var ct = TestContext.Current.CancellationToken;

        var start = new TaskCompletionSource<bool>(
            TaskCreationOptions.RunContinuationsAsynchronously);

        async Task<RefreshFlowResult> AttemptRefreshAsync()
        {
            await start.Task.WaitAsync(ct);

            return await RefreshAsync(provider, state);
        }

        async Task AttemptDeleteAsync()
        {
            await start.Task.WaitAsync(ct);

            await DeleteAsync(provider, admin, target);
        }

        var refreshTask = AttemptRefreshAsync();
        var deleteTask = AttemptDeleteAsync();

        start.SetResult(true);

        var refreshError = await Record.ExceptionAsync(
            async () => await refreshTask);

        // Delete must complete successfully.
        await deleteTask;

        if (refreshError is not null)
        {
            AssertAuthenticationConcurrencyFailure(
                refreshError);
        }
        else
        {
            var result = await refreshTask;

            if (!result.IsSuccess)
                AssertRefreshRejected(result);
        }

        var lifecycle = await ReadLifecycleAsync(
            provider, target);

        Assert.NotNull(lifecycle);
        Assert.True(lifecycle.IsDeleted);

        var tokens = await ReadRefreshTokensAsync(
            provider, target);

        Assert.All(tokens, token =>
            Assert.NotNull(token.RevokedAt));

        if (mode == UAuthMode.PureOpaque)
        {
            Assert.Empty(tokens);
        }
        else
        {
            var rotationSucceeded =
                refreshError is null &&
                (await refreshTask).IsSuccess;

            Assert.Equal(
                rotationSucceeded ? 2 : 1,
                tokens.Length);
        }

        await using var verification =
            provider.CreateAsyncScope();

        var db = verification.ServiceProvider
            .GetRequiredService<UAuthDbContext>();

        var activeRoots = await db.Roots
            .IgnoreQueryFilters()
            .CountAsync(x =>
                x.Tenant == Tenant &&
                x.UserKey == target &&
                x.RevokedAt == null, ct);

        var activeChains = await db.Chains
            .IgnoreQueryFilters()
            .CountAsync(x =>
                x.Tenant == Tenant &&
                x.UserKey == target &&
                x.RevokedAt == null, ct);

        var activeSessions = await db.Sessions
            .IgnoreQueryFilters()
            .CountAsync(x =>
                x.Tenant == Tenant &&
                x.UserKey == target &&
                x.RevokedAt == null, ct);

        Assert.Equal(0, activeRoots);
        Assert.Equal(0, activeChains);
        Assert.Equal(0, activeSessions);

        // Any subsequent refresh must be rejected.
        AssertRefreshRejected(
            await RefreshAsync(provider, state));
    }

    [Theory]
    [InlineData(UAuthMode.PureOpaque, "delete")]
    [InlineData(UAuthMode.Hybrid, "delete")]
    [InlineData(UAuthMode.SemiHybrid, "delete")]
    [InlineData(UAuthMode.PureJwt, "delete")]
    [InlineData(UAuthMode.PureOpaque, "restore")]
    [InlineData(UAuthMode.Hybrid, "restore")]
    [InlineData(UAuthMode.SemiHybrid, "restore")]
    [InlineData(UAuthMode.PureJwt, "restore")]
    [InlineData(UAuthMode.PureOpaque, "purge")]
    [InlineData(UAuthMode.Hybrid, "purge")]
    [InlineData(UAuthMode.SemiHybrid, "purge")]
    [InlineData(UAuthMode.PureJwt, "purge")]
    public async Task Login_WhenLifecycleChangesAfterCredentialVerification_RejectsAuthentication(UAuthMode mode, string operation)
    {
        await using var database =
            await postgres.CreateDatabaseAsync();

        var ct = TestContext.Current.CancellationToken;
        using var gate = new LoginDecisionGate(ct);

        await using var provider = await CreateProviderAsync(
            database.ConnectionString,
            configureServices: services =>
            {
                services.AddSingleton(gate);

                services.RemoveAll<ILoginAuthority>();

                services.AddScoped<
                    ILoginAuthority,
                    GatedLoginAuthority>();
            });

        var admin = await CreateAdminAsync(provider);
        var target = await CreateUserAsync(provider);

        var (identifier, secret) = await SeedLoginCredentialsAsync(provider, target);

        var original = await ReadLifecycleAsync(
            provider, target);

        Assert.NotNull(original);
        Assert.True(original.IsActive);

        // LoginAuthority.Decide is synchronous, so execute
        // login on a separate worker.
        var loginTask = Task.Run(
            () => LoginAsync(
                provider,
                target,
                mode,
                identifier,
                secret),
            ct);

        UserPersistenceSnapshot? beforeResume = null;

        using var arrival = CancellationTokenSource.CreateLinkedTokenSource(ct);
        Exception? failure = null;
        try
        {
            var reachedTask = gate.Reached.WaitAsync(TimeSpan.FromSeconds(30), arrival.Token);

            var completedTask = await Task.WhenAny(
                reachedTask,
                loginTask);

            if (completedTask == loginTask)
            {
                await arrival.CancelAsync();
                try { await reachedTask; }
                catch (OperationCanceledException) when (arrival.IsCancellationRequested) { }

                var earlyResult = await loginTask;

                throw new InvalidOperationException(
                    $"Login completed before reaching the decision gate. " +
                    $"IsSuccess: {earlyResult.IsSuccess}. " +
                    $"Result: {System.Text.Json.JsonSerializer.Serialize(earlyResult)}");
            }

            await reachedTask;

            // Credential verification has succeeded.
            // Authentication fence has not been acquired.

            await DeleteAsync(provider, admin, target);

            switch (operation)
            {
                case "delete":
                    break;

                case "restore":
                    await RestoreAsync(provider, admin, target);
                    break;

                case "purge":
                    await PurgeAsync(provider, admin, target);
                    break;

                default:
                    throw new ArgumentOutOfRangeException(
                        nameof(operation));
            }

            beforeResume = await ReadPersistenceSnapshotAsync(
                provider, target);
        }
        catch (Exception ex)
        {
            failure = ex;
            throw;
        }
        finally
        {
            gate.Release();
            await TestOperation.DrainAsync(loginTask, "gated PostgreSQL login", TimeSpan.FromSeconds(30), failure);
        }

        var result = await loginTask;

        Assert.False(result.IsSuccess);

        Assert.NotNull(beforeResume);

        var after = await ReadPersistenceSnapshotAsync(
            provider, target);

        Assert.Equal(beforeResume, after);

        Assert.Equal(0, after.Roots);
        Assert.Equal(0, after.Chains);
        Assert.Equal(0, after.Sessions);
        Assert.Equal(0, after.RefreshTokens);

        var lifecycle = await ReadLifecycleAsync(
            provider, target);

        switch (operation)
        {
            case "delete":
                Assert.NotNull(lifecycle);
                Assert.True(lifecycle.IsDeleted);

                Assert.True(
                    lifecycle.SecurityVersion >
                    original.SecurityVersion);
                break;

            case "restore":
                Assert.NotNull(lifecycle);
                Assert.False(lifecycle.IsDeleted);
                Assert.True(lifecycle.IsActive);

                Assert.True(
                    lifecycle.SecurityVersion >
                    original.SecurityVersion);
                break;

            case "purge":
                Assert.Null(lifecycle);

                Assert.Equal(
                    UserPersistenceSnapshot.Empty,
                    after);
                break;
        }
    }

    [Fact]
    public async Task AdminPasswordChange_WhenRevokeAll_RevokesAuthenticationAcrossModes()
    {
        await using var database =
            await postgres.CreateDatabaseAsync();

        await using var provider =
            await CreateProviderAsync(database.ConnectionString);

        var admin = await CreateAdminAsync(provider);
        var target = await CreateUserAsync(provider);
        var unrelated = await CreateUserAsync(provider);

        await SeedLoginCredentialsAsync(provider, target);

        var pureJwt = await CreateRefreshStateAsync(
            provider, target, UAuthMode.PureJwt);

        var semiHybrid = await CreateRefreshStateAsync(
            provider, target, UAuthMode.SemiHybrid);

        var hybrid = await CreateRefreshStateAsync(
            provider, target, UAuthMode.Hybrid);

        var foreign = await CreateRefreshStateAsync(
            provider, unrelated, UAuthMode.PureJwt);

        var before = await ReadRefreshTokensAsync(
            provider, target);

        var foreignBefore = await ReadRefreshTokensAsync(
            provider, unrelated);

        Assert.Equal(3, before.Length);
        Assert.Single(foreignBefore);

        Assert.All(before, token =>
            Assert.Null(token.RevokedAt));

        Assert.Single(before, token =>
            token.SessionId is null &&
            token.SessionChainId is null);

        Assert.Null(foreignBefore[0].RevokedAt);

        var ct = TestContext.Current.CancellationToken;

        await using (var scope = provider.CreateAsyncScope())
        {
            var service = scope.ServiceProvider
                .GetRequiredService<ICredentialManagementService>();

            var result = await service.ChangeSecretAsync(
                Context(
                    UAuthActions.Credentials.ChangeAdmin,
                    admin,
                    target),
                new ChangeCredentialRequest
                {
                    CurrentSecret = null,
                    NewSecret = "ChangedPassword456!"
                },
                ct);

            Assert.True(result.IsSuccess);
        }

        // Verify persisted refresh token revocation.
        var after = await ReadRefreshTokensAsync(
            provider, target);

        Assert.Equal(before.Length, after.Length);

        Assert.All(after, token =>
            Assert.NotNull(token.RevokedAt));

        // Unrelated authentication records must remain untouched.
        Assert.Equal(
            foreignBefore,
            await ReadRefreshTokensAsync(provider, unrelated));

        // Verify persisted session revocation.
        await using (var scope = provider.CreateAsyncScope())
        {
            var store = scope.ServiceProvider
                .GetRequiredService<ISessionStoreFactory>()
                .Create(Tenant);

            var chains = await store.GetChainsByUserAsync(
                target,
                includeHistoricalRoots: true,
                ct: ct);

            Assert.Equal(2, chains.Count);

            Assert.All(chains, chain =>
                Assert.True(chain.IsRevoked));
        }

        // Verify actual authentication behavior.
        AssertRefreshRejected(
            await RefreshAsync(provider, pureJwt));

        AssertRefreshRejected(
            await RefreshAsync(provider, semiHybrid));

        AssertRefreshRejected(
            await RefreshAsync(provider, hybrid));

        var foreignRefresh = await RefreshAsync(
            provider, foreign);

        Assert.True(foreignRefresh.IsSuccess);
    }

    [Theory]
    [InlineData(UAuthMode.PureJwt)]
    [InlineData(UAuthMode.SemiHybrid)]
    [InlineData(UAuthMode.Hybrid)]
    public async Task AdminPasswordChange_WhenRevokeAll_RejectsExistingRefreshToken(UAuthMode mode)
    {
        await using var database = await postgres.CreateDatabaseAsync();

        await using var provider = await CreateProviderAsync(database.ConnectionString);

        var admin = await CreateAdminAsync(provider);
        var target = await CreateUserAsync(provider);

        await SeedLoginCredentialsAsync(provider, target);

        var state = await CreateRefreshStateAsync(provider, target, mode);

        var initialRefresh = await RefreshAsync(provider, state);

        Assert.True(initialRefresh.IsSuccess);
        Assert.NotNull(initialRefresh.RefreshToken);

        state = state with
        {
            RefreshToken = initialRefresh.RefreshToken.Token
        };

        await using (var scope = provider.CreateAsyncScope())
        {
            var service = scope.ServiceProvider.GetRequiredService<ICredentialManagementService>();

            var result = await service.ChangeSecretAsync(Context(UAuthActions.Credentials.ChangeAdmin, admin, target),
                new ChangeCredentialRequest
                {
                    CurrentSecret = null,
                    NewSecret = "ChangedPassword456!"
                },
                TestContext.Current.CancellationToken);

            Assert.True(result.IsSuccess);
        }

        var refresh = await RefreshAsync(provider, state);

        AssertRefreshRejected(refresh);
    }


    // --------------------------------------------------------------
    // HELPERS
    // --------------------------------------------------------------
    private static void AssertRotationConcurrencyFailure(Exception exception)
    {
        if (exception is SecurityException securityException)
        {
            Assert.Contains(
                securityException.Message,
                new[]
                {
                "Session root not found or revoked.",
                "session_owner_security_state_invalid",
                "Session root changed during rotation."
                });

            return;
        }

        AssertAuthenticationConcurrencyFailure(exception);
    }

    private static void AssertAuthenticationConcurrencyFailure(Exception exception)
    {
        if (exception is UAuthConcurrencyException concurrency)
        {
            Assert.Equal(
                "concurrency_conflict",
                concurrency.Code);

            return;
        }

        if (exception is UAuthConflictException conflict)
        {
            Assert.Equal(
                "authentication_security_state_changed",
                conflict.Code);

            return;
        }

        Exception? current = exception;

        while (current is not null)
        {
            if (current is PostgresException postgresException)
            {
                Assert.Equal(
                    PostgresErrorCodes.SerializationFailure,
                    postgresException.SqlState);

                return;
            }

            current = current.InnerException;
        }

        throw new InvalidOperationException(
            "Unexpected authentication concurrency failure.",
            exception);
    }

    private static readonly TenantKey Tenant = TenantKey.Single;

    private static readonly DateTimeOffset Now = new(2026, 12, 9, 12, 0, 0, TimeSpan.Zero);

    private static Task<ServiceProvider> CreateProviderAsync(string connectionString, TimeSpan? minimumPurgeAge = null, Action<IServiceCollection>? configureServices = null)
    {
        var services = new ServiceCollection();

        services.AddLogging();
        services.AddRouting();

        services.AddSingleton<IConfiguration>(_ =>
            new ConfigurationBuilder()
                .AddInMemoryCollection()
                .Build());

        services.AddUltimateAuthServer(options =>
        {
            options.Cryptography.JwtSigningKey =
                Convert.ToBase64String(
                    RandomNumberGenerator.GetBytes(32));

            options.Cryptography.TokenHashingKey =
                Convert.ToBase64String(
                    RandomNumberGenerator.GetBytes(32));

            options.Token.IssueRefreshToken = true;
            options.SoftDelete.MinimumPurgeAge = minimumPurgeAge ?? TimeSpan.Zero;
        })
        .AddUltimateAuthEntityFrameworkCore(
            options => options.UseNpgsql(connectionString));

        services.RemoveAll<IClock>();
        services.AddSingleton<IClock, FixedClock>();

        configureServices?.Invoke(services);
        return TestDatabaseInitialization.CreateProviderAsync<UAuthDbContext>(
            services,
            new ServiceProviderOptions { ValidateScopes = true, ValidateOnBuild = true },
            TestContext.Current.CancellationToken);
    }

    private static async Task<RefreshTestState> CreateRefreshStateAsync(IServiceProvider provider, UserKey user, UAuthMode mode)
    {
        IssuedSession? issued = null;

        if (mode != UAuthMode.PureJwt)
        {
            issued = await IssueSessionAsync(
                provider,
                user,
                Now.AddMinutes(-10),
                mode: mode);
        }

        var device = issued?.Session.Device
            ?? DeviceContext.Create(
                DeviceId.Create(
                    "device-" + Guid.NewGuid().ToString("N")),
                deviceType: "web",
                platform: "web",
                operatingSystem: "test-os",
                browser: "test-browser",
                ipAddress: "127.0.0.1");

        var state = new RefreshTestState(
            User: user,
            Mode: mode,
            Device: device,
            SessionId: issued?.Session.SessionId,
            RefreshToken: null);

        if (mode == UAuthMode.PureOpaque)
            return state;

        await using var scope = provider.CreateAsyncScope();

        var sp = scope.ServiceProvider;
        var ct = TestContext.Current.CancellationToken;

        var owner = await sp
            .GetRequiredService<IUserRuntimeStateProvider>()
            .GetAsync(Tenant, user, ct);

        Assert.NotNull(owner);
        Assert.True(owner.CanAuthenticate);

        var issuer = sp.GetRequiredService<ITokenIssuer>();

        var flow = CreateRefreshFlow(sp, state);

        var context = new TokenIssuanceContext
        {
            Tenant = Tenant,
            UserKey = user,
            SessionId = issued?.Session.SessionId,
            SessionChainId = issued?.Session.ChainId,
            DeviceId = device.DeviceId,
            Claims = ClaimsSnapshot.Empty,
            AuthenticatedAt = Now.AddMinutes(-10),
            OwnerSecurityVersion = owner.SecurityVersion
        };

        var token = await issuer.IssueRefreshTokenAsync(
            flow,
            context,
            RefreshTokenPersistence.Persist,
            ct);

        Assert.NotNull(token);

        return state with
        {
            RefreshToken = token.Token
        };
    }

    private static async Task<RefreshFlowResult> RefreshAsync(IServiceProvider provider, RefreshTestState state)
    {
        await using var scope = provider.CreateAsyncScope();

        var sp = scope.ServiceProvider;

        var service = sp
            .GetRequiredService<IRefreshFlowService>();

        var flow = CreateRefreshFlow(sp, state);

        var request = new RefreshFlowRequest
        {
            SessionId = state.Mode is
                UAuthMode.PureOpaque or UAuthMode.Hybrid
                    ? state.SessionId
                    : null,

            RefreshToken = state.RefreshToken,
            Device = state.Device,
            TouchMode = SessionTouchMode.IfNeeded
        };

        return await service.RefreshAsync(
            flow,
            request,
            TestContext.Current.CancellationToken);
    }

    private static void AssertRefreshRejected(RefreshFlowResult result)
    {
        Assert.False(result.IsSuccess);

        Assert.Equal(
            RefreshOutcome.ReauthRequired,
            result.Outcome);

        Assert.Null(result.SessionId);
        Assert.Null(result.AccessToken);
        Assert.Null(result.RefreshToken);
    }

    private static async Task<IssuedSession> IssueSessionAsync(IServiceProvider provider, UserKey user, DateTimeOffset? now = null,
        long? expectedSecurityVersion = null, UAuthMode mode = UAuthMode.Hybrid)
    {
        await using var scope = provider.CreateAsyncScope();

        var sp = scope.ServiceProvider;
        var ct = TestContext.Current.CancellationToken;

        var factory = sp.GetRequiredService<ISessionStoreFactory>();

        var users = sp
            .GetRequiredService<IUserRuntimeStateProvider>();

        var atomicExecutor = sp
            .GetRequiredService<IUAuthAtomicExecutor>();

        var owner = await users.GetAsync(Tenant, user, ct);

        if (expectedSecurityVersion is null)
        {
            Assert.NotNull(owner);
            Assert.True(owner.Exists);
            Assert.True(owner.CanAuthenticate);
            Assert.False(owner.IsDeleted);
        }

        var securityVersion =
            expectedSecurityVersion ?? owner!.SecurityVersion;

        var options = new UAuthServerOptions();

        var issuer = new UAuthSessionIssuer(
            factory,
            new TestOpaqueGenerator(),
            Microsoft.Extensions.Options.Options.Create(options),
            users,
            atomicExecutor);

        var context = new SessionIssuanceContext
        {
            Tenant = Tenant,
            UserKey = user,
            OwnerSecurityVersion = securityVersion,

            Device = DeviceContext.Create(
                DeviceId.Create(
                    "device-" + Guid.NewGuid().ToString("N")),
                deviceType: "web",
                platform: "web",
                operatingSystem: "test-os",
                browser: "test-browser",
                ipAddress: "127.0.0.1"),

            Now = now ?? Now,

            Claims = ClaimsSnapshot.Empty,
            Metadata = SessionMetadata.Empty,

            Mode = mode,

            SessionOptions = new UAuthSessionOptions
            {
                MaxSessionsPerChain = 20
            },

            TokenOptions = new UAuthTokenOptions
            {
                SessionIdLifetime = TimeSpan.FromHours(8)
            }
        };

        return await issuer.IssueSessionAsync(context, ct);
    }

    private sealed class TestOpaqueGenerator : IOpaqueTokenGenerator
    {
        public string Generate() =>
            "opaque-session-token-" + Guid.NewGuid().ToString("N");

        public string GenerateJwtId() =>
            Guid.NewGuid().ToString("N");
    }

    private static async Task<UserKey> CreateUserAsync(
        IServiceProvider provider)
    {
        await using var scope = provider.CreateAsyncScope();

        var store = scope.ServiceProvider
            .GetRequiredService<IUserLifecycleStoreFactory>()
            .Create(Tenant);

        var user = UserKey.New();

        await store.AddAsync(
            UserLifecycle.Create(
                Tenant,
                user,
                Now.AddDays(-10)),
            TestContext.Current.CancellationToken);

        return user;
    }

    private static async Task<UserKey> CreateAdminAsync(IServiceProvider provider)
    {
        var admin = await CreateUserAsync(provider);

        await using var scope = provider.CreateAsyncScope();

        var sp = scope.ServiceProvider;
        var ct = TestContext.Current.CancellationToken;

        var roles = sp.GetRequiredService<IRoleStoreFactory>()
            .Create(Tenant);

        var assignments = sp
            .GetRequiredService<IUserRoleStoreFactory>()
            .Create(Tenant);

        var role = Role.Create(
            RoleId.New(),
            Tenant,
            "LifecycleAdmin-" + Guid.NewGuid().ToString("N"),
            [
                Permission.From(UAuthActions.Credentials.ChangeAdmin),
                Permission.From(UAuthActions.Users.DeleteAdmin),
                Permission.From(UAuthActions.Users.RestoreAdmin),
                Permission.From(UAuthActions.Users.PurgeAdmin),
                Permission.From(UAuthActions.Authorization.Roles.DeleteAdmin),
                Permission.From(UAuthActions.Authorization.Roles.RestoreAdmin),
                Permission.From(UAuthActions.Authorization.Roles.PurgeAdmin),

                Permission.From(UAuthActions.Credentials.DeleteAdmin),
                Permission.From(UAuthActions.Credentials.RestoreAdmin),
                Permission.From(UAuthActions.Credentials.PurgeAdmin)
            ],
            Now);

        await roles.AddAsync(role, ct);

        await assignments.AssignAsync(
            admin,
            role.Id,
            Now,
            ct);

        return admin;
    }

    private static AccessContext Context(
        string action,
        UserKey actor,
        UserKey? target)
    {
        return new AccessContext(
            actorUserKey: actor,
            actorTenant: Tenant,
            isAuthenticated: true,
            isSystemActor: false,
            actorChainId: null,
            actorRoles: [],
            resource: "users",
            targetUserKey: target,
            resourceTenant: Tenant,
            action: action,
            applicationProfile: UAuthApplicationProfile.NotSpecified,
            attributes: new Dictionary<string, object>());
    }

    private static async Task DeleteAsync(IServiceProvider provider, UserKey admin, UserKey target)
    {
        await using var scope = provider.CreateAsyncScope();

        var service = scope.ServiceProvider
            .GetRequiredService<IUserApplicationService>();

        var result = await service.DeleteUserAsync(
            Context(UAuthActions.Users.DeleteAdmin, admin, target),
            TestContext.Current.CancellationToken);

        Assert.True(result.IsSuccess);
    }

    private static async Task RestoreAsync(IServiceProvider provider, UserKey admin, UserKey target)
    {
        await using var scope = provider.CreateAsyncScope();

        var service = scope.ServiceProvider
            .GetRequiredService<IUserApplicationService>();

        await service.RestoreUserAsync(
            Context(UAuthActions.Users.RestoreAdmin, admin, target),
            TestContext.Current.CancellationToken);
    }

    private static async Task PurgeAsync(IServiceProvider provider, UserKey admin, UserKey target)
    {
        await using var scope = provider.CreateAsyncScope();

        var service = scope.ServiceProvider
            .GetRequiredService<IUserApplicationService>();

        await service.PurgeUserAsync(
            Context(UAuthActions.Users.PurgeAdmin, admin, target),
            TestContext.Current.CancellationToken);
    }

    private static async Task<UserLifecycle?> ReadLifecycleAsync(IServiceProvider provider, UserKey user)
    {
        await using var scope = provider.CreateAsyncScope();

        var store = scope.ServiceProvider
            .GetRequiredService<IUserLifecycleStoreFactory>()
            .Create(Tenant);

        return await store.GetAsync(
            new UserLifecycleKey(Tenant, user),
            TestContext.Current.CancellationToken);
    }

    private sealed record UserPersistenceSnapshot(
        int Lifecycles,
        int Profiles,
        int DeletedProfiles,
        int Identifiers,
        int DeletedIdentifiers,
        int Credentials,
        int DeletedCredentials,
        int PasswordHistory,
        int RoleAssignments,
        int Roots,
        int Chains,
        int Sessions,
        int RefreshTokens,
        int AuthenticationSecurityStates)
    {
        public static UserPersistenceSnapshot Empty { get; } =
            new(
                Lifecycles: 0,
                Profiles: 0,
                DeletedProfiles: 0,
                Identifiers: 0,
                DeletedIdentifiers: 0,
                Credentials: 0,
                DeletedCredentials: 0,
                PasswordHistory: 0,
                RoleAssignments: 0,
                Roots: 0,
                Chains: 0,
                Sessions: 0,
                RefreshTokens: 0,
                AuthenticationSecurityStates: 0);
    }

    private static async Task<UserPersistenceSnapshot> ReadPersistenceSnapshotAsync(IServiceProvider provider, UserKey user)
    {
        await using var scope = provider.CreateAsyncScope();

        var db = scope.ServiceProvider
            .GetRequiredService<UAuthDbContext>();

        var ct = TestContext.Current.CancellationToken;

        return new UserPersistenceSnapshot(
            Lifecycles: await db.UserLifecycles
                .IgnoreQueryFilters()
                .CountAsync(x =>
                    x.Tenant == Tenant &&
                    x.UserKey == user, ct),

            Profiles: await db.UserProfiles
                .IgnoreQueryFilters()
                .CountAsync(x =>
                    x.Tenant == Tenant &&
                    x.UserKey == user, ct),

            DeletedProfiles: await db.UserProfiles
                .IgnoreQueryFilters()
                .CountAsync(x =>
                    x.Tenant == Tenant &&
                    x.UserKey == user &&
                    x.DeletedAt != null, ct),

            Identifiers: await db.UserIdentifiers
                .IgnoreQueryFilters()
                .CountAsync(x =>
                    x.Tenant == Tenant &&
                    x.UserKey == user, ct),

            DeletedIdentifiers: await db.UserIdentifiers
                .IgnoreQueryFilters()
                .CountAsync(x =>
                    x.Tenant == Tenant &&
                    x.UserKey == user &&
                    x.DeletedAt != null, ct),

            Credentials: await db.PasswordCredentials
                .IgnoreQueryFilters()
                .CountAsync(x =>
                    x.Tenant == Tenant &&
                    x.UserKey == user, ct),

            DeletedCredentials: await db.PasswordCredentials
                .IgnoreQueryFilters()
                .CountAsync(x =>
                    x.Tenant == Tenant &&
                    x.UserKey == user &&
                    x.DeletedAt != null, ct),

            PasswordHistory: await db
                .Set<PasswordHistoryProjection>()
                .IgnoreQueryFilters()
                .CountAsync(x =>
                    x.Tenant == Tenant &&
                    x.UserKey == user, ct),

            RoleAssignments: await db
                .Set<UserRoleProjection>()
                .IgnoreQueryFilters()
                .CountAsync(x =>
                    x.Tenant == Tenant &&
                    x.UserKey == user, ct),

            Roots: await db.Roots
                .IgnoreQueryFilters()
                .CountAsync(x =>
                    x.Tenant == Tenant &&
                    x.UserKey == user, ct),

            Chains: await db.Chains
                .IgnoreQueryFilters()
                .CountAsync(x =>
                    x.Tenant == Tenant &&
                    x.UserKey == user, ct),

            Sessions: await db.Sessions
                .IgnoreQueryFilters()
                .CountAsync(x =>
                    x.Tenant == Tenant &&
                    x.UserKey == user, ct),

            RefreshTokens: await db.RefreshTokens
                .IgnoreQueryFilters()
                .CountAsync(x =>
                    x.Tenant == Tenant &&
                    x.UserKey == user, ct),

            AuthenticationSecurityStates:
                await db.AuthenticationSecurityStates
                    .IgnoreQueryFilters()
                    .CountAsync(x =>
                        x.Tenant == Tenant &&
                        x.UserKey == user, ct));
    }

    private static async Task SeedOwnedDataAsync(IServiceProvider provider, UserKey user, RoleId roleId)
    {
        await using var scope = provider.CreateAsyncScope();

        var sp = scope.ServiceProvider;
        var db = sp.GetRequiredService<UAuthDbContext>();
        var ct = TestContext.Current.CancellationToken;

        var createdAt = Now.AddDays(-10);
        var deletedAt = Now.AddDays(-5);

        var activeCredentialId = Guid.NewGuid();
        var deletedCredentialId = Guid.NewGuid();

        // Active and individually deleted profiles.
        db.UserProfiles.AddRange(
            new UserProfileProjection
            {
                Id = Guid.NewGuid(),
                Tenant = Tenant,
                UserKey = user,
                ProfileKey = ProfileKey.Default,
                DisplayName = "Default profile",
                CreatedAt = createdAt,
                Version = 0
            },
            new UserProfileProjection
            {
                Id = Guid.NewGuid(),
                Tenant = Tenant,
                UserKey = user,
                ProfileKey = ProfileKey.Parse("work", null),
                DisplayName = "Deleted work profile",
                CreatedAt = createdAt,
                UpdatedAt = deletedAt,
                DeletedAt = deletedAt,
                Version = 1
            });

        // Active and individually deleted identifiers.
        var identifier = Guid.NewGuid().ToString("N");
        var deletedIdentifier = Guid.NewGuid().ToString("N");

        db.UserIdentifiers.AddRange(
            new UserIdentifierProjection
            {
                Id = Guid.NewGuid(),
                Tenant = Tenant,
                UserKey = user,
                Type = UserIdentifierType.Email,
                Value = $"{identifier}@example.test",
                NormalizedValue =
                    $"{identifier}@example.test".ToUpperInvariant(),
                IsPrimary = true,
                CreatedAt = createdAt,
                VerifiedAt = createdAt,
                Version = 0
            },
            new UserIdentifierProjection
            {
                Id = Guid.NewGuid(),
                Tenant = Tenant,
                UserKey = user,
                Type = UserIdentifierType.Email,
                Value = $"{deletedIdentifier}@example.test",
                NormalizedValue =
                    $"{deletedIdentifier}@example.test".ToUpperInvariant(),
                IsPrimary = false,
                CreatedAt = createdAt,
                UpdatedAt = deletedAt,
                DeletedAt = deletedAt,
                Version = 1
            });

        // Active and individually deleted credentials.
        db.PasswordCredentials.AddRange(
            new PasswordCredentialProjection
            {
                Id = activeCredentialId,
                Tenant = Tenant,
                UserKey = user,
                SecretHash = PasswordHash.Create(
                    "test", "active-password-hash"),
                SecurityStamp = Guid.NewGuid(),
                CreatedAt = createdAt,
                Version = 0
            },
            new PasswordCredentialProjection
            {
                Id = deletedCredentialId,
                Tenant = Tenant,
                UserKey = user,
                SecretHash = PasswordHash.Create(
                    "test", "deleted-password-hash"),
                SecurityStamp = Guid.NewGuid(),
                CreatedAt = createdAt,
                UpdatedAt = deletedAt,
                DeletedAt = deletedAt,
                RevokedAt = deletedAt,
                Version = 1
            });

        // History belonging to both credentials.
        db.Set<PasswordHistoryProjection>().AddRange(
            new PasswordHistoryProjection
            {
                Id = Guid.NewGuid(),
                Tenant = Tenant,
                UserKey = user,
                CredentialId = activeCredentialId,
                SecretHash = PasswordHash.Create(
                    "test", "previous-active-password"),
                ReplacedAt = Now.AddDays(-8)
            },
            new PasswordHistoryProjection
            {
                Id = Guid.NewGuid(),
                Tenant = Tenant,
                UserKey = user,
                CredentialId = deletedCredentialId,
                SecretHash = PasswordHash.Create(
                    "test", "previous-deleted-password"),
                ReplacedAt = Now.AddDays(-8)
            });

        await db.SaveChangesAsync(ct);

        // Real role assignment store.
        var assignments = sp
            .GetRequiredService<IUserRoleStoreFactory>()
            .Create(Tenant);

        await assignments.AssignAsync(
            user,
            roleId,
            createdAt,
            ct);

        // Real authentication security state store.
        var security = sp
            .GetRequiredService<
                IAuthenticationSecurityStateStoreFactory>()
            .Create(Tenant);

        await security.AddAsync(
            AuthenticationSecurityState.CreateAccount(
                Tenant, user),
            ct);
    }

    private static async Task<RoleId> CreateSharedRoleAsync(IServiceProvider provider)
    {
        await using var scope = provider.CreateAsyncScope();

        var store = scope.ServiceProvider
            .GetRequiredService<IRoleStoreFactory>()
            .Create(Tenant);

        var role = Role.Create(
            RoleId.New(),
            Tenant,
            "SharedRole-" + Guid.NewGuid().ToString("N"),
            [
                Permission.From("test.resource.read"),
            Permission.From("test.resource.write")
            ],
            Now);

        await store.AddAsync(
            role,
            TestContext.Current.CancellationToken);

        return role.Id;
    }

    private static async Task AssertSharedRoleExistsAsync(IServiceProvider provider, RoleId roleId)
    {
        await using var scope = provider.CreateAsyncScope();

        var store = scope.ServiceProvider
            .GetRequiredService<IRoleStoreFactory>()
            .Create(Tenant);

        var role = await store.GetAsync(
            new RoleKey(Tenant, roleId),
            TestContext.Current.CancellationToken);

        Assert.NotNull(role);
        Assert.False(role.IsDeleted);

        Assert.Equal(2, role.Permissions.Count);

        Assert.Contains(
            role.Permissions,
            x => x.Value == "test.resource.read");

        Assert.Contains(
            role.Permissions,
            x => x.Value == "test.resource.write");
    }

    private const string PurgeFailureSqlState = "P0001";

    private const string PurgeFailureMessage =
        "uauth_test_purge_failure";

    private static string QuoteIdentifier(string identifier)
    {
        return "\"" + identifier.Replace("\"", "\"\"") + "\"";
    }

    private static async Task SetPurgeFailureAsync<TEntity>(
        IServiceProvider provider,
        bool enabled)
        where TEntity : class
    {
        await using var scope = provider.CreateAsyncScope();

        var db = scope.ServiceProvider
            .GetRequiredService<UAuthDbContext>();

        var entityType = db.Model.FindEntityType(typeof(TEntity))
            ?? throw new InvalidOperationException(
                $"Entity {typeof(TEntity).Name} is not mapped.");

        var table = entityType.GetTableName()
            ?? throw new InvalidOperationException(
                "Entity table is not mapped.");

        var schema = entityType.GetSchema() ?? "public";

        var qualifiedTable =
            $"{QuoteIdentifier(schema)}.{QuoteIdentifier(table)}";

        var ct = TestContext.Current.CancellationToken;

        if (enabled)
        {
            await db.Database.ExecuteSqlRawAsync(
                """
            CREATE OR REPLACE FUNCTION public.uauth_test_fail_purge()
            RETURNS trigger
            LANGUAGE plpgsql
            AS $$
            BEGIN
                RAISE EXCEPTION 'uauth_test_purge_failure'
                    USING ERRCODE = 'P0001';
            END;
            $$;
            """,
                ct);

            // SQL identifiers originate exclusively from EF Core model
            // metadata and are escaped by QuoteIdentifier.
            // PostgreSQL identifiers cannot be parameterized.
#pragma warning disable EF1002
            await db.Database.ExecuteSqlRawAsync(
                $"""
            CREATE TRIGGER uauth_test_purge_failure
            BEFORE DELETE ON {qualifiedTable}
            FOR EACH ROW
            EXECUTE FUNCTION public.uauth_test_fail_purge();
            """,
                ct);
#pragma warning restore EF1002
        }
        else
        {
            // The table identifier is derived from trusted model
            // metadata and escaped before SQL interpolation.
#pragma warning disable EF1002
            await db.Database.ExecuteSqlRawAsync(
                $"""
            DROP TRIGGER IF EXISTS uauth_test_purge_failure
            ON {qualifiedTable};
            """,
                ct);
#pragma warning restore EF1002

            await db.Database.ExecuteSqlRawAsync(
                """
            DROP FUNCTION IF EXISTS
                public.uauth_test_fail_purge();
            """,
                ct);
        }
    }

    private static Task SetPurgeFailureAsync(IServiceProvider provider, string stage, bool enabled)
    {
        return stage switch
        {
            "sessions" =>
                SetPurgeFailureAsync<SessionProjection>(
                    provider, enabled),

            "chains" =>
                SetPurgeFailureAsync<SessionChainProjection>(
                    provider, enabled),

            "roots" =>
                SetPurgeFailureAsync<SessionRootProjection>(
                    provider, enabled),

            "authentication" =>
                SetPurgeFailureAsync<
                    AuthenticationSecurityStateProjection>(
                        provider, enabled),

            "password_history" =>
                SetPurgeFailureAsync<PasswordHistoryProjection>(
                    provider, enabled),

            "credentials" =>
                SetPurgeFailureAsync<PasswordCredentialProjection>(
                    provider, enabled),

            "role_assignments" =>
                SetPurgeFailureAsync<UserRoleProjection>(
                    provider, enabled),

            "identifiers" =>
                SetPurgeFailureAsync<UserIdentifierProjection>(
                    provider, enabled),

            "profiles" =>
                SetPurgeFailureAsync<UserProfileProjection>(
                    provider, enabled),

            "lifecycle" =>
                SetPurgeFailureAsync<UserLifecycleProjection>(
                    provider, enabled),

            _ => throw new ArgumentOutOfRangeException(
                nameof(stage))
        };
    }

    private static PostgresException AssertInjectedPurgeFailure(Exception? exception)
    {
        Assert.NotNull(exception);

        var current = exception;

        while (current is not null)
        {
            if (current is PostgresException postgresException)
            {
                Assert.Equal(
                    "P0001",
                    postgresException.SqlState);

                Assert.Equal(
                    "uauth_test_purge_failure",
                    postgresException.MessageText);

                return postgresException;
            }

            current = current.InnerException;
        }

        throw new InvalidOperationException(
            "Expected injected PostgreSQL failure.",
            exception);
    }

    private static async Task SeedRefreshTokensAsync(IServiceProvider provider, UserKey user)
    {
        await using var scope = provider.CreateAsyncScope();

        var db = scope.ServiceProvider
            .GetRequiredService<UAuthDbContext>();

        var ct = TestContext.Current.CancellationToken;

        var lifecycle = await ReadLifecycleAsync(provider, user);

        Assert.NotNull(lifecycle);

        var session = await db.Sessions
            .AsNoTracking()
            .FirstAsync(x =>
                x.Tenant == Tenant &&
                x.UserKey == user, ct);

        var refreshChainId = Guid.NewGuid();

        db.Set<RefreshTokenProjection>().AddRange(
            // Active session-bound refresh token.
            new RefreshTokenProjection
            {
                TokenId = TokenId.New(),
                Tenant = Tenant,
                UserKey = user,
                TokenHash = Guid.NewGuid().ToString("N"),
                SessionId = session.SessionId,
                SessionChainId = session.ChainId,
                RefreshChainId = refreshChainId,
                CreatedAt = Now.AddMinutes(-5),
                ExpiresAt = Now.AddDays(7),
                OwnerSecurityVersion = lifecycle.SecurityVersion,
                Version = 0
            },

            // Active session-independent refresh token.
            new RefreshTokenProjection
            {
                TokenId = TokenId.New(),
                Tenant = Tenant,
                UserKey = user,
                TokenHash = Guid.NewGuid().ToString("N"),
                SessionId = null,
                SessionChainId = null,
                RefreshChainId = Guid.NewGuid(),
                CreatedAt = Now.AddMinutes(-5),
                ExpiresAt = Now.AddDays(7),
                OwnerSecurityVersion = lifecycle.SecurityVersion,
                Version = 0
            },

            // Previously revoked refresh token.
            new RefreshTokenProjection
            {
                TokenId = TokenId.New(),
                Tenant = Tenant,
                UserKey = user,
                TokenHash = Guid.NewGuid().ToString("N"),
                SessionId = session.SessionId,
                SessionChainId = session.ChainId,
                RefreshChainId = refreshChainId,
                CreatedAt = Now.AddDays(-2),
                ExpiresAt = Now.AddDays(5),
                RevokedAt = Now.AddDays(-1),
                OwnerSecurityVersion = lifecycle.SecurityVersion,
                Version = 0
            });

        await db.SaveChangesAsync(ct);
    }

    private sealed record RefreshTokenSnapshot(
        TokenId TokenId,
        string TokenHash,
        AuthSessionId? SessionId,
        SessionChainId? SessionChainId,
        Guid RefreshChainId,
        DateTimeOffset CreatedAt,
        DateTimeOffset ExpiresAt,
        DateTimeOffset? RevokedAt,
        string? ReplacedByTokenHash,
        long OwnerSecurityVersion,
        long Version);

    private static async Task<RefreshTokenSnapshot[]> ReadRefreshTokensAsync(IServiceProvider provider, UserKey user)
    {
        await using var scope = provider.CreateAsyncScope();

        var db = scope.ServiceProvider.GetRequiredService<UAuthDbContext>();

        var ct = TestContext.Current.CancellationToken;

        return await db.Set<RefreshTokenProjection>()
            .IgnoreQueryFilters()
            .AsNoTracking()
            .Where(x => x.Tenant == Tenant && x.UserKey == user)
            .OrderBy(x => x.Id)
            .Select(x => new RefreshTokenSnapshot(
                x.TokenId,
                x.TokenHash,
                x.SessionId,
                x.SessionChainId,
                x.RefreshChainId,
                x.CreatedAt,
                x.ExpiresAt,
                x.RevokedAt,
                x.ReplacedByTokenHash,
                x.OwnerSecurityVersion,
                x.Version))
            .ToArrayAsync(ct);
    }

    private sealed record RolePersistenceSnapshot(
        int Roles,
        int DeletedRoles,
        int Permissions,
        int Assignments);

    private static async Task<RolePersistenceSnapshot>
        ReadRolePersistenceAsync(
            IServiceProvider provider,
            RoleId roleId)
    {
        await using var scope = provider.CreateAsyncScope();

        var db = scope.ServiceProvider
            .GetRequiredService<UAuthDbContext>();

        var ct = TestContext.Current.CancellationToken;

        return new RolePersistenceSnapshot(
            Roles: await db.Set<RoleProjection>()
                .IgnoreQueryFilters()
                .CountAsync(x =>
                    x.Tenant == Tenant &&
                    x.Id == roleId, ct),

            DeletedRoles: await db.Set<RoleProjection>()
                .IgnoreQueryFilters()
                .CountAsync(x =>
                    x.Tenant == Tenant &&
                    x.Id == roleId &&
                    x.DeletedAt != null, ct),

            Permissions: await db.Set<RolePermissionProjection>()
                .IgnoreQueryFilters()
                .CountAsync(x =>
                    x.Tenant == Tenant &&
                    x.RoleId == roleId, ct),

            Assignments: await db.Set<UserRoleProjection>()
                .IgnoreQueryFilters()
                .CountAsync(x =>
                    x.Tenant == Tenant &&
                    x.RoleId == roleId, ct));
    }

    private sealed record CredentialPersistenceSnapshot(
        Guid Id,
        UserKey UserKey,
        PasswordHash SecretHash,
        DateTimeOffset? DeletedAt,
        DateTimeOffset? RevokedAt,
        DateTimeOffset? ExpiresAt,
        Guid SecurityStamp,
        long Version);

    private static async Task<CredentialPersistenceSnapshot?> ReadCredentialPersistenceAsync(IServiceProvider provider, Guid credentialId)
    {
        await using var scope = provider.CreateAsyncScope();

        var db = scope.ServiceProvider
            .GetRequiredService<UAuthDbContext>();

        var ct = TestContext.Current.CancellationToken;

        return await db.Set<PasswordCredentialProjection>()
            .IgnoreQueryFilters()
            .AsNoTracking()
            .Where(x =>
                x.Tenant == Tenant &&
                x.Id == credentialId)
            .Select(x => new CredentialPersistenceSnapshot(
                x.Id,
                x.UserKey,
                x.SecretHash,
                x.DeletedAt,
                x.RevokedAt,
                x.ExpiresAt,
                x.SecurityStamp,
                x.Version))
            .SingleOrDefaultAsync(ct);
    }

    private static async Task<PasswordHistorySnapshot[]> ReadPasswordHistoryAsync(IServiceProvider provider, Guid credentialId)
    {
        await using var scope = provider.CreateAsyncScope();

        var db = scope.ServiceProvider
            .GetRequiredService<UAuthDbContext>();

        var ct = TestContext.Current.CancellationToken;

        return await db.Set<PasswordHistoryProjection>()
            .IgnoreQueryFilters()
            .AsNoTracking()
            .Where(x =>
                x.Tenant == Tenant &&
                x.CredentialId == credentialId)
            .OrderBy(x => x.Id)
            .Select(x => new PasswordHistorySnapshot(
                x.Id,
                x.CredentialId,
                x.SecretHash,
                x.ReplacedAt))
            .ToArrayAsync(ct);
    }

    private static async Task<(Guid Active, Guid Deleted)> ReadCredentialIdsAsync(IServiceProvider provider, UserKey user)
    {
        await using var scope = provider.CreateAsyncScope();

        var db = scope.ServiceProvider
            .GetRequiredService<UAuthDbContext>();

        var ct = TestContext.Current.CancellationToken;

        var credentials = await db.PasswordCredentials
            .IgnoreQueryFilters()
            .AsNoTracking()
            .Where(x =>
                x.Tenant == Tenant &&
                x.UserKey == user)
            .ToListAsync(ct);

        Assert.Equal(2, credentials.Count);

        var active = Assert.Single(
            credentials, x => x.DeletedAt is null);

        var deleted = Assert.Single(
            credentials, x => x.DeletedAt is not null);

        return (active.Id, deleted.Id);
    }

    private static async Task<IssuedSession> RotateSessionAsync(
    IServiceProvider provider,
    UserKey user,
    AuthSessionId sessionId,
    DeviceContext device,
    UAuthMode mode,
    DateTimeOffset now)
    {
        await using var scope = provider.CreateAsyncScope();

        var sp = scope.ServiceProvider;

        var factory = sp
            .GetRequiredService<ISessionStoreFactory>();

        var users = sp
            .GetRequiredService<IUserRuntimeStateProvider>();

        var atomicExecutor = sp
            .GetRequiredService<IUAuthAtomicExecutor>();

        var issuer = new UAuthSessionIssuer(
            factory,
            new TestOpaqueGenerator(),
            Microsoft.Extensions.Options.Options.Create(
                new UAuthServerOptions()),
            users,
            atomicExecutor);

        var context = new SessionRotationContext
        {
            Tenant = Tenant,
            UserKey = user,
            CurrentSessionId = sessionId,
            Device = device,
            Now = now,
            Claims = ClaimsSnapshot.Empty,
            Metadata = SessionMetadata.Empty,
            Mode = mode,

            SessionOptions = new UAuthSessionOptions
            {
                MaxSessionsPerChain = 20
            },

            TokenOptions = new UAuthTokenOptions
            {
                SessionIdLifetime = TimeSpan.FromHours(8)
            }
        };

        return await issuer.RotateSessionAsync(
            context,
            TestContext.Current.CancellationToken);
    }

    private sealed record PasswordHistorySnapshot(
        Guid Id,
        Guid CredentialId,
        PasswordHash SecretHash,
        DateTimeOffset ReplacedAt);

    private static AccessContext RoleContext(string action, UserKey admin)
    {
        return Context(action, admin, null);
    }

    private sealed record RefreshTestState(
        UserKey User,
        UAuthMode Mode,
        DeviceContext Device,
        AuthSessionId? SessionId,
        string? RefreshToken);

    private static AuthFlowContext CreateAuthFlow(IServiceProvider provider, RefreshTestState state, AuthFlowType flowType)
    {
        var options = provider
            .GetRequiredService<
                Microsoft.Extensions.Options.IOptions<UAuthServerOptions>>()
            .Value;

        return new AuthFlowContext(
            flowType: flowType,
            applicationProfile: UAuthApplicationProfile.Api,
            effectiveMode: state.Mode,
            device: state.Device,
            tenantKey: Tenant,
            isAuthenticated: false,
            userKey: null,
            session: null,
            options: options,
            response: new EffectiveAuthResponse(
                sessionIdTransport:
                    EffectiveSurrogateTransport.Disabled(
                        SurrogateKind.SessionId),
                accessTokenTransport:
                    EffectiveSurrogateTransport.Disabled(
                        SurrogateKind.AccessToken),
                refreshTokenTransport:
                    EffectiveSurrogateTransport.Disabled(
                        SurrogateKind.RefreshToken),
                redirect: EffectiveRedirectResponse.Disabled),
            returnUrlInfo: ReturnUrlInfo.None());
    }

    private static async Task<LoginResult> LoginAsync(
    IServiceProvider provider,
    UserKey user,
    UAuthMode mode,
    string identifier,
    string secret)
    {
        await using var scope = provider.CreateAsyncScope();

        var sp = scope.ServiceProvider;

        var state = new RefreshTestState(
            User: user,
            Mode: mode,
            Device: DeviceContext.Create(
                DeviceId.Create(
                    "device-" + Guid.NewGuid().ToString("N")),
                deviceType: "web",
                platform: "web",
                operatingSystem: "test-os",
                browser: "test-browser",
                ipAddress: "127.0.0.1"),
            SessionId: null,
            RefreshToken: null);

        var flow = CreateAuthFlow(
            sp,
            state,
            AuthFlowType.Login);

        var service = sp.GetRequiredService<ILoginOrchestrator>();

        return await service.LoginAsync(
            flow,
            new LoginRequest
            {
                Identifier = identifier,
                Secret = secret,
                CredentialType = CredentialType.Password,
                RequestTokens = mode != UAuthMode.PureOpaque
            },
            TestContext.Current.CancellationToken);
    }

    private static async Task<(string Identifier, string Secret)> SeedLoginCredentialsAsync(IServiceProvider provider, UserKey user)
    {
        await using var scope = provider.CreateAsyncScope();

        var sp = scope.ServiceProvider;

        var db = sp.GetRequiredService<UAuthDbContext>();

        var hasher = sp.GetRequiredService<IUAuthPasswordHasher>();

        var normalizer = sp.GetRequiredService<IIdentifierNormalizer>();

        var ct = TestContext.Current.CancellationToken;

        var identifier = $"{Guid.NewGuid():N}@example.test";

        const string secret = "TestPassword123!";

        var createdAt = Now.AddDays(-10);

        var passwordHash = hasher.Hash(secret);

        var normalized = normalizer.Normalize(
            UserIdentifierType.Email,
            identifier);

        Assert.True(normalized.IsValid);

        db.UserIdentifiers.Add(
            new UserIdentifierProjection
            {
                Id = Guid.NewGuid(),
                Tenant = Tenant,
                UserKey = user,
                Type = UserIdentifierType.Email,
                Value = identifier,
                NormalizedValue = normalized.Normalized,
                IsPrimary = true,
                CreatedAt = createdAt,
                VerifiedAt = createdAt,
                Version = 0
            });

        db.PasswordCredentials.Add(
            new PasswordCredentialProjection
            {
                Id = Guid.NewGuid(),
                Tenant = Tenant,
                UserKey = user,
                SecretHash = passwordHash,
                SecurityStamp = Guid.NewGuid(),
                CreatedAt = createdAt,
                Version = 0
            });

        db.UserProfiles.Add(
            new UserProfileProjection
            {
                Id = Guid.NewGuid(),
                Tenant = Tenant,
                UserKey = user,
                ProfileKey = ProfileKey.Default,
                DisplayName = "Login test user",
                CreatedAt = createdAt,
                Version = 0
            });

        await db.SaveChangesAsync(ct);

        return (identifier, secret);
    }

    private sealed class LoginDecisionGate(CancellationToken ct) : IDisposable
    {
        private readonly TaskCompletionSource<bool> _reached =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        private readonly ManualResetEventSlim _release = new(false);

        public Task Reached => _reached.Task;

        public void Pause()
        {
            _reached.TrySetResult(true);

            if (!_release.Wait(TimeSpan.FromSeconds(30), ct))
            {
                throw new TimeoutException(
                    "Login decision gate was not released.");
            }
        }

        public void Release() => _release.Set();

        public void Dispose() => _release.Dispose();
    }

    private sealed class GatedLoginAuthority(
        IClock clock,
        LoginDecisionGate gate) : ILoginAuthority
    {
        private readonly LoginAuthority _inner = new(clock);

        public LoginDecision Decide(LoginDecisionContext context)
        {
            var decision = _inner.Decide(context);

            if (decision.Kind == LoginDecisionKind.Allow)
            {
                gate.Pause();
            }

            return decision;
        }
    }

    private static AuthFlowContext CreateRefreshFlow(
    IServiceProvider provider,
    RefreshTestState state)
    {
        return CreateAuthFlow(
            provider,
            state,
            AuthFlowType.RefreshSession);
    }

    private sealed class FixedClock : IClock
    {
        public DateTimeOffset UtcNow => Now;
    }
}
