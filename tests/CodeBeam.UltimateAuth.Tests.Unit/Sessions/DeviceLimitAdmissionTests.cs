using CodeBeam.UltimateAuth.Tests.Infrastructure.Concurrency;
using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Errors;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.Core.Options;
using CodeBeam.UltimateAuth.InMemory;
using CodeBeam.UltimateAuth.Server.Domain;
using CodeBeam.UltimateAuth.Server.Infrastructure;
using CodeBeam.UltimateAuth.Server.Options;
using CodeBeam.UltimateAuth.Sessions.InMemory;
using Microsoft.Extensions.Options;
using Moq;

namespace CodeBeam.UltimateAuth.Tests.Unit;

public sealed class DeviceLimitAdmissionTests
{
    private static readonly DateTimeOffset Now = new(2026, 11, 15, 12, 0, 0, TimeSpan.Zero);

    private static readonly TenantKey Tenant = TenantKey.FromExternal("device-limit-tests");

    private const long OwnerSecurityVersion = 7;

    private static readonly UAuthSessionOptions SessionOptions = new()
    {
        MaxSessionsPerChain = 20
    };

    private static readonly UAuthTokenOptions TokenOptions = new()
    {
        SessionIdLifetime = TimeSpan.FromHours(8)
    };

    [Fact]
    public async Task RejectNewLogin_WhenGlobalLimitReached_KeepsExistingSessionActive()
    {
        var f = CreateFixture(maxDevices: 1);
        var user = UserKey.New();
        var ct = TestContext.Current.CancellationToken;

        var first = await f.Issuer.IssueSessionAsync(
            Context(user, Device(
                "first-device-00000000000000000001", "web")),
            ct);

        await Assert.ThrowsAsync<UAuthConflictException>(() =>
            f.Issuer.IssueSessionAsync(
                Context(user, Device(
                    "second-device-00000000000000000002", "web"),
                    Now.AddMinutes(1)),
                ct));

        var stored = await f.Store.GetSessionAsync(
            first.Session.SessionId, ct);

        Assert.NotNull(stored);
        Assert.False(stored.IsRevoked);

        var chains = await f.Store.GetChainsByUserAsync(user, ct: ct);

        Assert.Single(chains);
        Assert.False(chains[0].IsRevoked);
    }

    [Fact]
    public async Task RevokeOldest_WhenGlobalLimitReached_RevokesOldChainAndAllItsSessions()
    {
        var f = CreateFixture(
            maxDevices: 1,
            behavior: DeviceLimitBehavior.RevokeOldest);

        var user = UserKey.New();
        var ct = TestContext.Current.CancellationToken;

        var first = await f.Issuer.IssueSessionAsync(
            Context(user, Device(
                "first-device-00000000000000000001", "web")),
            ct);

        var second = await f.Issuer.IssueSessionAsync(
            Context(user, Device(
                "second-device-00000000000000000002", "web"),
                Now.AddMinutes(1)),
            ct);

        Assert.True((await f.Store.GetSessionAsync(
            first.Session.SessionId, ct))!.IsRevoked);

        Assert.False((await f.Store.GetSessionAsync(
            second.Session.SessionId, ct))!.IsRevoked);

        var chains = await f.Store.GetChainsByUserAsync(user, ct: ct);

        Assert.Equal(2, chains.Count);
        Assert.Single(chains, x => !x.IsRevoked);

        Assert.True((await f.Store.GetChainAsync(
            first.Session.ChainId, ct))!.IsRevoked);

        Assert.False((await f.Store.GetChainAsync(
            second.Session.ChainId, ct))!.IsRevoked);
    }

    [Fact]
    public async Task SameDevice_WhenAtGlobalLimit_DoesNotConsumeAdditionalSlot()
    {
        var f = CreateFixture(maxDevices: 1);
        var user = UserKey.New();
        var ct = TestContext.Current.CancellationToken;

        var device = Device(
            "same-device-00000000000000000001", "web");

        var first = await f.Issuer.IssueSessionAsync(
            Context(user, device),
            ct);

        var second = await f.Issuer.IssueSessionAsync(
            Context(user, device, Now.AddMinutes(1)),
            ct);

        Assert.NotEqual(
            first.Session.ChainId,
            second.Session.ChainId);

        Assert.False((await f.Store.GetSessionAsync(
            first.Session.SessionId, ct))!.IsRevoked);

        Assert.False((await f.Store.GetSessionAsync(
            second.Session.SessionId, ct))!.IsRevoked);

        await Assert.ThrowsAsync<UAuthConflictException>(() =>
            f.Issuer.IssueSessionAsync(
                Context(
                    user,
                    Device("other-device-00000000000000000002", "web"),
                    Now.AddMinutes(2)),
                ct));
    }

    [Fact]
    public async Task PerTypeLimit_RejectsOnlyMatchingType()
    {
        var f = CreateFixture(
            configure: limits => limits.TypeLimits["mobile"] = 1);

        var user = UserKey.New();
        var ct = TestContext.Current.CancellationToken;

        var mobile = await f.Issuer.IssueSessionAsync(
            Context(user, Device(
                "mobile-device-0000000000000000001", "mobile")),
            ct);

        var web = await f.Issuer.IssueSessionAsync(
            Context(user, Device(
                "web-device-000000000000000000001", "web"),
                Now.AddMinutes(1)),
            ct);

        await Assert.ThrowsAsync<UAuthConflictException>(() =>
            f.Issuer.IssueSessionAsync(
                Context(user, Device(
                    "mobile-device-0000000000000000002", "mobile"),
                    Now.AddMinutes(2)),
                ct));

        Assert.False((await f.Store.GetSessionAsync(
            mobile.Session.SessionId, ct))!.IsRevoked);

        Assert.False((await f.Store.GetSessionAsync(
            web.Session.SessionId, ct))!.IsRevoked);
    }

    [Fact]
    public async Task PerTypeRevokeOldest_DoesNotRevokeOtherType()
    {
        var f = CreateFixture(
            behavior: DeviceLimitBehavior.RevokeOldest,
            configure: limits => limits.TypeLimits["mobile"] = 1);

        var user = UserKey.New();
        var ct = TestContext.Current.CancellationToken;

        var oldMobile = await f.Issuer.IssueSessionAsync(
            Context(user, Device(
                "mobile-device-0000000000000000001", "mobile")),
            ct);

        var web = await f.Issuer.IssueSessionAsync(
            Context(user, Device(
                "web-device-000000000000000000001", "web"),
                Now.AddMinutes(1)),
            ct);

        var newMobile = await f.Issuer.IssueSessionAsync(
            Context(user, Device(
                "mobile-device-0000000000000000002", "mobile"),
                Now.AddMinutes(2)),
            ct);

        Assert.True((await f.Store.GetSessionAsync(
            oldMobile.Session.SessionId, ct))!.IsRevoked);

        Assert.False((await f.Store.GetSessionAsync(
            web.Session.SessionId, ct))!.IsRevoked);

        Assert.False((await f.Store.GetSessionAsync(
            newMobile.Session.SessionId, ct))!.IsRevoked);
    }

    [Fact]
    public async Task RepeatedDevice_PreservesOriginalTypeInChainAndSession()
    {
        var f = CreateFixture(
            maxDevices: 2,
            configure: limits => limits.TypeLimits["mobile"] = 1);

        var user = UserKey.New();
        var ct = TestContext.Current.CancellationToken;

        const string id = "same-device-00000000000000000001";

        await f.Issuer.IssueSessionAsync(
            Context(user, Device(id, "web")),
            ct);

        var repeated = await f.Issuer.IssueSessionAsync(
            Context(user, Device(id, "mobile"), Now.AddMinutes(1)),
            ct);

        var repeatedChain = await f.Store.GetChainAsync(
            repeated.Session.ChainId, ct);

        Assert.NotNull(repeatedChain);
        Assert.Equal("web", repeatedChain.Device.DeviceType);
        Assert.Equal("web", repeated.Session.Device.DeviceType);

        // A genuinely new mobile device must still have its mobile slot.
        var mobile = await f.Issuer.IssueSessionAsync(
            Context(user, Device(
                "mobile-device-0000000000000000002", "mobile"),
                Now.AddMinutes(2)),
            ct);

        Assert.Equal("mobile", mobile.Session.Device.DeviceType);
    }

    [Fact]
    public async Task SuppliedChainId_WithDifferentDeviceId_IsRejected()
    {
        var f = CreateFixture(maxDevices: 2);
        var user = UserKey.New();
        var ct = TestContext.Current.CancellationToken;

        var first = await f.Issuer.IssueSessionAsync(
            Context(user, Device(
                "first-device-00000000000000000001", "web")),
            ct);

        await Assert.ThrowsAsync<UAuthValidationException>(() =>
            f.Issuer.IssueSessionAsync(
                Context(
                    user,
                    Device("second-device-00000000000000000002", "web"),
                    Now.AddMinutes(1),
                    first.Session.ChainId),
                ct));

        Assert.False((await f.Store.GetSessionAsync(
            first.Session.SessionId, ct))!.IsRevoked);

        Assert.Single(await f.Store.GetChainsByUserAsync(
            user, ct: ct));
    }

    [Fact]
    public async Task ConcurrentRejectNewLogin_OnlyOneAdmissionSucceeds()
    {
        var f = CreateFixture(maxDevices: 1);
        var user = UserKey.New();
        var ct = TestContext.Current.CancellationToken;

        var start = new TaskCompletionSource<bool>(
            TaskCreationOptions.RunContinuationsAsynchronously);

        async Task<bool> TryIssueAsync(string deviceId)
        {
            await start.Task.WaitAsync(ct);

            try
            {
                await f.Issuer.IssueSessionAsync(
                    Context(user, Device(deviceId, "web")),
                    ct);

                return true;
            }
            catch (UAuthConflictException ex)
                when (ex.Code == "device_limit_exceeded")
            {
                return false;
            }
        }

        var first = TryIssueAsync(
            "first-device-00000000000000000001");

        var second = TryIssueAsync(
            "second-device-00000000000000000002");

        start.SetResult(true);

        var outcomes = await Task.WhenAll(first, second);

        Assert.Single(outcomes, x => x);

        var chains = await f.Store.GetChainsByUserAsync(user, ct: ct);

        Assert.Single(chains, x => !x.IsRevoked);
    }

    [Fact]
    public async Task ConcurrentRevokeOldest_NeverLeavesMoreThanOneActiveDevice()
    {
        var f = CreateFixture(
            maxDevices: 1,
            behavior: DeviceLimitBehavior.RevokeOldest);

        var user = UserKey.New();
        var ct = TestContext.Current.CancellationToken;

        var start = new TaskCompletionSource<bool>(
            TaskCreationOptions.RunContinuationsAsynchronously);

        async Task<IssuedSession> IssueAsync(string deviceId)
        {
            await start.Task.WaitAsync(ct);

            return await f.Issuer.IssueSessionAsync(
                Context(user, Device(deviceId, "web")),
                ct);
        }

        var first = IssueAsync(
            "first-device-00000000000000000001");

        var second = IssueAsync(
            "second-device-00000000000000000002");

        start.SetResult(true);

        var results = await Task.WhenAll(first, second);

        Assert.Equal(2, results.Length);

        var chains = await f.Store.GetChainsByUserAsync(user, ct: ct);

        Assert.Single(chains, x => !x.IsRevoked);

        var sessions = await Task.WhenAll(
            results.Select(x => f.Store.GetSessionAsync(
                x.Session.SessionId, ct)));

        Assert.Single(sessions, x => x is { IsRevoked: false });
    }

    [Fact]
    public async Task RevokeOldest_WhenCreatingNewSessionFails_RestoresOldDevice()
    {
        const string reusedToken =
            "opaque-session-token-000000000000000000000001";

        var f = CreateFixture(
            maxDevices: 1,
            behavior: DeviceLimitBehavior.RevokeOldest,
            generateToken: () => reusedToken);

        var user = UserKey.New();
        var ct = TestContext.Current.CancellationToken;

        var first = await f.Issuer.IssueSessionAsync(
            Context(user, Device(
                "first-device-00000000000000000001", "web")),
            ct);

        // The new chain and revocation are staged, but CreateSessionAsync
        // fails because the issued session ID already exists.
        await Assert.ThrowsAsync<UAuthConcurrencyException>(() =>
            f.Issuer.IssueSessionAsync(
                Context(user, Device(
                    "second-device-00000000000000000002", "web"),
                    Now.AddMinutes(1)),
                ct));

        var stored = await f.Store.GetSessionAsync(
            first.Session.SessionId, ct);

        Assert.NotNull(stored);
        Assert.False(stored.IsRevoked);

        var chains = await f.Store.GetChainsByUserAsync(user, ct: ct);

        Assert.Single(chains);
        Assert.False(chains[0].IsRevoked);
    }

    [Fact]
    public async Task DifferentUsers_HaveIndependentDeviceLimits()
    {
        var f = CreateFixture(maxDevices: 1);
        var userA = UserKey.New();
        var userB = UserKey.New();
        var ct = TestContext.Current.CancellationToken;

        await f.Issuer.IssueSessionAsync(
            Context(userA, Device(
                "first-device-00000000000000000001", "web")),
            ct);

        await f.Issuer.IssueSessionAsync(
            Context(userB, Device(
                "second-device-00000000000000000002", "web")),
            ct);

        Assert.Single(await f.Store.GetChainsByUserAsync(
            userA, ct: ct));

        Assert.Single(await f.Store.GetChainsByUserAsync(
            userB, ct: ct));
    }

    [Fact]
    public async Task DeviceLimitRejection_PreservesErrorCodeContract()
    {
        var f = CreateFixture(maxDevices: 1);
        var user = UserKey.New();
        var ct = TestContext.Current.CancellationToken;

        await f.Issuer.IssueSessionAsync(
            Context(user, Device(
                "first-device-00000000000000000001", "web")),
            ct);

        var exception = await Assert.ThrowsAsync<UAuthConflictException>(
            () => f.Issuer.IssueSessionAsync(
                Context(
                    user,
                    Device("second-device-00000000000000000002", "web"),
                    Now.AddMinutes(1)),
                ct));

        Assert.Equal("device_limit_exceeded", exception.Code);
    }

    [Fact]
    public async Task ReusingLoggedOutChain_MustNotBypassDeviceLimit()
    {
        var f = CreateFixture(
            maxDevices: 2,
            configure: limits => limits.TypeLimits["web"] = 2);

        var user = UserKey.New();
        var ct = TestContext.Current.CancellationToken;

        var chrome = Device(
            "chrome-device-000000000000000001", "web");

        var firefox = Device(
            "firefox-device-00000000000000001", "web");

        var edge = Device(
            "edge-device-0000000000000000001", "web");

        // Chrome and Firefox occupy both available slots.
        var chromeSession = await f.Issuer.IssueSessionAsync(
            Context(user, chrome),
            ct);

        var firefoxSession = await f.Issuer.IssueSessionAsync(
            Context(user, firefox, Now.AddMinutes(1)),
            ct);

        // Firefox logs out, releasing its active slot.
        await f.Store.LogoutChainAsync(
            firefoxSession.Session.ChainId,
            Now.AddMinutes(2),
            ct);

        // Edge occupies the released slot.
        var edgeSession = await f.Issuer.IssueSessionAsync(
            Context(user, edge, Now.AddMinutes(3)),
            ct);

        // Firefox must not bypass admission by reusing its old chain.
        await Assert.ThrowsAsync<UAuthConflictException>(
            () => f.Issuer.IssueSessionAsync(
                Context(
                    user,
                    firefox,
                    Now.AddMinutes(4),
                    firefoxSession.Session.ChainId),
                ct));

        var storedChrome = await f.Store.GetSessionAsync(
            chromeSession.Session.SessionId,
            ct);

        var storedEdge = await f.Store.GetSessionAsync(
            edgeSession.Session.SessionId,
            ct);

        Assert.NotNull(storedChrome);
        Assert.NotNull(storedEdge);

        Assert.False(storedChrome.IsRevoked);
        Assert.False(storedEdge.IsRevoked);

        var chains = await f.Store.GetChainsByUserAsync(user, ct: ct);

        Assert.Equal(
            2,
            chains.Count(x => x.IsActive && !x.IsRevoked));
    }

    private static Fixture CreateFixture(
        int? maxDevices = null,
        DeviceLimitBehavior behavior = DeviceLimitBehavior.RejectNewLogin,
        Action<UAuthDeviceLimitOptions>? configure = null,
        Func<string>? generateToken = null)
    {
        var atomicContext = new InMemoryAtomicContextAccessor();
        var coordinator = new InMemoryAtomicCoordinator();

        var atomicExecutor = new InMemoryUAuthAtomicExecutor(
            coordinator,
            atomicContext);

        var factory = new InMemorySessionStoreFactory(atomicContext);

        var store = factory.Create(Tenant);

        var options = new UAuthServerOptions();

        options.DeviceLimits.MaxDevices = maxDevices;
        options.DeviceLimits.Behavior = behavior;

        configure?.Invoke(options.DeviceLimits);

        var generator = new Mock<IOpaqueTokenGenerator>(
            MockBehavior.Strict);

        generator
            .Setup(x => x.Generate())
            .Returns(
                generateToken ??
                (() => "opaque-session-token-" +
                       Guid.NewGuid().ToString("N")));

        var users = new Mock<IUserRuntimeStateProvider>(
            MockBehavior.Strict);

        users
            .Setup(x => x.GetAsync(
                Tenant,
                It.IsAny<UserKey>(),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync((
                TenantKey tenant,
                UserKey user,
                CancellationToken ct) => new UserRuntimeRecord
                {
                    UserKey = user,
                    Exists = true,
                    IsDeleted = false,
                    IsActive = true,
                    CanAuthenticate = true,
                    SecurityVersion = OwnerSecurityVersion
                });

        users
            .Setup(x => x.TryAcquireAuthenticationFenceAsync(
                Tenant,
                It.IsAny<UserKey>(),
                OwnerSecurityVersion,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(true);

        var issuer = new UAuthSessionIssuer(
            factory,
            generator.Object,
            Options.Create(options),
            users.Object,
            atomicExecutor);

        return new Fixture(
            issuer,
            store,
            users);
    }

    private static SessionIssuanceContext Context(
        UserKey user,
        DeviceContext device,
        DateTimeOffset? now = null,
        SessionChainId? chainId = null) => new()
        {
            Tenant = Tenant,
            UserKey = user,
            Device = device,
            Now = now ?? Now,
            Claims = ClaimsSnapshot.Empty,
            Metadata = SessionMetadata.Empty,
            Mode = UAuthMode.Hybrid,
            SessionOptions = SessionOptions,
            TokenOptions = TokenOptions,
            ChainId = chainId,
            OwnerSecurityVersion = OwnerSecurityVersion
        };

    private static DeviceContext Device(string id, string type) =>
        DeviceContext.Create(
            DeviceId.Create(id),
            deviceType: type,
            platform: "web",
            operatingSystem: "test-os",
            browser: "test-browser",
            ipAddress: "127.0.0.1");

    private sealed record Fixture(
        UAuthSessionIssuer Issuer,
        ISessionStore Store,
        Mock<IUserRuntimeStateProvider> Users);
}

public sealed class InMemorySessionAdmissionTransactionTests
{
    private static readonly DateTimeOffset Now =
        new(2026, 11, 15, 12, 0, 0, TimeSpan.Zero);

    private static readonly TenantKey Tenant =
        TenantKey.FromExternal("admission-transaction-tests");

    [Fact]
    public async Task FailedAdmission_DoesNotPublishNewRoot()
    {
        var store = CreateStore();
        var user = UserKey.New();
        var root = UAuthSessionRoot.Create(Tenant, user, Now);
        var ct = TestContext.Current.CancellationToken;

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            store.ExecuteAdmissionAsync<int>(async innerCt =>
            {
                await store.CreateRootAsync(root, innerCt);

                throw new InvalidOperationException(
                    "simulated admission failure");
            }, ct));

        Assert.Null(await store.GetActiveRootByUserAsync(
            user, ct: ct));
    }

    [Fact]
    public async Task InProgressAdmission_IsNotVisibleToOutsideReaders()
    {
        var store = CreateStore();
        var user = UserKey.New();
        var root = UAuthSessionRoot.Create(Tenant, user, Now);
        var ct = TestContext.Current.CancellationToken;

        using var timeout =
            CancellationTokenSource.CreateLinkedTokenSource(ct);

        timeout.CancelAfter(TimeSpan.FromSeconds(10));

        var gate = new AsyncOperationGate("session admission staged before commit", TimeSpan.FromSeconds(10));

        var admission = store.ExecuteAdmissionAsync(async innerCt =>
        {
            await store.CreateRootAsync(root, innerCt);

            await gate.ReachAsync(innerCt);

            return true;
        }, timeout.Token);

        Exception? failure = null;
        try
        {
            await gate.WaitUntilReachedAsync(timeout.Token);

            // The reader is outside the transaction's async execution flow.
            Assert.Null(await store.GetActiveRootByUserAsync(
                user, ct: timeout.Token));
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
                await TestOperation.DrainAsync(admission, "session admission", TimeSpan.FromSeconds(10), failure);
        }

        await TestOperation.DrainAsync(admission, "session admission", TimeSpan.FromSeconds(10));
        Assert.True(await admission);

        Assert.NotNull(await store.GetActiveRootByUserAsync(
            user, ct: ct));
    }

    [Fact]
    public async Task DirectWriteDuringAdmission_IsPreservedAndCausesCommitConflict()
    {
        var store = CreateStore();
        var stagedUser = UserKey.New();
        var externalUser = UserKey.New();
        var ct = TestContext.Current.CancellationToken;

        var stagedRoot = UAuthSessionRoot.Create(
            Tenant, stagedUser, Now);

        var externalRoot = UAuthSessionRoot.Create(
            Tenant, externalUser, Now);

        using var timeout =
            CancellationTokenSource.CreateLinkedTokenSource(ct);

        timeout.CancelAfter(TimeSpan.FromSeconds(10));

        var gate = new AsyncOperationGate("session admission staged before commit", TimeSpan.FromSeconds(10));

        var admission = store.ExecuteAdmissionAsync(async innerCt =>
        {
            await store.CreateRootAsync(stagedRoot, innerCt);

            await gate.ReachAsync(innerCt);

            return true;
        }, timeout.Token);

        Exception? failure = null;
        try
        {
            await gate.WaitUntilReachedAsync(timeout.Token);

            await store.CreateRootAsync(
                externalRoot,
                timeout.Token);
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
                await TestOperation.DrainAsync(admission, "session admission", TimeSpan.FromSeconds(10), failure);
        }

        await Assert.ThrowsAsync<UAuthConcurrencyException>(
            () => TestOperation.DrainAsync(admission, "session admission", TimeSpan.FromSeconds(10)));

        Assert.Null(await store.GetActiveRootByUserAsync(
            stagedUser, ct: ct));

        Assert.NotNull(await store.GetActiveRootByUserAsync(
            externalUser, ct: ct));
    }

    [Fact]
    public async Task CancelledAdmission_DoesNotPublishChanges()
    {
        var store = CreateStore();
        var user = UserKey.New();
        var root = UAuthSessionRoot.Create(Tenant, user, Now);
        var ct = TestContext.Current.CancellationToken;

        using var cancellation =
            CancellationTokenSource.CreateLinkedTokenSource(ct);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
        {
            await store.ExecuteAdmissionAsync(async innerCt =>
            {
                await store.CreateRootAsync(root, innerCt);

                cancellation.Cancel();

                return true;
            }, cancellation.Token);
        });

        Assert.Null(await store.GetActiveRootByUserAsync(
            user, ct: ct));
    }

    private static ISessionStore CreateStore()
    {
        var atomicContext = new InMemoryAtomicContextAccessor();

        var factory = new InMemorySessionStoreFactory(atomicContext);

        return factory.Create(Tenant);
    }
}
