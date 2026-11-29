using AwesomeAssertions;
using CodeBeam.UltimateAuth.Client;
using CodeBeam.UltimateAuth.Client.Abstractions;
using CodeBeam.UltimateAuth.Client.Authentication;
using CodeBeam.UltimateAuth.Client.Events;
using CodeBeam.UltimateAuth.Client.Infrastructure;
using CodeBeam.UltimateAuth.Client.Options;
using CodeBeam.UltimateAuth.Client.Services;
using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.Users.Contracts;
using Microsoft.Extensions.Options;
using Moq;

namespace CodeBeam.UltimateAuth.Tests.Unit;

public class UAuthStateManagerTests
{
    [Fact]
    public async Task EnsureAsync_should_not_validate_when_authenticated_and_not_stale()
    {
        var snapshot = new AuthStateSnapshot
        {
            Identity = new AuthIdentitySnapshot
            {
                UserKey = UserKey.FromString("user"),
                Tenant = TenantKey.Single
            },
            Claims = ClaimsSnapshot.Empty
        };

        var flowClient = new Mock<IFlowClient>();
        flowClient
            .Setup(x => x.ValidateAsync())
            .ReturnsAsync(new AuthValidationResult
            {
                State = SessionState.Active,
                Snapshot = snapshot
            });

        var client = new Mock<IUAuthClient>();
        client.Setup(x => x.Flows).Returns(flowClient.Object);

        var events = new Mock<IUAuthClientEvents>();
        var clock = new Mock<IClock>();
        clock.Setup(x => x.UtcNow).Returns(DateTimeOffset.UtcNow);

        var manager = NewManager(client.Object, events.Object, clock.Object);

        await manager.EnsureAsync(ct: TestContext.Current.CancellationToken);
        await manager.EnsureAsync(ct: TestContext.Current.CancellationToken);

        flowClient.Verify(x => x.ValidateAsync(), Times.Once);
    }

    [Fact]
    public async Task EnsureAsync_Should_Deduplicate_InFlight_Calls_But_Allow_Later_Validation()
    {
        var (manager, flows, _, _) = CreateManager();

        using (manager)
        {
            var ct = TestContext.Current.CancellationToken;

            var pendingValidation =
                new TaskCompletionSource<AuthValidationResult>(
                    TaskCreationOptions.RunContinuationsAsynchronously);

            flows.SetupSequence(x => x.ValidateAsync())
                .Returns(pendingValidation.Task)
                .ReturnsAsync(new AuthValidationResult
                {
                    State = SessionState.Active,
                    Snapshot = CreateSnapshot()
                });

            var first = manager.EnsureAsync(force: true, ct: ct);
            var second = manager.EnsureAsync(force: true, ct: ct);
            var third = manager.EnsureAsync(force: true, ct: ct);

            first.IsCompleted.Should().BeFalse();
            second.IsCompleted.Should().BeFalse();
            third.IsCompleted.Should().BeFalse();

            flows.Verify(
                x => x.ValidateAsync(),
                Times.Once);

            pendingValidation.SetResult(new AuthValidationResult
            {
                State = SessionState.Active,
                Snapshot = CreateSnapshot()
            });

            await Task.WhenAll(first, second, third);

            manager.State.IsAuthenticated.Should().BeTrue();

            flows.Verify(
                x => x.ValidateAsync(),
                Times.Once);

            await manager.EnsureAsync(force: true, ct: ct);

            flows.Verify(
                x => x.ValidateAsync(),
                Times.Exactly(2));
        }
    }

    [Fact]
    public async Task EnsureAsync_invalid_should_clear_state()
    {
        var client = new Mock<IUAuthClient>();
        var events = new Mock<IUAuthClientEvents>();
        var clock = new Mock<IClock>();

        client.Setup(x => x.Flows.ValidateAsync())
            .ReturnsAsync(new AuthValidationResult
            {
                State = SessionState.Invalid
            });

        var manager = NewManager(client.Object, events.Object, clock.Object);
        await manager.EnsureAsync(ct: TestContext.Current.CancellationToken);
        manager.State.IsAuthenticated.Should().BeFalse();
    }

    [Fact]
    public async Task OnLogin_Should_Revalidate_Authenticated_State()
    {
        var (manager, flows, _, _) = CreateManager();

        using (manager)
        {
            SetupValidSnapshot(flows);

            await manager.EnsureAsync(
                ct: TestContext.Current.CancellationToken);

            manager.State.IsAuthenticated.Should().BeTrue();
            manager.State.IsStale.Should().BeFalse();

            await manager.OnLoginAsync();

            manager.State.IsAuthenticated.Should().BeTrue();
            manager.State.IsStale.Should().BeFalse();
            manager.NeedsValidation.Should().BeFalse();

            flows.Verify(
                x => x.ValidateAsync(),
                Times.Exactly(2));
        }
    }

    [Fact]
    public async Task OnLogin_When_Anonymous_Should_Attempt_Validation()
    {
        var (manager, flows, _, _) = CreateManager();

        using (manager)
        {
            flows.Setup(x => x.ValidateAsync())
                .ReturnsAsync(new AuthValidationResult
                {
                    State = SessionState.NotFound
                });

            await manager.OnLoginAsync();

            manager.State.IsAuthenticated.Should().BeFalse();
            manager.NeedsValidation.Should().BeTrue();

            flows.Verify(
                x => x.ValidateAsync(),
                Times.Once);
        }
    }

    [Fact]
    public async Task OnLogout_Should_Clear_Authenticated_State()
    {
        var (manager, flows, _, _) = CreateManager();
        using (manager)
        {
            SetupValidSnapshot(flows);

            await manager.EnsureAsync(ct: TestContext.Current.CancellationToken);
            await manager.OnLogoutAsync();

            manager.State.IsAuthenticated.Should().BeFalse();
            manager.State.Identity.Should().BeNull();
            manager.State.IsStale.Should().BeFalse();
            manager.NeedsValidation.Should().BeTrue();
        }
    }

    [Fact]
    public async Task MarkStale_Should_Cause_Next_Ensure_To_Validate()
    {
        var (manager, flows, _, _) = CreateManager();
        using (manager)
        {
            SetupValidSnapshot(flows);

            await manager.EnsureAsync(ct: TestContext.Current.CancellationToken);

            manager.MarkStale();

            await manager.EnsureAsync(ct: TestContext.Current.CancellationToken);

            flows.Verify(x => x.ValidateAsync(), Times.Exactly(2));
            manager.State.IsStale.Should().BeFalse();
        }
    }

    [Fact]
    public async Task Clear_Should_Require_Next_Validation()
    {
        var (manager, flows, _, _) = CreateManager();
        using (manager)
        {
            SetupValidSnapshot(flows);

            await manager.EnsureAsync(ct: TestContext.Current.CancellationToken);

            manager.Clear();

            manager.State.IsAuthenticated.Should().BeFalse();
            manager.NeedsValidation.Should().BeTrue();

            await manager.EnsureAsync(ct: TestContext.Current.CancellationToken);

            flows.Verify(x => x.ValidateAsync(), Times.Exactly(2));
        }
    }

    [Theory]
    [InlineData(UAuthStateEvent.SessionRevoked)]
    [InlineData(UAuthStateEvent.CredentialsChanged)]
    [InlineData(UAuthStateEvent.UserDeleted)]
    [InlineData(UAuthStateEvent.LogoutVariant)]
    public async Task State_Invalidating_Events_Should_Clear_State(UAuthStateEvent eventType)
    {
        var (manager, flows, events, _) = CreateManager();
        using (manager)
        {
            SetupValidSnapshot(flows);

            await manager.EnsureAsync(ct: TestContext.Current.CancellationToken);

            await events.PublishAsync(
                new UAuthStateEventArgsEmpty(
                    eventType,
                    UAuthStateEventHandlingMode.Patch));

            manager.State.IsAuthenticated.Should().BeFalse();
            manager.State.Identity.Should().BeNull();
        }
    }

    [Fact]
    public async Task ProfileChanged_Should_Patch_Current_Identity()
    {
        var (manager, flows, events, _) = CreateManager();
        using (manager)
        {
            SetupValidSnapshot(flows);

            await manager.EnsureAsync(ct: TestContext.Current.CancellationToken);

            await events.PublishAsync(
                new UAuthStateEventArgs<UpdateProfileRequest>(
                    UAuthStateEvent.ProfileChanged,
                    UAuthStateEventHandlingMode.Patch,
                    new UpdateProfileRequest
                    {
                        DisplayName = "Updated Name"
                    }));

            manager.State.Identity!.DisplayName
                .Should().Be("Updated Name");

            flows.Verify(x => x.ValidateAsync(), Times.Once);
        }
    }

    [Fact]
    public async Task UserStatusChanged_Should_Patch_Current_Identity()
    {
        var (manager, flows, events, _) = CreateManager();
        using (manager)
        {
            SetupValidSnapshot(flows);

            await manager.EnsureAsync(ct: TestContext.Current.CancellationToken);

            await events.PublishAsync(
                new UAuthStateEventArgs<ChangeUserStatusSelfRequest>(
                    UAuthStateEvent.UserStatusChanged,
                    UAuthStateEventHandlingMode.Patch,
                    new ChangeUserStatusSelfRequest
                    {
                        NewStatus = SelfAssignableUserStatus.SelfSuspended
                    }));

            manager.State.Identity!.UserStatus
                .Should().Be(UserStatus.SelfSuspended);

            flows.Verify(x => x.ValidateAsync(), Times.Once);
        }
    }

    [Fact]
    public async Task RefreshMode_None_Should_Ignore_Event()
    {
        var (manager, flows, events, _) = CreateManager();
        using (manager)
        {
            SetupValidSnapshot(flows);

            await manager.EnsureAsync(ct: TestContext.Current.CancellationToken);

            await events.PublishAsync(
                new UAuthStateEventArgsEmpty(
                    UAuthStateEvent.SessionRevoked,
                    UAuthStateEventHandlingMode.None));

            manager.State.IsAuthenticated.Should().BeTrue();
            manager.State.IsStale.Should().BeFalse();
        }
    }

    [Fact]
    public async Task RefreshMode_Validate_Should_Force_Validation()
    {
        var (manager, flows, events, _) = CreateManager();
        using (manager)
        {
            SetupValidSnapshot(flows);

            await manager.EnsureAsync(ct: TestContext.Current.CancellationToken);

            await events.PublishAsync(
                new UAuthStateEventArgsEmpty(
                    UAuthStateEvent.AuthorizationChanged,
                    UAuthStateEventHandlingMode.Validate));

            flows.Verify(x => x.ValidateAsync(), Times.Exactly(2));
        }
    }

    [Fact]
    public async Task ValidationCalled_With_Patch_Should_Mark_Validated()
    {
        var (manager, flows, events, clock) = CreateManager();
        using (manager)
        {
            SetupValidSnapshot(flows);

            await manager.EnsureAsync(ct: TestContext.Current.CancellationToken);

            manager.MarkStale();

            var newTime = new DateTimeOffset(
                2026, 10, 26, 12, 5, 0, TimeSpan.Zero);

            clock.SetupGet(x => x.UtcNow).Returns(newTime);

            await events.PublishAsync(
                new UAuthStateEventArgsEmpty(
                    UAuthStateEvent.ValidationCalled,
                    UAuthStateEventHandlingMode.Patch));

            manager.State.IsStale.Should().BeFalse();
            manager.State.LastValidatedAt.Should().Be(newTime);

            flows.Verify(x => x.ValidateAsync(), Times.Once);
        }
    }

    [Fact]
    public async Task AuthorizationChanged_With_Patch_Should_Mark_Stale()
    {
        var (manager, flows, events, _) = CreateManager();
        using (manager)
        {
            SetupValidSnapshot(flows);

            await manager.EnsureAsync(ct: TestContext.Current.CancellationToken);

            await events.PublishAsync(
                new UAuthStateEventArgsEmpty(
                    UAuthStateEvent.AuthorizationChanged,
                    UAuthStateEventHandlingMode.Patch));

            manager.State.IsStale.Should().BeTrue();
            manager.NeedsValidation.Should().BeTrue();
        }
    }

    [Fact]
    public async Task Dispose_Should_Unsubscribe_From_State_Events()
    {
        var (manager, flows, events, _) = CreateManager();

        SetupValidSnapshot(flows);

        await manager.EnsureAsync(ct: TestContext.Current.CancellationToken);

        manager.Dispose();

        await events.PublishAsync(
            new UAuthStateEventArgsEmpty(
                UAuthStateEvent.SessionRevoked,
                UAuthStateEventHandlingMode.Patch));

        manager.State.IsAuthenticated.Should().BeTrue();
    }

    [Fact]
    public async Task EnsureAsync_Should_Allow_Revalidation_After_Synchronous_Completion()
    {
        var (manager, flows, _, _) = CreateManager();

        using (manager)
        {
            SetupValidSnapshot(flows);
            await manager.EnsureAsync(force: true, ct: TestContext.Current.CancellationToken);
            await manager.EnsureAsync(force: true, ct: TestContext.Current.CancellationToken);
            await manager.EnsureAsync(force: true, ct: TestContext.Current.CancellationToken);
            flows.Verify(x => x.ValidateAsync(), Times.Exactly(3));
        }
    }

    [Theory]
    [InlineData(SessionState.Expired)]
    [InlineData(SessionState.Revoked)]
    [InlineData(SessionState.NotFound)]
    [InlineData(SessionState.Invalid)]
    [InlineData(SessionState.SecurityMismatch)]
    [InlineData(SessionState.DeviceMismatch)]
    [InlineData(SessionState.Unsupported)]
    public async Task EnsureAsync_When_Session_Is_Not_Active_Should_Clear_State(SessionState sessionState)
    {
        var (manager, flows, _, _) = CreateManager();

        using (manager)
        {
            SetupValidSnapshot(flows);

            await manager.EnsureAsync(ct: TestContext.Current.CancellationToken);

            manager.State.IsAuthenticated.Should().BeTrue();

            flows.Setup(x => x.ValidateAsync())
                .ReturnsAsync(new AuthValidationResult
                {
                    State = sessionState
                });

            await manager.EnsureAsync(force: true, ct: TestContext.Current.CancellationToken);

            manager.State.IsAuthenticated.Should().BeFalse();
            manager.State.Identity.Should().BeNull();
            manager.State.IsStale.Should().BeFalse();
            manager.NeedsValidation.Should().BeTrue();

            flows.Verify(
                x => x.ValidateAsync(),
                Times.Exactly(2));
        }
    }

    [Fact]
    public async Task EnsureAsync_Should_Allow_Retry_After_Validation_Exception()
    {
        var (manager, flows, _, _) = CreateManager();

        using (manager)
        {
            flows.SetupSequence(x => x.ValidateAsync())
                .ThrowsAsync(new HttpRequestException("Network failure"))
                .ReturnsAsync(new AuthValidationResult
                {
                    State = SessionState.Active,
                    Snapshot = CreateSnapshot()
                });

            var act = async () =>
                await manager.EnsureAsync(force: true);

            await act.Should()
                .ThrowAsync<HttpRequestException>()
                .WithMessage("Network failure");

            manager.State.IsAuthenticated.Should().BeFalse();

            await manager.EnsureAsync(force: true, ct: TestContext.Current.CancellationToken);

            manager.State.IsAuthenticated.Should().BeTrue();
            manager.State.IsStale.Should().BeFalse();

            flows.Verify(
                x => x.ValidateAsync(),
                Times.Exactly(2));
        }
    }

    [Fact]
    public async Task EnsureAsync_When_Network_Fails_Should_Preserve_Authenticated_State()
    {
        var (manager, flows, _, _) = CreateManager();

        using (manager)
        {
            SetupValidSnapshot(flows);

            await manager.EnsureAsync(ct: TestContext.Current.CancellationToken);

            var originalIdentity = manager.State.Identity;
            var originalValidatedAt = manager.State.LastValidatedAt;

            flows.Setup(x => x.ValidateAsync())
                .ThrowsAsync(
                    new HttpRequestException("Network unavailable"));

            var act = async () =>
                await manager.EnsureAsync(force: true);

            await act.Should().ThrowAsync<HttpRequestException>();

            manager.State.IsAuthenticated.Should().BeTrue();
            manager.State.Identity.Should().Be(originalIdentity);
            manager.State.LastValidatedAt.Should().Be(originalValidatedAt);
        }
    }

    [Fact]
    public async Task EnsureAsync_When_Active_Result_Has_No_Snapshot_Should_Mark_State_Stale()
    {
        var (manager, flows, _, _) = CreateManager();

        using (manager)
        {
            SetupValidSnapshot(flows);

            await manager.EnsureAsync(ct: TestContext.Current.CancellationToken);

            flows.Setup(x => x.ValidateAsync())
                .ReturnsAsync(new AuthValidationResult
                {
                    State = SessionState.Active,
                    Snapshot = null
                });

            await manager.EnsureAsync(force: true, ct: TestContext.Current.CancellationToken);

            manager.State.IsAuthenticated.Should().BeTrue();
            manager.State.IsStale.Should().BeTrue();
            manager.State.NeedsValidation.Should().BeTrue();
        }
    }

    [Fact]
    public async Task InitialValidation_NotFound_RecoversToken_AndRevalidates()
    {
        var flows = new Mock<IFlowClient>();

        flows.SetupSequence(x => x.ValidateAsync())
            .ReturnsAsync(new AuthValidationResult
            {
                State = SessionState.NotFound
            })
            .ReturnsAsync(new AuthValidationResult
            {
                State = SessionState.Active,
                Snapshot = CreateSnapshot()
            });

        var store = new InMemoryUAuthTokenStore();
        var expected = store.Capture();

        var now = DateTimeOffset.UtcNow;

        var clock = new Mock<IClock>();
        clock.SetupGet(x => x.UtcNow).Returns(now);

        var refresh = new Mock<IUAuthRefreshCoordinator>();

        refresh.Setup(x => x.RefreshIfCurrentAsync(
                UAuthRefreshTrigger.Recovery,
                expected,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(() =>
            {
                var rotated = store.TryRotate(
                    expected,
                    new AccessToken
                    {
                        Token = "recovered-jwt",
                        Format = TokenFormat.Jwt,
                        ExpiresAt = now.AddHours(1)
                    });

                rotated.Should().BeTrue();

                return new RefreshResult
                {
                    IsSuccess = true,
                    Status = 204,
                    Outcome = RefreshOutcome.Success
                };
            });

        var client = new Mock<IUAuthClient>();
        client.SetupGet(x => x.Flows).Returns(flows.Object);

        var transport = new Mock<IUAuthRequestClient>();

        transport.Setup(x => x.GetLoginTransportAsync(
                It.IsAny<string>(),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(new UAuthLoginTransportInfo
            {
                Supported = true,
                AccessTokenInHeader = true
            });

        var options = Options.Create(new UAuthClientOptions());

        var schedule = new UAuthRefreshSchedule(
            store,
            options,
            clock.Object);

        using var manager = new UAuthStateManager(
            client.Object,
            new UAuthClientEvents(),
            clock.Object,
            store,
            transport.Object,
            schedule,
            refresh.Object,
            options);

        await manager.EnsureAsync(
            ct: TestContext.Current.CancellationToken);

        manager.State.IsAuthenticated.Should().BeTrue();

        var current = store.Capture();

        current.Token!.Token.Should().Be("recovered-jwt");
        current.Epoch.Should().Be(expected.Epoch);
        current.Generation.Should().Be(expected.Generation + 1);

        schedule.IsAuthenticated(current).Should().BeTrue();

        refresh.Verify(x => x.RefreshIfCurrentAsync(
            UAuthRefreshTrigger.Recovery,
            expected,
            It.IsAny<CancellationToken>()),
            Times.Once);

        flows.Verify(
            x => x.ValidateAsync(),
            Times.Exactly(2));
    }

    [Fact]
    public async Task InitialValidation_WithExistingToken_DoesNotRecover()
    {
        var flows = new Mock<IFlowClient>();

        flows.Setup(x => x.ValidateAsync())
            .ReturnsAsync(new AuthValidationResult
            {
                State = SessionState.NotFound
            });

        var client = new Mock<IUAuthClient>();
        client.SetupGet(x => x.Flows).Returns(flows.Object);

        var now = DateTimeOffset.UtcNow;

        var store = new InMemoryUAuthTokenStore();

        store.Replace(new AccessToken
        {
            Token = "existing-jwt",
            Format = TokenFormat.Jwt,
            ExpiresAt = now.AddHours(1)
        });

        var expected = store.Capture();

        var transport = new Mock<IUAuthRequestClient>();

        transport.Setup(x => x.GetLoginTransportAsync(
                It.IsAny<string>(),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(new UAuthLoginTransportInfo
            {
                Supported = true,
                AccessTokenInHeader = true
            });

        var clock = new Mock<IClock>();
        clock.SetupGet(x => x.UtcNow).Returns(now);

        var refresh = new Mock<IUAuthRefreshCoordinator>();

        var options = Options.Create(new UAuthClientOptions());

        var schedule = new UAuthRefreshSchedule(
            store,
            options,
            clock.Object);

        using var manager = new UAuthStateManager(
            client.Object,
            new UAuthClientEvents(),
            clock.Object,
            store,
            transport.Object,
            schedule,
            refresh.Object,
            options);

        await manager.EnsureAsync(
            ct: TestContext.Current.CancellationToken);

        refresh.Verify(x => x.RefreshIfCurrentAsync(
            It.IsAny<UAuthRefreshTrigger>(),
            It.IsAny<UAuthTokenSnapshot>(),
            It.IsAny<CancellationToken>()),
            Times.Never);

        transport.Verify(x => x.GetLoginTransportAsync(
            It.IsAny<string>(),
            It.IsAny<CancellationToken>()),
            Times.Never);

        flows.Verify(
            x => x.ValidateAsync(),
            Times.Once);

        manager.State.IsAuthenticated.Should().BeFalse();

        var current = store.Capture();

        current.Token.Should().BeNull();
        current.Epoch.Should().Be(expected.Epoch + 1);
        current.Generation.Should().Be(expected.Generation + 1);

        schedule.IsAuthenticated(current).Should().BeFalse();
    }


    private static AuthStateSnapshot CreateSnapshot(string userKey = "user-1", string displayName = "Original Name")
    {
        return new AuthStateSnapshot
        {
            Identity = new AuthIdentitySnapshot
            {
                UserKey = UserKey.FromString(userKey),
                Tenant = TenantKey.Single,
                DisplayName = displayName
            },
            Claims = ClaimsSnapshot.Empty
        };
    }

    private static (UAuthStateManager Manager, Mock<IFlowClient> Flows, UAuthClientEvents Events, Mock<IClock> Clock) CreateManager()
    {
        var flows = new Mock<IFlowClient>();

        var client = new Mock<IUAuthClient>();
        client.SetupGet(x => x.Flows).Returns(flows.Object);

        var events = new UAuthClientEvents();

        var clock = new Mock<IClock>();
        clock.SetupGet(x => x.UtcNow)
            .Returns(new DateTimeOffset(2026, 10, 26, 12, 0, 0, TimeSpan.Zero));

        return (NewManager(client.Object, events, clock.Object), flows, events, clock);
    }

    private static UAuthStateManager NewManager(IUAuthClient client, IUAuthClientEvents events, IClock clock)
    {
        var requestClient = new Mock<IUAuthRequestClient>();

        requestClient
            .Setup(x => x.GetLoginTransportAsync(
                It.IsAny<string>(),
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(new UAuthLoginTransportInfo
            {
                Supported = true,
                NavigationSupported = true,
                AccessTokenInHeader = false
            });

        var store = new InMemoryUAuthTokenStore();

        var options = Options.Create(new UAuthClientOptions());
        var schedule = new UAuthRefreshSchedule(store, options, clock);

        var refresh = new Mock<IUAuthRefreshCoordinator>();

        return new UAuthStateManager(
            client,
            events,
            clock,
            store,
            requestClient.Object,
            schedule,
            refresh.Object,
            options);
    }

    private static void SetupValidSnapshot(Mock<IFlowClient> flows, AuthStateSnapshot? snapshot = null)
    {
        flows.Setup(x => x.ValidateAsync())
            .ReturnsAsync(new AuthValidationResult
            {
                State = SessionState.Active,
                Snapshot = snapshot ?? CreateSnapshot()
            });
    }
}
