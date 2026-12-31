using AwesomeAssertions;
using CodeBeam.UltimateAuth.Core;
using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Events;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.Server.Abstractions;
using CodeBeam.UltimateAuth.Server.Auth;
using CodeBeam.UltimateAuth.Server.Flows;
using CodeBeam.UltimateAuth.Server.Infrastructure;
using CodeBeam.UltimateAuth.Server.Services;
using CodeBeam.UltimateAuth.Tests.Unit.Helpers;
using CodeBeam.UltimateAuth.Users;
using CodeBeam.UltimateAuth.Users.Contracts;
using Moq;
using System.Text.Json;

namespace CodeBeam.UltimateAuth.Tests.Unit.Server;

public sealed class RefreshTokenRotationServiceTests
{
    private static readonly DateTimeOffset Now = new(2026, 11, 18, 12, 0, 0, TimeSpan.Zero);
    private static readonly DateTimeOffset AuthenticatedAt = Now.AddHours(-3);

    [Theory]
    [InlineData(UAuthMode.Hybrid)]
    [InlineData(UAuthMode.SemiHybrid)]
    [InlineData(UAuthMode.PureJwt)]
    public async Task RotateAsync_ValidToken_RotatesAndPreservesLineage(UAuthMode mode)
    {
        var test = new Fixture(mode);
        var original = test.CreateToken();
        test.Validate(original);
        test.IssueSuccessfully();
        test.ConsumeSuccessfully();

        var result = await test.RotateAsync(original.SessionId);

        result.Result.IsSuccess.Should().BeTrue();
        result.Result.ReauthRequired.Should().BeFalse();
        result.Result.AccessToken.Should().BeSameAs(test.AccessToken);
        result.Result.RefreshToken.Should().NotBeNull();
        result.Result.RefreshToken!.Token.Should().Be(test.RefreshIssuance.Token);
        result.Result.RefreshToken.ExpiresAt.Should().Be(test.RefreshIssuance.ExpiresAt);
        result.Tenant.Should().Be(original.Tenant);
        result.UserKey.Should().Be(original.UserKey);
        result.SessionId.Should().Be(original.SessionId);
        result.SessionChainId.Should().Be(original.SessionChainId);

        test.Store.Verify(x => x.TryConsumeAsync(
            original.TokenHash, Now, test.RefreshIssuance.TokenHash,
            It.IsAny<CancellationToken>()), Times.Once);

        test.Store.Verify(x => x.StoreAsync(
            It.Is<RefreshToken>(replacement =>
                replacement.TokenHash == test.RefreshIssuance.TokenHash &&
                replacement.Tenant == original.Tenant &&
                replacement.UserKey == original.UserKey &&
                replacement.SessionId == original.SessionId &&
                replacement.SessionChainId == original.SessionChainId &&
                replacement.RefreshChainId == original.RefreshChainId &&
                replacement.DeviceId == original.DeviceId &&
                replacement.AuthenticatedAt == AuthenticatedAt &&
                replacement.CreatedAt == Now &&
                replacement.ExpiresAt == test.RefreshIssuance.ExpiresAt),
            It.IsAny<CancellationToken>()), Times.Once);

        test.Issuer.Verify(x => x.IssueRefreshTokenAsync(
            It.IsAny<AuthFlowContext>(),
            It.Is<TokenIssuanceContext>(c =>
                c.RefreshChainId == original.RefreshChainId &&
                c.SessionId == original.SessionId &&
                c.SessionChainId == original.SessionChainId &&
                c.DeviceId == original.DeviceId &&
                c.AuthenticatedAt == AuthenticatedAt),
            RefreshTokenPersistence.DoNotPersist,
            It.IsAny<CancellationToken>()), Times.Once);

        test.Issuer.Verify(x => x.IssueAccessTokenAsync(
            It.IsAny<AuthFlowContext>(),
            It.Is<TokenIssuanceContext>(c =>
                c.UserKey == original.UserKey &&
                c.RefreshChainId == original.RefreshChainId &&
                c.SessionId == original.SessionId &&
                c.SessionChainId == original.SessionChainId &&
                c.DeviceId == original.DeviceId &&
                c.AuthenticatedAt == AuthenticatedAt),
            It.IsAny<CancellationToken>()), Times.Once);

        test.SessionTouch.Verify(x => x.RefreshAsync(
            It.Is<SessionValidationResult>(v =>
                v.SessionId == original.SessionId &&
                v.ChainId == original.SessionChainId),
            It.Is<SessionTouchPolicy>(p =>
                p.Lifetime == test.Flow.Options.Token.SessionIdLifetime &&
                p.SlidingExpiration == test.Flow.Options.Session.SlidingExpiration &&
                p.IdleTimeout == test.Flow.Options.Session.IdleTimeout &&
                p.TouchInterval == test.Flow.Options.Session.TouchInterval),
            SessionTouchMode.IfNeeded,
            Now,
            It.IsAny<CancellationToken>()),
            mode is UAuthMode.Hybrid or UAuthMode.SemiHybrid
                ? Times.Once()
                : Times.Never());

        test.SessionTouch.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task RotateAsync_PureJwt_UsesUpdatedProfileAndOriginalAuthenticatedAt()
    {
        var test = new Fixture(UAuthMode.PureJwt);
        var original = test.CreateToken();
        test.Validate(original);
        test.IssueSuccessfully();
        test.ConsumeSuccessfully();
        test.SetProfile("updated-admin", "Updated Administrator", "Europe/Istanbul");

        TokenIssuanceContext? refreshContext = null;
        TokenIssuanceContext? accessContext = null;
        test.Issuer.Setup(x => x.IssueRefreshTokenAsync(
                It.IsAny<AuthFlowContext>(), It.IsAny<TokenIssuanceContext>(),
                RefreshTokenPersistence.DoNotPersist, It.IsAny<CancellationToken>()))
            .Callback<AuthFlowContext, TokenIssuanceContext, RefreshTokenPersistence, CancellationToken>(
                (_, context, _, _) => refreshContext = context)
            .ReturnsAsync(test.RefreshIssuance);
        test.Issuer.Setup(x => x.IssueAccessTokenAsync(
                It.IsAny<AuthFlowContext>(), It.IsAny<TokenIssuanceContext>(),
                It.IsAny<CancellationToken>()))
            .Callback<AuthFlowContext, TokenIssuanceContext, CancellationToken>(
                (_, context, _) => accessContext = context)
            .ReturnsAsync(test.AccessToken);

        var result = await test.RotateAsync();

        result.Result.IsSuccess.Should().BeTrue();
        accessContext.Should().NotBeNull();
        refreshContext.Should().NotBeNull();
        accessContext.Should().BeSameAs(refreshContext);
        accessContext!.PrimaryUserName.Should().Be("updated-admin");
        accessContext.DisplayName.Should().Be("Updated Administrator");
        accessContext.TimeZone.Should().Be("Europe/Istanbul");
        accessContext.AuthenticatedAt.Should().Be(AuthenticatedAt);
        accessContext.SessionId.Should().BeNull();
        accessContext.SessionChainId.Should().BeNull();
        accessContext.DeviceId.Should().Be(original.DeviceId);

        test.Identifiers.Verify(x => x.GetAsync(test.Tenant, test.User,
            It.IsAny<CancellationToken>()), Times.Once);
        test.Profiles.Verify(x => x.GetAsync(test.Tenant, test.User,
            ProfileKey.Default, It.IsAny<CancellationToken>()), Times.Once);
    }

    [Fact]
    public async Task RotateAsync_PureJwt_SecondRotationPreservesOriginalAuthenticatedAt()
    {
        var test = new Fixture(UAuthMode.PureJwt);
        var original = test.CreateToken();
        test.Validate(original);
        test.IssueSuccessfully();
        test.ConsumeSuccessfully();

        var replacements = new List<RefreshToken>();
        test.Store.Setup(x => x.StoreAsync(It.IsAny<RefreshToken>(), It.IsAny<CancellationToken>()))
            .Callback<RefreshToken, CancellationToken>((token, _) => replacements.Add(token))
            .Returns(Task.CompletedTask);

        (await test.RotateAsync()).Result.IsSuccess.Should().BeTrue();
        replacements.Should().HaveCount(1);
        var firstReplacement = replacements[0];
        firstReplacement.AuthenticatedAt.Should().Be(AuthenticatedAt);

        test.Validate(firstReplacement);
        test.IssueSuccessfully("third-raw-token", "third-hash");
        (await test.RotateAsync()).Result.IsSuccess.Should().BeTrue();

        replacements.Should().HaveCount(2);
        var secondReplacement = replacements[1];
        secondReplacement.AuthenticatedAt.Should().Be(AuthenticatedAt);
        secondReplacement.RefreshChainId.Should().Be(original.RefreshChainId);
        secondReplacement.DeviceId.Should().Be(original.DeviceId);
        secondReplacement.SessionId.Should().BeNull();
        secondReplacement.SessionChainId.Should().BeNull();
        secondReplacement.TokenHash.Should().Be("third-hash");
    }

    [Theory]
    [InlineData(UAuthMode.Hybrid)]
    [InlineData(UAuthMode.PureJwt)]
    public async Task RotateAsync_InvalidOrNotFound_ReturnsFailedWithoutMutation(UAuthMode mode)
    {
        foreach (var validation in new[]
        {
            RefreshTokenValidationResult.Invalid(),
            RefreshTokenValidationResult.NotFound()
        })
        {
            var test = new Fixture(mode);
            test.SetValidation(validation);

            var result = await test.RotateAsync();

            AssertFailed(result);
            test.StoreFactory.Verify(x => x.Create(It.IsAny<TenantKey>()), Times.Never);
            test.Issuer.VerifyNoOtherCalls();
            test.Claims.VerifyNoOtherCalls();
            test.Identifiers.VerifyNoOtherCalls();
            test.Profiles.VerifyNoOtherCalls();
        }
    }

    [Theory]
    [InlineData(UAuthMode.Hybrid)]
    [InlineData(UAuthMode.PureJwt)]
    public async Task RotateAsync_ExpiredToken_ReturnsFailedWithoutMutation(UAuthMode mode)
    {
        var test = new Fixture(mode);
        var expired = test.CreateToken() with { ExpiresAt = Now.AddSeconds(-1) };
        test.SetValidation(RefreshTokenValidationResult.Expired(expired));

        var outcome = await test.RotateWithOutcomeAsync(expired.SessionId);
        AssertFailed(outcome.Execution);
        Assert.Equal(RefreshRotationDisposition.Expired, outcome.Disposition);
        Assert.Null(outcome.Reuse);
        test.StoreFactory.Verify(x => x.Create(It.IsAny<TenantKey>()), Times.Never);
        test.Issuer.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(UAuthMode.Hybrid)]
    [InlineData(UAuthMode.SemiHybrid)]
    [InlineData(UAuthMode.PureJwt)]
    public async Task RotateAsync_ConsumedOutsideConcurrencyWindow_RevokesExpectedChain(UAuthMode mode)
    {
        var test = new Fixture(mode);
        var consumed = test.CreateToken().Revoke(Now.AddMinutes(-5), "replacement-hash");
        test.SetValidation(RefreshTokenValidationResult.Consumed(consumed));
        test.Flow.Options.Token.RefreshTokenConcurrentRequestWindow = TimeSpan.FromSeconds(30);

        var outcome = await test.RotateWithOutcomeAsync(consumed.SessionId);
        AssertFailed(outcome.Execution);
        Assert.Equal(RefreshRotationDisposition.ReuseDetected, outcome.Disposition);
        Assert.NotNull(outcome.Reuse);
        Assert.Equal(consumed.Tenant, outcome.Reuse.Tenant);
        Assert.Equal(consumed.UserKey, outcome.Reuse.SubjectUserKey);
        Assert.Equal(mode, outcome.Reuse.Mode);
        Assert.Equal(mode == UAuthMode.PureJwt ? RefreshReplayMitigation.RefreshFamilyCommandCompleted
            : RefreshReplayMitigation.SessionLineageCommandCompleted, outcome.Reuse.Mitigation);

        if (mode == UAuthMode.PureJwt)
        {
            test.Store.Verify(x => x.RevokeByRefreshChainAsync(
                consumed.RefreshChainId, Now, It.IsAny<CancellationToken>()), Times.Once);
            test.Store.Verify(x => x.RevokeBySessionChainAsync(
                It.IsAny<SessionChainId>(), It.IsAny<DateTimeOffset>(),
                It.IsAny<CancellationToken>()), Times.Never);
        }
        else
        {
            test.Store.Verify(x => x.RevokeBySessionChainAsync(
                consumed.SessionChainId!.Value, Now, It.IsAny<CancellationToken>()), Times.Once);
            test.Store.Verify(x => x.RevokeByRefreshChainAsync(
                It.IsAny<RefreshChainId>(), It.IsAny<DateTimeOffset>(),
                It.IsAny<CancellationToken>()), Times.Never);
        }

        test.Issuer.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task RotateAsync_SessionWithoutChain_ReplayRevokesSession()
    {
        var test = new Fixture(UAuthMode.Hybrid);
        var consumed = (test.CreateToken() with { SessionChainId = null })
            .Revoke(Now.AddMinutes(-5), "replacement-hash");
        test.SetValidation(RefreshTokenValidationResult.Consumed(consumed));
        test.Flow.Options.Token.RefreshTokenConcurrentRequestWindow = TimeSpan.FromSeconds(30);

        var outcome = await test.RotateWithOutcomeAsync(consumed.SessionId);
        AssertFailed(outcome.Execution);
        Assert.Equal(RefreshReplayMitigation.SessionCommandCompleted, outcome.Reuse?.Mitigation);

        test.Store.Verify(x => x.RevokeBySessionAsync(
            consumed.SessionId!.Value, Now, It.IsAny<CancellationToken>()), Times.Once);
        test.Store.Verify(x => x.RevokeBySessionChainAsync(
            It.IsAny<SessionChainId>(), It.IsAny<DateTimeOffset>(),
            It.IsAny<CancellationToken>()), Times.Never);
    }

    [Theory]
    [InlineData(UAuthMode.Hybrid)]
    [InlineData(UAuthMode.PureJwt)]
    public async Task RotateAsync_ConsumedWithinConcurrencyWindow_FailsWithoutRevocation(UAuthMode mode)
    {
        var test = new Fixture(mode);
        var consumed = test.CreateToken().Revoke(Now.AddSeconds(-1), "replacement-hash");
        test.SetValidation(RefreshTokenValidationResult.Consumed(consumed));
        test.Flow.Options.Token.RefreshTokenConcurrentRequestWindow = TimeSpan.FromSeconds(30);

        AssertFailed(await test.RotateAsync(consumed.SessionId));

        test.StoreFactory.Verify(x => x.Create(It.IsAny<TenantKey>()), Times.Never);
        test.Issuer.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(30, 30, true)]
    [InlineData(31, 30, false)]
    [InlineData(0, 0, true)]
    [InlineData(1, 0, false)]
    [InlineData(-1, 30, false)]
    [InlineData(null, 30, false)]
    public async Task Consumed_grace_classification_preserves_the_existing_time_boundary(
        int? consumedSecondsAgo, int windowSeconds, bool withinWindow)
    {
        var test = new Fixture(UAuthMode.PureJwt);
        var consumed = test.CreateToken().Revoke(Now, "replacement-hash");
        var validation = RefreshTokenValidationResult.Consumed(consumed) with
        {
            ConsumedAt = consumedSecondsAgo is int seconds ? Now.AddSeconds(-seconds) : null
        };
        test.SetValidation(validation);
        test.Flow.Options.Token.RefreshTokenConcurrentRequestWindow = TimeSpan.FromSeconds(windowSeconds);

        var outcome = await test.RotateWithOutcomeAsync();

        AssertFailed(outcome.Execution);
        Assert.Equal(withinWindow ? RefreshRotationDisposition.WithinConcurrencyWindow
            : RefreshRotationDisposition.ReuseDetected, outcome.Disposition);
        if (withinWindow)
            Assert.Null(outcome.Reuse);
        else
            Assert.Equal(RefreshReplayMitigation.RefreshFamilyCommandCompleted, outcome.Reuse?.Mitigation);
    }

    [Theory]
    [InlineData(UAuthMode.Hybrid, "lineage", RefreshTokenReplayMitigation.SessionLineageCommandCompleted)]
    [InlineData(UAuthMode.SemiHybrid, "lineage", RefreshTokenReplayMitigation.SessionLineageCommandCompleted)]
    [InlineData(UAuthMode.PureJwt, "family", RefreshTokenReplayMitigation.RefreshFamilyCommandCompleted)]
    [InlineData(UAuthMode.Hybrid, "session", RefreshTokenReplayMitigation.SessionCommandCompleted)]
    [InlineData(UAuthMode.PureJwt, "none", RefreshTokenReplayMitigation.NoTarget)]
    public async Task Reuse_publishes_once_after_store_attempts_return(
        UAuthMode mode, string target, RefreshTokenReplayMitigation expectedMitigation)
    {
        var test = new Fixture(mode);
        var consumed = test.CreateToken().Revoke(Now.AddMinutes(-5), "replacement-hash");
        var validation = RefreshTokenValidationResult.Consumed(consumed);
        if (target == "session")
            validation = validation with { SessionChainId = null };
        else if (target == "none")
            validation = validation with { RefreshChainId = null, UserKey = null };

        test.SetValidation(validation);
        var observed = new List<RefreshTokenReuseDetectedContext>();
        test.Events.On<RefreshTokenReuseDetectedContext>(context =>
        {
            observed.Add(context);
            return Task.CompletedTask;
        });
        var attempts = 0;
        var returned = false;
        test.Store.Setup(store => store.ExecuteAsync(
                It.IsAny<Func<CancellationToken, Task>>(), It.IsAny<CancellationToken>()))
            .Returns(async (Func<CancellationToken, Task> action, CancellationToken ct) =>
            {
                await action(ct);
                attempts++;
                Assert.Empty(observed);
                await action(ct);
                attempts++;
                Assert.Empty(observed);
                returned = true;
            });
        var occurrenceTime = Now.AddSeconds(3);
        test.EventClock.SetupGet(clock => clock.UtcNow).Returns(() =>
        {
            Assert.True(returned);
            return occurrenceTime;
        });

        AssertFailed(await test.RotateAsync(consumed.SessionId));

        Assert.Equal(2, attempts);
        var publication = Assert.Single(observed);
        Assert.Equal(validation.Tenant, publication.Tenant);
        Assert.Equal(validation.UserKey, publication.SubjectUserKey);
        Assert.Equal(mode, publication.EffectiveMode);
        Assert.Equal(expectedMitigation, publication.Mitigation);
        Assert.Equal(occurrenceTime, publication.Metadata.OccurredAt);
        Assert.NotEqual(Guid.Empty, publication.Metadata.EventId);
        test.EventClock.VerifyGet(clock => clock.UtcNow, Times.Once);
    }

    [Fact]
    public async Task Reuse_without_subscribers_still_runs_mitigation_and_skips_the_occurrence_clock()
    {
        var test = new Fixture(UAuthMode.PureJwt);
        var consumed = test.CreateToken().Revoke(Now.AddMinutes(-5), "replacement-hash");
        test.SetValidation(RefreshTokenValidationResult.Consumed(consumed));

        AssertFailed(await test.RotateAsync());

        test.Store.Verify(store => store.RevokeByRefreshChainAsync(
            consumed.RefreshChainId, Now, It.IsAny<CancellationToken>()), Times.Once);
        test.EventClock.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData("unknown")]
    [InlineData("expired")]
    [InlineData("invalid")]
    [InlineData("within-window")]
    [InlineData("consumption-rejected")]
    [InlineData("identity")]
    [InlineData("owner-fence")]
    [InlineData("lineage-fence")]
    [InlineData("rotated")]
    [InlineData("unsupported")]
    public async Task Nonqualifying_rotations_do_not_read_the_event_clock(string scenario)
    {
        var mode = scenario switch
        {
            "unsupported" => UAuthMode.PureOpaque,
            "lineage-fence" => UAuthMode.Hybrid,
            _ => UAuthMode.PureJwt
        };
        var test = new Fixture(mode);
        test.Events.On<RefreshTokenReuseDetectedContext>(_ => Task.CompletedTask);
        var token = test.CreateToken();
        RefreshIdentityBinding? expectedIdentity = null;
        switch (scenario)
        {
            case "unknown":
                test.SetValidation(RefreshTokenValidationResult.NotFound());
                break;
            case "expired":
                test.SetValidation(RefreshTokenValidationResult.Expired(token));
                break;
            case "invalid":
                test.SetValidation(RefreshTokenValidationResult.Invalid());
                break;
            case "within-window":
                test.SetValidation(RefreshTokenValidationResult.Consumed(token.Revoke(Now, "replacement-hash")));
                break;
            case "identity":
                test.SetValidation(RefreshTokenValidationResult.Consumed(
                    token.Revoke(Now.AddMinutes(-5), "replacement-hash")));
                expectedIdentity = CreateIdentityBinding(token) with { UserKey = UserKey.New() };
                break;
            case "owner-fence":
                test.Validate(token);
                test.IssueSuccessfully();
                test.SetAuthenticationFence(false);
                break;
            case "lineage-fence":
                test.Validate(token);
                test.IssueSuccessfully();
                test.SessionStore.Setup(store => store.TryAcquireLineageFenceAsync(
                    It.IsAny<UserKey>(), It.IsAny<AuthSessionId>(), It.IsAny<SessionChainId>(),
                    It.IsAny<DateTimeOffset>(), It.IsAny<CancellationToken>())).ReturnsAsync(false);
                break;
            case "consumption-rejected":
            case "rotated":
                test.Validate(token);
                test.IssueSuccessfully();
                if (scenario == "rotated")
                    test.ConsumeSuccessfully();
                break;
        }

        Assert.Equal(scenario == "rotated", (await test.RotateAsync(token.SessionId, expectedIdentity)).Result.IsSuccess);
        test.EventClock.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task Missing_same_tenant_observation_suppresses_publication_without_changing_the_result()
    {
        var test = new Fixture(UAuthMode.PureJwt);
        var consumed = test.CreateToken().Revoke(Now.AddMinutes(-5), "replacement-hash");
        var untrustedTenant = TenantKey.FromExternal("other-test-tenant");
        test.SetValidation(RefreshTokenValidationResult.Consumed(consumed) with
        {
            Tenant = untrustedTenant,
            RefreshChainId = null
        });
        test.StoreFactory.Setup(factory => factory.Create(untrustedTenant)).Returns(test.Store.Object);
        test.Events.On<RefreshTokenReuseDetectedContext>(_ => Task.CompletedTask);

        AssertFailed(await test.RotateAsync());

        test.EventClock.VerifyNoOtherCalls();
        test.Store.Verify(store => store.ExecuteAsync(
            It.IsAny<Func<CancellationToken, Task>>(), It.IsAny<CancellationToken>()), Times.Once);
    }

    [Fact]
    public async Task Separate_qualifying_operations_receive_distinct_occurrence_ids()
    {
        var test = new Fixture(UAuthMode.PureJwt);
        test.SetValidation(RefreshTokenValidationResult.Consumed(
            test.CreateToken().Revoke(Now.AddMinutes(-5), "replacement-hash")));
        test.EventClock.SetupGet(clock => clock.UtcNow).Returns(Now);
        var ids = new List<Guid>();
        test.Events.On<RefreshTokenReuseDetectedContext>(context =>
        {
            ids.Add(context.Metadata.EventId);
            return Task.CompletedTask;
        });

        AssertFailed(await test.RotateAsync());
        AssertFailed(await test.RotateAsync());

        Assert.Equal(2, ids.Count);
        Assert.NotEqual(ids[0], ids[1]);
    }

    [Fact]
    public async Task Reuse_with_no_mitigation_target_returns_detection_without_command_completion()
    {
        var test = new Fixture(UAuthMode.PureJwt);
        var consumed = test.CreateToken().Revoke(Now.AddMinutes(-5), "replacement-hash");
        test.SetValidation(RefreshTokenValidationResult.Consumed(consumed) with { RefreshChainId = null });

        var outcome = await test.RotateWithOutcomeAsync();

        AssertFailed(outcome.Execution);
        Assert.Equal(RefreshRotationDisposition.ReuseDetected, outcome.Disposition);
        Assert.Equal(RefreshReplayMitigation.NoTarget, outcome.Reuse?.Mitigation);
        test.Store.Verify(x => x.RevokeByRefreshChainAsync(
            It.IsAny<RefreshChainId>(), It.IsAny<DateTimeOffset>(), It.IsAny<CancellationToken>()), Times.Never);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Failed_or_canceled_mitigation_propagates_without_a_completion_outcome(bool canceled)
    {
        var test = new Fixture(UAuthMode.PureJwt);
        var consumed = test.CreateToken().Revoke(Now.AddMinutes(-5), "replacement-hash");
        test.SetValidation(RefreshTokenValidationResult.Consumed(consumed));
        Exception failure = canceled ? new OperationCanceledException() : new InvalidOperationException();
        test.Store.Setup(x => x.RevokeByRefreshChainAsync(
            consumed.RefreshChainId, Now, It.IsAny<CancellationToken>())).ThrowsAsync(failure);

        test.Events.On<RefreshTokenReuseDetectedContext>(_ => Task.CompletedTask);

        Assert.Same(failure, await Record.ExceptionAsync(() => test.RotateAsync()));
        test.EventClock.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task Retried_rotation_returns_only_the_final_attempt_disposition()
    {
        var test = new Fixture(UAuthMode.PureJwt);
        var original = test.CreateToken();
        test.Validate(original);
        test.IssueSuccessfully();
        test.Store.SetupSequence(x => x.TryConsumeAsync(
            original.TokenHash, Now, test.RefreshIssuance.TokenHash, It.IsAny<CancellationToken>()))
            .ReturnsAsync(true)
            .ReturnsAsync(false);
        test.AtomicExecutor.Setup(executor => executor.ExecuteAsync(
            It.IsAny<Func<CancellationToken, Task<RefreshRotationDisposition>>>(), It.IsAny<CancellationToken>()))
            .Returns(async (Func<CancellationToken, Task<RefreshRotationDisposition>> attempt, CancellationToken ct) =>
            {
                Assert.Equal(RefreshRotationDisposition.Rotated, await attempt(ct));
                return await attempt(ct);
            });

        var outcome = await test.RotateWithOutcomeAsync();

        AssertFailed(outcome.Execution);
        Assert.Equal(RefreshRotationDisposition.ConsumptionRejected, outcome.Disposition);
        Assert.Null(outcome.Reuse);
    }

    [Fact]
    public async Task RotateAsync_ConsumedWithoutReplacementHash_DoesNotUseConcurrencyGrace()
    {
        var test = new Fixture(UAuthMode.PureJwt);
        var consumed = test.CreateToken().Revoke(Now.AddSeconds(-1));
        test.SetValidation(RefreshTokenValidationResult.Consumed(consumed));
        test.Flow.Options.Token.RefreshTokenConcurrentRequestWindow = TimeSpan.FromSeconds(30);

        AssertFailed(await test.RotateAsync());

        test.Store.Verify(x => x.RevokeByRefreshChainAsync(
            consumed.RefreshChainId, Now, It.IsAny<CancellationToken>()), Times.Once);
    }

    [Theory]
    [InlineData(UAuthMode.Hybrid)]
    [InlineData(UAuthMode.SemiHybrid)]
    public async Task RotateAsync_SessionBasedModeRejectsSessionFreeToken(UAuthMode mode)
    {
        var test = new Fixture(mode);
        test.Validate(test.CreateToken(sessionFree: true));

        AssertFailed(await test.RotateAsync());
        test.StoreFactory.Verify(x => x.Create(It.IsAny<TenantKey>()), Times.Never);
        test.Issuer.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task RotateAsync_PureJwtRejectsSessionBoundToken()
    {
        var test = new Fixture(UAuthMode.PureJwt);
        test.Validate(test.CreateToken(sessionFree: false));

        AssertFailed(await test.RotateAsync());
        test.StoreFactory.Verify(x => x.Create(It.IsAny<TenantKey>()), Times.Never);
        test.Issuer.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task RotateAsync_PureJwtRejectsTokenWithoutDeviceId()
    {
        var test = new Fixture(UAuthMode.PureJwt);
        test.Validate(test.CreateToken() with { DeviceId = null });

        AssertFailed(await test.RotateAsync());
        test.StoreFactory.Verify(x => x.Create(It.IsAny<TenantKey>()), Times.Never);
        test.Issuer.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task RotateAsync_EmptyRefreshChainId_FailsBeforeIssuance()
    {
        var test = new Fixture(UAuthMode.PureJwt);
        test.Validate(test.CreateToken() with { RefreshChainId = default });

        AssertFailed(await test.RotateAsync());
        test.StoreFactory.Verify(x => x.Create(It.IsAny<TenantKey>()), Times.Never);
        test.Issuer.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(UAuthMode.Hybrid)]
    [InlineData(UAuthMode.PureJwt)]
    public async Task RotateAsync_RefreshIssuanceReturnsNull_DoesNotConsumeOldToken(UAuthMode mode)
    {
        var test = new Fixture(mode);
        var original = test.CreateToken();
        test.Validate(original);
        test.Issuer.Setup(x => x.IssueRefreshTokenAsync(
                It.IsAny<AuthFlowContext>(), It.IsAny<TokenIssuanceContext>(),
                RefreshTokenPersistence.DoNotPersist, It.IsAny<CancellationToken>()))
            .ReturnsAsync((RefreshTokenIssuanceResult?)null);

        AssertFailed(await test.RotateAsync(original.SessionId));
        test.AssertNoMutation();
        test.Issuer.Verify(x => x.IssueAccessTokenAsync(
            It.IsAny<AuthFlowContext>(), It.IsAny<TokenIssuanceContext>(),
            It.IsAny<CancellationToken>()), Times.Never);
    }

    [Theory]
    [InlineData(UAuthMode.Hybrid)]
    [InlineData(UAuthMode.PureJwt)]
    public async Task RotateAsync_AccessIssuanceThrows_DoesNotConsumeOldToken(UAuthMode mode)
    {
        var test = new Fixture(mode);
        var original = test.CreateToken();
        test.Validate(original);
        test.IssueSuccessfully();
        test.Issuer.Setup(x => x.IssueAccessTokenAsync(
                It.IsAny<AuthFlowContext>(), It.IsAny<TokenIssuanceContext>(),
                It.IsAny<CancellationToken>()))
            .ThrowsAsync(new InvalidOperationException("AT issuance failed"));

        var act = () => test.RotateAsync(original.SessionId);
        await act.Should().ThrowAsync<InvalidOperationException>()
            .WithMessage("AT issuance failed");
        test.SessionTouch.VerifyNoOtherCalls();
        test.AssertNoMutation();
    }

    [Fact]
    public async Task RotateAsync_Hybrid_WhenTouchFails_DoesNotConsumeOrReplaceRefreshToken()
    {
        var test = new Fixture(UAuthMode.Hybrid);
        var original = test.CreateToken();

        test.Validate(original);
        test.IssueSuccessfully();
        test.ConsumeSuccessfully();

        test.SessionTouch
            .Setup(x => x.RefreshAsync(
                It.Is<SessionValidationResult>(v =>
                    v.IsValid &&
                    v.SessionId == original.SessionId &&
                    v.ChainId == original.SessionChainId),
                It.IsAny<SessionTouchPolicy>(),
                SessionTouchMode.IfNeeded,
                Now,
                It.IsAny<CancellationToken>()))
            .ReturnsAsync(SessionRefreshResult.Failed());

        var result = await test.RotateAsync(original.SessionId);

        AssertFailed(result);

        test.SessionTouch.Verify(x => x.RefreshAsync(
            It.IsAny<SessionValidationResult>(),
            It.IsAny<SessionTouchPolicy>(),
            SessionTouchMode.IfNeeded,
            Now,
            It.IsAny<CancellationToken>()),
            Times.Once);

        test.AssertNoMutation();
    }

    [Theory]
    [InlineData(UAuthMode.Hybrid)]
    [InlineData(UAuthMode.PureJwt)]
    public async Task RotateAsync_ConsumeLosesRace_DoesNotStoreReplacement(UAuthMode mode)
    {
        var test = new Fixture(mode);
        var original = test.CreateToken();
        test.Validate(original);
        test.IssueSuccessfully();
        // Unconfigured TryConsumeAsync returns false.

        var outcome = await test.RotateWithOutcomeAsync(original.SessionId);
        AssertFailed(outcome.Execution);
        Assert.Equal(RefreshRotationDisposition.ConsumptionRejected, outcome.Disposition);
        Assert.Null(outcome.Reuse);

        test.Store.Verify(x => x.TryConsumeAsync(
            original.TokenHash, Now, test.RefreshIssuance.TokenHash,
            It.IsAny<CancellationToken>()), Times.Once);
        test.Store.Verify(x => x.StoreAsync(
            It.IsAny<RefreshToken>(), It.IsAny<CancellationToken>()), Times.Never);
        test.Issuer.Verify(x => x.IssueAccessTokenAsync(
            It.IsAny<AuthFlowContext>(), It.IsAny<TokenIssuanceContext>(),
            It.IsAny<CancellationToken>()), Times.Once);
    }

    [Fact]
    public async Task RotateAsync_StoreReplacementThrows_PropagatesFailure()
    {
        var test = new Fixture(UAuthMode.PureJwt);
        test.Validate(test.CreateToken());
        test.IssueSuccessfully();
        test.ConsumeSuccessfully();
        test.Store.Setup(x => x.StoreAsync(It.IsAny<RefreshToken>(), It.IsAny<CancellationToken>()))
            .ThrowsAsync(new InvalidOperationException("storage failed"));

        var act = () => test.RotateAsync();
        await act.Should().ThrowAsync<InvalidOperationException>()
            .WithMessage("storage failed");

        test.Store.Verify(x => x.TryConsumeAsync(
            It.IsAny<string>(), It.IsAny<DateTimeOffset>(),
            It.IsAny<string>(), It.IsAny<CancellationToken>()), Times.Once);
        // An EF Core integration test must separately prove transaction rollback.
    }

    [Fact]
    public async Task RotateAsync_MultiTenant_UsesValidatedTenantForIssuance()
    {
        var tenant = TenantKey.FromExternal("tenant-a");
        var test = new Fixture(UAuthMode.PureJwt, tenant, multiTenant: true);
        test.Validate(test.CreateToken());
        test.IssueSuccessfully();
        test.ConsumeSuccessfully();

        TokenIssuanceContext? captured = null;
        test.Issuer.Setup(x => x.IssueAccessTokenAsync(
                It.IsAny<AuthFlowContext>(), It.IsAny<TokenIssuanceContext>(),
                It.IsAny<CancellationToken>()))
            .Callback<AuthFlowContext, TokenIssuanceContext, CancellationToken>(
                (_, context, _) => captured = context)
            .ReturnsAsync(test.AccessToken);

        (await test.RotateAsync()).Result.IsSuccess.Should().BeTrue();
        captured.Should().NotBeNull();
        captured!.Tenant.Should().Be(tenant);
        test.StoreFactory.Verify(x => x.Create(tenant), Times.Once);
    }

    [Fact]
    public async Task RotateAsync_SingleTenant_UsesSingleTenantForIssuance()
    {
        var test = new Fixture(UAuthMode.PureJwt);
        test.Validate(test.CreateToken());
        test.IssueSuccessfully();
        test.ConsumeSuccessfully();

        TokenIssuanceContext? captured = null;
        test.Issuer.Setup(x => x.IssueAccessTokenAsync(
                It.IsAny<AuthFlowContext>(), It.IsAny<TokenIssuanceContext>(),
                It.IsAny<CancellationToken>()))
            .Callback<AuthFlowContext, TokenIssuanceContext, CancellationToken>(
                (_, context, _) => captured = context)
            .ReturnsAsync(test.AccessToken);

        (await test.RotateAsync()).Result.IsSuccess.Should().BeTrue();
        captured.Should().NotBeNull();
        captured!.Tenant.Should().Be(TenantKey.Single);
    }

    [Fact]
    public async Task RotateAsync_RefreshDisabled_SkipsValidationAndStore()
    {
        var test = new Fixture(UAuthMode.PureJwt);
        test.Flow.Options.Token.IssueRefreshToken = false;

        AssertFailed(await test.RotateAsync());
        test.Validator.VerifyNoOtherCalls();
        test.StoreFactory.VerifyNoOtherCalls();
        test.Issuer.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task RotateAsync_PureOpaque_SkipsValidationAndStore()
    {
        var test = new Fixture(UAuthMode.PureOpaque);

        AssertFailed(await test.RotateAsync());
        test.Validator.VerifyNoOtherCalls();
        test.StoreFactory.VerifyNoOtherCalls();
        test.Issuer.VerifyNoOtherCalls();
    }

    [Fact]
    public void RefreshTokenInfo_DoesNotExposeTokenHash()
    {
        var info = new RefreshTokenInfo
        {
            Token = "raw-refresh-token",
            ExpiresAt = Now.AddDays(7)
        };

        var json = JsonSerializer.Serialize(info);
        json.Should().Contain("raw-refresh-token");
        json.Should().NotContain("TokenHash");
        typeof(RefreshTokenInfo).GetProperty("TokenHash").Should().BeNull();
    }

    [Theory]
    [InlineData(UAuthMode.PureJwt, "user")]
    [InlineData(UAuthMode.PureJwt, "tenant")]
    [InlineData(UAuthMode.PureJwt, "device")]
    [InlineData(UAuthMode.PureJwt, "session")]
    [InlineData(UAuthMode.SemiHybrid, "user")]
    [InlineData(UAuthMode.SemiHybrid, "tenant")]
    [InlineData(UAuthMode.SemiHybrid, "device")]
    [InlineData(UAuthMode.SemiHybrid, "session")]
    public async Task RotateAsync_WhenIdentityBindingDoesNotMatch_RejectsWithoutMutation(UAuthMode mode, string mismatch)
    {
        var test = new Fixture(mode);
        var original = test.CreateToken();

        test.Validate(original);
        test.IssueSuccessfully();
        test.ConsumeSuccessfully();

        var expected = CreateIdentityBinding(original);

        expected = mismatch switch
        {
            "user" => expected with
            {
                UserKey = UserKey.New()
            },
            "tenant" => expected with
            {
                Tenant = TenantKey.FromExternal("another-tenant")
            },
            "device" => expected with
            {
                DeviceId = DeviceId.TryCreate(
                    Guid.NewGuid().ToString("N"),
                    out var deviceId)
                        ? deviceId
                        : throw new InvalidOperationException()
            },
            "session" => expected with
            {
                SessionId = TestIds.Session("another-session")
            },
            _ => throw new ArgumentOutOfRangeException(nameof(mismatch))
        };

        var outcome = await test.RotateWithOutcomeAsync(
            expectedIdentity: expected);

        AssertFailed(outcome.Execution);
        Assert.Equal(RefreshRotationDisposition.IdentityMismatch, outcome.Disposition);
        Assert.Null(outcome.Reuse);

        test.StoreFactory.VerifyNoOtherCalls();
        test.Store.VerifyNoOtherCalls();
        test.Issuer.VerifyNoOtherCalls();
        test.LineageValidator.VerifyNoOtherCalls();
        test.SessionTouch.VerifyNoOtherCalls();
        test.Users.VerifyNoOtherCalls();
        test.Claims.VerifyNoOtherCalls();
        test.Identifiers.VerifyNoOtherCalls();
        test.Profiles.VerifyNoOtherCalls();
        test.AtomicExecutor.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(UAuthMode.PureJwt)]
    [InlineData(UAuthMode.SemiHybrid)]
    public async Task RotateAsync_WhenIdentityBindingMatches_RotatesSuccessfully(UAuthMode mode)
    {
        var test = new Fixture(mode);
        var original = test.CreateToken();

        test.Validate(original);
        test.IssueSuccessfully();
        test.ConsumeSuccessfully();

        var result = await test.RotateAsync(
            expectedIdentity: CreateIdentityBinding(original));

        result.Result.IsSuccess.Should().BeTrue();
        result.Result.ReauthRequired.Should().BeFalse();

        result.UserKey.Should().Be(original.UserKey);
        result.Tenant.Should().Be(original.Tenant);
        result.SessionId.Should().Be(original.SessionId);

        result.Result.AccessToken.Should().NotBeNull();
        result.Result.RefreshToken.Should().NotBeNull();

        test.Store.Verify(x => x.TryConsumeAsync(
            original.TokenHash,
            Now,
            test.RefreshIssuance.TokenHash,
            It.IsAny<CancellationToken>()),
            Times.Once);

        test.Store.Verify(x => x.StoreAsync(
            It.Is<RefreshToken>(replacement =>
                replacement.UserKey == original.UserKey &&
                replacement.Tenant == original.Tenant &&
                replacement.DeviceId == original.DeviceId &&
                replacement.SessionId == original.SessionId &&
                replacement.RefreshChainId == original.RefreshChainId),
            It.IsAny<CancellationToken>()),
            Times.Once);
    }

    [Theory]
    [InlineData(UAuthMode.PureJwt)]
    [InlineData(UAuthMode.SemiHybrid)]
    public async Task RotateAsync_WhenConsumedTokenBelongsToDifferentIdentity_DoesNotRevokeChain(UAuthMode mode)
    {
        var test = new Fixture(mode);

        var consumed = test.CreateToken()
            .Revoke(Now.AddMinutes(-5), "replacement-hash");

        test.SetValidation(
            RefreshTokenValidationResult.Consumed(consumed));

        test.Flow.Options.Token.RefreshTokenConcurrentRequestWindow =
            TimeSpan.FromSeconds(30);

        var expected = CreateIdentityBinding(consumed) with
        {
            UserKey = UserKey.New()
        };

        var outcome = await test.RotateWithOutcomeAsync(
            expectedIdentity: expected);

        AssertFailed(outcome.Execution);
        Assert.Equal(RefreshRotationDisposition.IdentityMismatch, outcome.Disposition);
        Assert.Null(outcome.Reuse);

        test.StoreFactory.VerifyNoOtherCalls();
        test.Store.VerifyNoOtherCalls();
        test.Issuer.VerifyNoOtherCalls();
        test.LineageValidator.VerifyNoOtherCalls();
        test.SessionTouch.VerifyNoOtherCalls();
        test.AtomicExecutor.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(UAuthMode.PureJwt)]
    [InlineData(UAuthMode.SemiHybrid)]
    public async Task RotateAsync_WhenConsumedTokenMatchesIdentity_StillRevokesChain(UAuthMode mode)
    {
        var test = new Fixture(mode);

        var consumed = test.CreateToken()
            .Revoke(Now.AddMinutes(-5), "replacement-hash");

        test.SetValidation(
            RefreshTokenValidationResult.Consumed(consumed));

        test.Flow.Options.Token.RefreshTokenConcurrentRequestWindow =
            TimeSpan.FromSeconds(30);

        var result = await test.RotateAsync(
            expectedIdentity: CreateIdentityBinding(consumed));

        AssertFailed(result);

        if (mode == UAuthMode.PureJwt)
        {
            test.Store.Verify(x => x.RevokeByRefreshChainAsync(
                consumed.RefreshChainId,
                Now,
                It.IsAny<CancellationToken>()),
                Times.Once);
        }
        else
        {
            test.Store.Verify(x => x.RevokeBySessionChainAsync(
                consumed.SessionChainId!.Value,
                Now,
                It.IsAny<CancellationToken>()),
                Times.Once);
        }

        test.Issuer.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task RotateAsync_Hybrid_WhenRefreshTokenIsInvalid_DoesNotTouchValidSession()
    {
        var test = new Fixture(UAuthMode.Hybrid);
        var original = test.CreateToken();

        test.Validate(original);
        test.SetValidation(RefreshTokenValidationResult.Invalid());

        var result = await test.RotateAsync(original.SessionId);

        AssertFailed(result);

        test.SessionTouch.VerifyNoOtherCalls();
        test.Issuer.VerifyNoOtherCalls();
        test.AssertNoMutation();
        test.AssertNoAtomicExecution();
    }


    // --------------------------------------------------------------
    // HELPERS
    // --------------------------------------------------------------
    private static void AssertFailed(RefreshTokenRotationExecution result)
    {
        result.Result.IsSuccess.Should().BeFalse();
        result.Result.ReauthRequired.Should().BeTrue();
        result.Result.AccessToken.Should().BeNull();
        result.Result.RefreshToken.Should().BeNull();
    }

    private static RefreshIdentityBinding CreateIdentityBinding(RefreshToken token)
    {
        return new RefreshIdentityBinding
        {
            Tenant = token.Tenant,
            UserKey = token.UserKey,
            DeviceId = token.DeviceId!.Value,
            SessionId = token.SessionId
        };
    }

    private sealed class Fixture
    {
        public TenantKey Tenant { get; }

        public UserKey User { get; } = UserKey.New();

        public long OwnerSecurityVersion { get; } = 7;

        public AuthFlowContext Flow { get; }

        public Mock<IRefreshTokenValidator> Validator { get; } = new();

        public Mock<IRefreshTokenStore> Store { get; } = new();

        public Mock<IRefreshTokenStoreFactory> StoreFactory { get; } = new();
        public Mock<IClock> EventClock { get; } = new(MockBehavior.Strict);
        public UAuthEvents Events { get; } = new();

        public Mock<ITokenIssuer> Issuer { get; } = new();

        public Mock<IUserClaimsProvider> Claims { get; } = new();

        public Mock<IPrimaryUserIdentifierProvider> Identifiers { get; } = new();

        public Mock<IUserProfileSnapshotProvider> Profiles { get; } = new();

        public Mock<ISessionLineageValidator> LineageValidator { get; } = new();

        public Mock<ISessionTouchService> SessionTouch { get; }
            = new(MockBehavior.Strict);

        public Mock<ISessionTouchService> SessionTouchService
            => SessionTouch;

        public Mock<IUserRuntimeStateProvider> Users { get; }
            = new(MockBehavior.Strict);

        public Mock<IUAuthAtomicExecutor> AtomicExecutor { get; }
            = new(MockBehavior.Strict);

        public Mock<ISessionStoreFactory> SessionStoreFactory { get; } = new();
        public Mock<ISessionStore> SessionStore { get; } = new();

        public SessionValidationResult? SessionValidation { get; private set; }

        public AccessToken AccessToken { get; } = new()
        {
            Token = "access-token",
            Format = TokenFormat.Jwt,
            ExpiresAt = Now.AddMinutes(15)
        };

        public RefreshTokenIssuanceResult RefreshIssuance { get; private set; } = new()
        {
            Token = "replacement-raw",
            TokenHash = "replacement-hash",
            ExpiresAt = Now.AddDays(7)
        };

        public Fixture(
            UAuthMode mode,
            TenantKey? tenant = null,
            bool multiTenant = false)
        {
            Tenant = tenant ?? TenantKey.Single;

            var options = TestServerOptions.Default();

            options.MultiTenant.Enabled = multiTenant;
            options.Token.IssueRefreshToken = true;

            Flow = new AuthFlowContext(
                flowType: AuthFlowType.RefreshSession,
                applicationProfile: UAuthApplicationProfile.Api,
                effectiveMode: mode,
                device: TestDevice.Default(),
                tenantKey: Tenant,
                isAuthenticated: true,
                userKey: User,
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

            // Default owner state for successful rotation.
            SetUserRuntime();

            // Authentication fence must match the owner's security version.
            Users
                .Setup(x => x.TryAcquireAuthenticationFenceAsync(
                    Tenant,
                    User,
                    OwnerSecurityVersion,
                    It.IsAny<CancellationToken>()))
                .ReturnsAsync(true);

            // Execute the atomic operation transparently.
            AtomicExecutor
                .Setup(x => x.ExecuteAsync<RefreshRotationDisposition>(
                    It.IsAny<Func<CancellationToken, Task<RefreshRotationDisposition>>>(),
                    It.IsAny<CancellationToken>()))
                .Returns<Func<CancellationToken, Task<RefreshRotationDisposition>>, CancellationToken>(
                    (operation, ct) => operation(ct));

            StoreFactory
                .Setup(x => x.Create(Tenant))
                .Returns(Store.Object);

            Store
                .Setup(x => x.ExecuteAsync(
                    It.IsAny<Func<CancellationToken, Task>>(),
                    It.IsAny<CancellationToken>()))
                .Returns<Func<CancellationToken, Task>, CancellationToken>(
                    (action, ct) => action(ct));

            Store
                .Setup(x => x.ExecuteAsync(
                    It.IsAny<Func<CancellationToken, Task<bool>>>(),
                    It.IsAny<CancellationToken>()))
                .Returns<Func<CancellationToken, Task<bool>>, CancellationToken>(
                    (action, ct) => action(ct));

            Store
                .Setup(x => x.StoreAsync(
                    It.IsAny<RefreshToken>(),
                    It.IsAny<CancellationToken>()))
                .Returns(Task.CompletedTask);

            Store
                .Setup(x => x.RevokeBySessionChainAsync(
                    It.IsAny<SessionChainId>(),
                    It.IsAny<DateTimeOffset>(),
                    It.IsAny<CancellationToken>()))
                .Returns(Task.CompletedTask);

            Store
                .Setup(x => x.RevokeBySessionAsync(
                    It.IsAny<AuthSessionId>(),
                    It.IsAny<DateTimeOffset>(),
                    It.IsAny<CancellationToken>()))
                .Returns(Task.CompletedTask);

            Store
                .Setup(x => x.RevokeByRefreshChainAsync(
                    It.IsAny<RefreshChainId>(),
                    It.IsAny<DateTimeOffset>(),
                    It.IsAny<CancellationToken>()))
                .Returns(Task.CompletedTask);

            SessionStoreFactory
                .Setup(x => x.Create(It.IsAny<TenantKey>()))
                .Returns(SessionStore.Object);

            SessionStore
                .Setup(x => x.ExecuteAsync<bool>(
                    It.IsAny<Func<CancellationToken, Task<bool>>>(),
                    It.IsAny<CancellationToken>()))
                .Returns((
                    Func<CancellationToken, Task<bool>> action,
                    CancellationToken ct) => action(ct));

            SessionStore
                .Setup(x => x.TryAcquireLineageFenceAsync(
                    It.IsAny<UserKey>(),
                    It.IsAny<AuthSessionId>(),
                    It.IsAny<SessionChainId>(),
                    It.IsAny<DateTimeOffset>(),
                    It.IsAny<CancellationToken>()))
                .ReturnsAsync(true);

            SetProfile("admin", "Administrator", "UTC");
        }

        public void SetUserRuntime(
            bool exists = true,
            bool isDeleted = false,
            bool isActive = true,
            bool canAuthenticate = true,
            long? securityVersion = null)
        {
            Users
                .Setup(x => x.GetAsync(
                    Tenant,
                    User,
                    It.IsAny<CancellationToken>()))
                .ReturnsAsync(new UserRuntimeRecord
                {
                    UserKey = User,
                    Exists = exists,
                    IsDeleted = isDeleted,
                    IsActive = isActive,
                    CanAuthenticate = canAuthenticate,
                    SecurityVersion =
                        securityVersion ?? OwnerSecurityVersion
                });
        }

        public void SetAuthenticationFence(bool acquired)
        {
            Users
                .Setup(x => x.TryAcquireAuthenticationFenceAsync(
                    Tenant,
                    User,
                    OwnerSecurityVersion,
                    It.IsAny<CancellationToken>()))
                .ReturnsAsync(acquired);
        }

        public RefreshToken CreateToken(bool? sessionFree = null)
        {
            var noSession =
                sessionFree ?? Flow.EffectiveMode == UAuthMode.PureJwt;

            return RefreshToken.Create(
                tokenId: TokenId.New(),
                tokenHash: "old-refresh-hash",
                tenant: Tenant,
                userKey: User,
                sessionId: noSession
                    ? null
                    : TestIds.Session("rotation-session"),
                sessionChainId: noSession
                    ? null
                    : SessionChainId.New(),
                createdAt: AuthenticatedAt,
                expiresAt: Now.AddDays(7),
                refreshChainId: RefreshChainId.New(),
                deviceId: noSession ||
                          Flow.EffectiveMode == UAuthMode.SemiHybrid
                    ? TestDevice.Default().DeviceId
                    : null,
                authenticatedAt: AuthenticatedAt)
                with
            {
                OwnerSecurityVersion = OwnerSecurityVersion
            };
        }

        public void Validate(RefreshToken token)
        {
            SessionValidation = null;

            SetValidation(
                RefreshTokenValidationResult.Valid(
                    token,
                    token.TokenHash));

            if (Flow.EffectiveMode is not (UAuthMode.Hybrid or UAuthMode.SemiHybrid) ||
                token.SessionId is not AuthSessionId sessionId ||
                token.SessionChainId is not SessionChainId chainId)
            {
                return;
            }

            var validation = SessionValidationResult.Active(
                Tenant,
                User,
                sessionId,
                chainId,
                SessionRootId.New(),
                ClaimsSnapshot.Empty,
                AuthenticatedAt,
                token.DeviceId);

            if (Flow.EffectiveMode == UAuthMode.Hybrid)
            {
                SessionValidation = validation;
            }
            else
            {
                LineageValidator
                    .Setup(x => x.ValidateAsync(
                        It.Is<SessionValidationContext>(c =>
                            c.Tenant == Tenant &&
                            c.SessionId == sessionId),
                        SessionIdPurpose.MetadataOnly,
                        It.IsAny<CancellationToken>()))
                    .ReturnsAsync(validation);
            }

            SessionTouch
                .Setup(x => x.RefreshAsync(
                    It.Is<SessionValidationResult>(v =>
                        v.IsValid &&
                        v.Tenant == Tenant &&
                        v.UserKey == User &&
                        v.SessionId == sessionId &&
                        v.ChainId == chainId),
                    It.IsAny<SessionTouchPolicy>(),
                    SessionTouchMode.IfNeeded,
                    Now,
                    It.IsAny<CancellationToken>()))
                .ReturnsAsync(
                    SessionRefreshResult.Success(
                        sessionId,
                        true));
        }

        public void SetValidation(RefreshTokenValidationResult validation)
        {
            Validator
                .Setup(x => x.ValidateAsync(
                    It.IsAny<RefreshTokenValidationContext>(),
                    It.IsAny<CancellationToken>()))
                .ReturnsAsync(validation);
        }

        public void SetProfile(string username, string displayName, string timeZone)
        {
            Identifiers
                .Setup(x => x.GetAsync(
                    Tenant,
                    User,
                    It.IsAny<CancellationToken>()))
                .ReturnsAsync(new PrimaryUserIdentifiers
                {
                    UserName = username
                });

            Profiles
                .Setup(x => x.GetAsync(
                    Tenant,
                    User,
                    ProfileKey.Default,
                    It.IsAny<CancellationToken>()))
                .ReturnsAsync(new UserProfileSnapshot
                {
                    DisplayName = displayName,
                    TimeZone = timeZone
                });
        }

        public void IssueSuccessfully(string refreshRaw = "replacement-raw", string refreshHash = "replacement-hash")
        {
            RefreshIssuance = new RefreshTokenIssuanceResult
            {
                Token = refreshRaw,
                TokenHash = refreshHash,
                ExpiresAt = Now.AddDays(7)
            };

            Issuer
                .Setup(x => x.IssueRefreshTokenAsync(
                    It.IsAny<AuthFlowContext>(),
                    It.IsAny<TokenIssuanceContext>(),
                    RefreshTokenPersistence.DoNotPersist,
                    It.IsAny<CancellationToken>()))
                .ReturnsAsync(RefreshIssuance);

            Issuer
                .Setup(x => x.IssueAccessTokenAsync(
                    It.IsAny<AuthFlowContext>(),
                    It.IsAny<TokenIssuanceContext>(),
                    It.IsAny<CancellationToken>()))
                .ReturnsAsync(AccessToken);
        }

        public void ConsumeSuccessfully()
        {
            Store
                .Setup(x => x.TryConsumeAsync(
                    It.IsAny<string>(),
                    It.IsAny<DateTimeOffset>(),
                    It.IsAny<string>(),
                    It.IsAny<CancellationToken>()))
                .ReturnsAsync(true);
        }

        public Task<RefreshTokenRotationExecution> RotateAsync(AuthSessionId? expectedSessionId = null, RefreshIdentityBinding? expectedIdentity = null)
            => CreateService().RotateAsync(Flow, CreateContext(expectedSessionId, expectedIdentity), TestContext.Current.CancellationToken);

        public Task<RefreshRotationOutcome> RotateWithOutcomeAsync(AuthSessionId? expectedSessionId = null, RefreshIdentityBinding? expectedIdentity = null)
            => CreateService().RotateWithOutcomeAsync(Flow, CreateContext(expectedSessionId, expectedIdentity), TestContext.Current.CancellationToken);

        private RefreshTokenRotationService CreateService() => new(
            Validator.Object, StoreFactory.Object, Issuer.Object, Claims.Object, Identifiers.Object, Profiles.Object,
            LineageValidator.Object, SessionTouch.Object, Users.Object, AtomicExecutor.Object, SessionStoreFactory.Object,
            UAuthEventDispatcherTests.CreateOptionsDispatcher(Events), EventClock.Object);

        private RefreshTokenRotationContext CreateContext(AuthSessionId? expectedSessionId, RefreshIdentityBinding? expectedIdentity)
            => new()
            {
                RefreshToken = "old-raw",
                Now = Now,
                Device = TestDevice.Default(),
                ExpectedSessionId = expectedSessionId,
                ExpectedIdentity = expectedIdentity,
                SessionValidation = SessionValidation,
                TouchMode = SessionTouchMode.IfNeeded
            };

        public void AssertNoMutation()
        {
            Store.Verify(
                x => x.TryConsumeAsync(
                    It.IsAny<string>(),
                    It.IsAny<DateTimeOffset>(),
                    It.IsAny<string>(),
                    It.IsAny<CancellationToken>()),
                Times.Never);

            Store.Verify(
                x => x.StoreAsync(
                    It.IsAny<RefreshToken>(),
                    It.IsAny<CancellationToken>()),
                Times.Never);

            Store.Verify(
                x => x.ExecuteAsync(
                    It.IsAny<Func<CancellationToken, Task<bool>>>(),
                    It.IsAny<CancellationToken>()),
                Times.Never);
        }

        public void AssertNoAtomicExecution()
        {
            AtomicExecutor.Verify(
                x => x.ExecuteAsync<RefreshRotationDisposition>(
                    It.IsAny<Func<CancellationToken, Task<RefreshRotationDisposition>>>(),
                    It.IsAny<CancellationToken>()),
                Times.Never);
        }
    }
}
