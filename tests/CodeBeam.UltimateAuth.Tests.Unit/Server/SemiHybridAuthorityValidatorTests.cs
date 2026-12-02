using AwesomeAssertions;
using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Defaults;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.Core.Options;
using CodeBeam.UltimateAuth.Server.Abstractions;
using CodeBeam.UltimateAuth.Server.Auth;
using CodeBeam.UltimateAuth.Tests.Unit.Helpers;
using Microsoft.AspNetCore.Http;
using Moq;
using System.Security.Claims;

namespace CodeBeam.UltimateAuth.Tests.Unit.Server;

public sealed class SemiHybridAuthorityValidatorTests
{
    private static readonly TenantKey Tenant = TenantKey.FromExternal("tenant-a");
    private static readonly UserKey User = UserKey.New();
    private static readonly AuthSessionId Session = TestIds.Session("semi-hybrid-session");
    private static readonly SessionChainId Chain = SessionChainId.New();
    private static readonly SessionRootId Root = SessionRootId.New();
    private static readonly DeviceId Device = TestDevice.Default().DeviceId!.Value;
    private static readonly DateTimeOffset Now = new(2026, 12, 1, 12, 0, 0, TimeSpan.Zero);

    [Fact]
    public async Task ValidateAsync_ValidPrincipal_ShouldValidateMetadataLineage()
    {
        var fixture = CreateFixture();
        var expected = CreateActiveResult();

        SessionValidationContext? captured = null;

        fixture.Lineage
            .Setup(x => x.ValidateAsync(
                It.IsAny<SessionValidationContext>(),
                SessionCredentialPurpose.MetadataOnly,
                fixture.CancellationToken))
            .Callback<SessionValidationContext,
                SessionCredentialPurpose,
                CancellationToken>((context, _, _) =>
                {
                    captured = context;
                })
            .ReturnsAsync(expected);

        var result = await ValidateAsync(fixture);

        result.Should().BeSameAs(expected);
        result.IsValid.Should().BeTrue();

        captured.Should().NotBeNull();
        captured!.Tenant.Should().Be(Tenant);
        captured.SessionId.Should().Be(Session);
        captured.Device.DeviceId.Should().Be(Device);
        captured.SessionOptions.Should().BeSameAs(fixture.Options);
        captured.Now.Should().Be(Now);

        fixture.Lineage.Verify(x => x.ValidateAsync(
            It.IsAny<SessionValidationContext>(),
            SessionCredentialPurpose.MetadataOnly,
            fixture.CancellationToken), Times.Once);

        fixture.Lineage.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("Bearer")]
    [InlineData("OtherScheme")]
    public async Task ValidateAsync_InvalidAuthenticationScheme_ShouldReject(
        string? scheme)
    {
        var fixture = CreateFixture();

        var principal = new ClaimsPrincipal(
            new ClaimsIdentity(CreateClaims(), scheme));

        var result = await ValidateAsync(
            fixture, principal: principal);

        result.IsValid.Should().BeFalse();
        result.State.Should().Be(SessionState.Invalid);

        fixture.Lineage.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task ValidateAsync_MultipleAuthenticatedIdentities_ShouldReject()
    {
        var fixture = CreateFixture();

        var principal = CreatePrincipal();

        principal.AddIdentity(new ClaimsIdentity(
            CreateClaims(),
            UAuthConstants.SchemeDefaults.GlobalScheme));

        var result = await ValidateAsync(
            fixture, principal: principal);

        result.State.Should().Be(SessionState.Invalid);

        fixture.Lineage.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(ClaimTypes.NameIdentifier)]
    [InlineData("sid")]
    [InlineData("device_id")]
    public async Task ValidateAsync_MissingRequiredClaim_ShouldReject(
        string claimType)
    {
        var fixture = CreateFixture();

        var principal = CreatePrincipal(
            CreateClaims().Where(x => x.Type != claimType));

        var result = await ValidateAsync(
            fixture, principal: principal);

        result.State.Should().Be(SessionState.Invalid);

        fixture.Lineage.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(ClaimTypes.NameIdentifier)]
    [InlineData("sid")]
    [InlineData("device_id")]
    public async Task ValidateAsync_DuplicateRequiredClaim_ShouldReject(
        string claimType)
    {
        var fixture = CreateFixture();

        var claims = CreateClaims();

        claims.Add(claims.Single(x => x.Type == claimType));

        var result = await ValidateAsync(
            fixture, principal: CreatePrincipal(claims));

        result.State.Should().Be(SessionState.Invalid);

        fixture.Lineage.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(ClaimTypes.NameIdentifier, " ")]
    [InlineData("sid", "invalid")]
    [InlineData("device_id", "invalid")]
    public async Task ValidateAsync_InvalidClaimValue_ShouldReject(
        string claimType,
        string value)
    {
        var fixture = CreateFixture();

        var claims = CreateClaims()
            .Where(x => x.Type != claimType)
            .Append(new Claim(claimType, value));

        var result = await ValidateAsync(
            fixture, principal: CreatePrincipal(claims));

        result.State.Should().Be(SessionState.Invalid);

        fixture.Lineage.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ValidateAsync_RejectPolicy_ShouldRejectMissingOrDifferentDevice(
        bool missingDevice)
    {
        var fixture = CreateFixture();

        fixture.Options.DeviceMismatchBehavior =
            DeviceMismatchBehavior.Reject;

        var device = missingDevice
            ? DeviceContext.Anonymous()
            : TestDevice.Alternative();

        var result = await ValidateAsync(
            fixture, device: device);

        result.State.Should().Be(SessionState.DeviceMismatch);

        fixture.Lineage.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ValidateAsync_AllowPolicy_ShouldAcceptMissingOrDifferentDevice(
        bool missingDevice)
    {
        var fixture = CreateFixture();

        fixture.Options.DeviceMismatchBehavior =
            DeviceMismatchBehavior.Allow;

        var device = missingDevice
            ? DeviceContext.Anonymous()
            : TestDevice.Alternative();

        var expected = CreateActiveResult();

        fixture.Lineage
            .Setup(x => x.ValidateAsync(
                It.Is<SessionValidationContext>(c =>
                    c.Device == device &&
                    c.SessionOptions == fixture.Options),
                SessionCredentialPurpose.MetadataOnly,
                fixture.CancellationToken))
            .ReturnsAsync(expected);

        var result = await ValidateAsync(
            fixture, device: device);

        result.IsValid.Should().BeTrue();

        // Allow must not change the original binding.
        result.BoundDeviceId.Should().Be(Device);

        fixture.Lineage.Verify(x => x.ValidateAsync(
            It.IsAny<SessionValidationContext>(),
            SessionCredentialPurpose.MetadataOnly,
            fixture.CancellationToken), Times.Once);
    }

    [Theory]
    [InlineData(SessionState.NotFound)]
    [InlineData(SessionState.Revoked)]
    [InlineData(SessionState.Expired)]
    [InlineData(SessionState.Invalid)]
    [InlineData(SessionState.DeviceMismatch)]
    [InlineData(SessionState.SecurityMismatch)]
    public async Task ValidateAsync_InvalidLineage_ShouldPreserveFailure(
        SessionState state)
    {
        var fixture = CreateFixture();

        var expected = SessionValidationResult.Invalid(state);

        SetupLineage(fixture, expected);

        var result = await ValidateAsync(fixture);

        result.Should().BeSameAs(expected);
        result.IsValid.Should().BeFalse();
        result.State.Should().Be(state);
    }

    [Theory]
    [InlineData("tenant")]
    [InlineData("user")]
    [InlineData("session")]
    [InlineData("device")]
    public async Task ValidateAsync_LineageBindingMismatch_ShouldReject(
        string mismatch)
    {
        var fixture = CreateFixture();

        var validation = SessionValidationResult.Active(
            tenant: mismatch == "tenant"
                ? TenantKey.FromExternal("tenant-b")
                : Tenant,
            userKey: mismatch == "user"
                ? UserKey.New()
                : User,
            sessionId: mismatch == "session"
                ? TestIds.Session("other-session")
                : Session,
            chainId: Chain,
            rootId: Root,
            claims: ClaimsSnapshot.Empty,
            authenticatedAt: Now,
            boundDeviceId: mismatch == "device"
                ? TestDevice.Alternative().DeviceId
                : Device);

        SetupLineage(fixture, validation);

        var result = await ValidateAsync(fixture);

        result.IsValid.Should().BeFalse();
        result.State.Should().Be(SessionState.SecurityMismatch);
    }

    [Fact]
    public async Task ValidateAsync_AllowPolicy_ShouldNotBypassLineageBinding()
    {
        var fixture = CreateFixture();

        fixture.Options.DeviceMismatchBehavior =
            DeviceMismatchBehavior.Allow;

        var validation = SessionValidationResult.Active(
            Tenant,
            User,
            Session,
            Chain,
            Root,
            ClaimsSnapshot.Empty,
            Now,
            TestDevice.Alternative().DeviceId);

        SetupLineage(fixture, validation);

        var result = await ValidateAsync(
            fixture, device: TestDevice.Alternative());

        result.IsValid.Should().BeFalse();
        result.State.Should().Be(SessionState.SecurityMismatch);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ValidateAsync_SameRequest_ShouldCacheResult(
        bool valid)
    {
        var fixture = CreateFixture();

        var expected = valid
            ? CreateActiveResult()
            : SessionValidationResult.Invalid(SessionState.Revoked);

        SetupLineage(fixture, expected);

        var first = await ValidateAsync(fixture);
        var second = await ValidateAsync(fixture);

        first.Should().BeSameAs(expected);
        second.Should().BeSameAs(first);

        fixture.Lineage.Verify(x => x.ValidateAsync(
            It.IsAny<SessionValidationContext>(),
            SessionCredentialPurpose.MetadataOnly,
            fixture.CancellationToken), Times.Once);
    }

    [Fact]
    public async Task ValidateAsync_DifferentRequests_ShouldNotShareCache()
    {
        var fixture = CreateFixture();

        SetupLineage(fixture, CreateActiveResult());

        await ValidateAsync(fixture);

        await ValidateAsync(fixture with
        {
            HttpContext = new DefaultHttpContext()
        });

        fixture.Lineage.Verify(x => x.ValidateAsync(
            It.IsAny<SessionValidationContext>(),
            SessionCredentialPurpose.MetadataOnly,
            fixture.CancellationToken), Times.Exactly(2));
    }

    [Fact]
    public async Task ValidateAsync_ConcurrentCalls_ShouldShareInFlightTask()
    {
        var fixture = CreateFixture();

        var completion =
            new TaskCompletionSource<SessionValidationResult>(
                TaskCreationOptions.RunContinuationsAsynchronously);

        fixture.Lineage
            .Setup(x => x.ValidateAsync(
                It.IsAny<SessionValidationContext>(),
                SessionCredentialPurpose.MetadataOnly,
                fixture.CancellationToken))
            .Returns(completion.Task);

        var first = ValidateAsync(fixture);
        var second = ValidateAsync(fixture);

        first.Should().BeSameAs(second);

        completion.SetResult(CreateActiveResult());

        await Task.WhenAll(first, second);

        fixture.Lineage.Verify(x => x.ValidateAsync(
            It.IsAny<SessionValidationContext>(),
            SessionCredentialPurpose.MetadataOnly,
            fixture.CancellationToken), Times.Once);
    }

    // Helpers

    private static Fixture CreateFixture()
    {
        var lineage =
            new Mock<ISessionLineageValidator>(MockBehavior.Strict);

        var clock = new Mock<IClock>(MockBehavior.Strict);

        clock.SetupGet(x => x.UtcNow).Returns(Now);

        return new Fixture(
            new SemiHybridAuthorityValidator(
                lineage.Object, clock.Object),
            lineage,
            new DefaultHttpContext(),
            new UAuthSessionOptions
            {
                DeviceMismatchBehavior =
                    DeviceMismatchBehavior.Reject
            },
            TestContext.Current.CancellationToken);
    }

    private static List<Claim> CreateClaims()
    {
        return
        [
            new Claim(ClaimTypes.NameIdentifier, User.Value),
            new Claim("sid", Session.Value),
            new Claim("device_id", Device.Value)
        ];
    }

    private static ClaimsPrincipal CreatePrincipal(
        IEnumerable<Claim>? claims = null)
    {
        return new ClaimsPrincipal(new ClaimsIdentity(
            claims ?? CreateClaims(),
            UAuthConstants.SchemeDefaults.GlobalScheme));
    }

    private static SessionValidationResult CreateActiveResult()
    {
        return SessionValidationResult.Active(
            Tenant,
            User,
            Session,
            Chain,
            Root,
            ClaimsSnapshot.Empty,
            Now,
            Device,
            UserStatus.Active);
    }

    private static void SetupLineage(
        Fixture fixture,
        SessionValidationResult result)
    {
        fixture.Lineage
            .Setup(x => x.ValidateAsync(
                It.IsAny<SessionValidationContext>(),
                SessionCredentialPurpose.MetadataOnly,
                fixture.CancellationToken))
            .ReturnsAsync(result);
    }

    private static Task<SessionValidationResult> ValidateAsync(
        Fixture fixture,
        ClaimsPrincipal? principal = null,
        DeviceContext? device = null)
    {
        return fixture.Sut.ValidateAsync(
            fixture.HttpContext,
            principal ?? CreatePrincipal(),
            Tenant,
            device ?? TestDevice.Default(),
            fixture.Options,
            fixture.CancellationToken);
    }

    private sealed record Fixture(
        SemiHybridAuthorityValidator Sut,
        Mock<ISessionLineageValidator> Lineage,
        DefaultHttpContext HttpContext,
        UAuthSessionOptions Options,
        CancellationToken CancellationToken);
}
