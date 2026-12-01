using System.Security.Claims;
using AwesomeAssertions;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Server.Authentication;
using CodeBeam.UltimateAuth.Server.Contracts;

namespace CodeBeam.UltimateAuth.Tests.Unit.Server;

public sealed class UAuthJwtPrincipalFactoryTests
{
    private const string SessionId = "metadata-session-identifier-1234567890";

    private static readonly DeviceId Device = DeviceId.Create("test-device-1234567890");

    [Theory]
    [InlineData(UAuthMode.PureJwt, false, true)]
    [InlineData(UAuthMode.PureJwt, true, false)]
    [InlineData(UAuthMode.SemiHybrid, false, false)]
    [InlineData(UAuthMode.SemiHybrid, true, true)]
    public void TryCreate_EnforcesSessionClaimByMode(UAuthMode mode, bool includeSession, bool expected)
    {
        var token = CreateIdentity(includeSession);

        var success = UAuthJwtPrincipalFactory.TryCreate(
            token,
            mode,
            DeviceMismatchBehavior.Reject,
            Device,
            "UltimateAuth",
            out var principal);

        success.Should().Be(expected);

        if (expected)
        {
            principal.Should().NotBeNull();
            principal!.Identity!.IsAuthenticated
                .Should().BeTrue();
        }
        else
        {
            principal.Should().BeNull();
        }
    }

    [Fact]
    public void SemiHybrid_DuplicateSid_IsRejected()
    {
        var token = CreateIdentity(true) with
        {
            Claims =
            [
                new Claim("sub", "user-123"),
                new Claim("tenant", "single"),
                new Claim("sid", SessionId),
                new Claim("sid", SessionId),
                new Claim("device_id", Device.Value)
            ]
        };

        var success = UAuthJwtPrincipalFactory.TryCreate(
            token,
            UAuthMode.SemiHybrid,
            DeviceMismatchBehavior.Allow,
            null,
            "UltimateAuth",
            out _);

        success.Should().BeFalse();
    }

    [Fact]
    public void SemiHybrid_DeviceMismatch_IsRejected()
    {
        var success = UAuthJwtPrincipalFactory.TryCreate(
            CreateIdentity(true),
            UAuthMode.SemiHybrid,
            DeviceMismatchBehavior.Reject,
            DeviceId.Create("another-device-1234567890"),
            "UltimateAuth",
            out _);

        success.Should().BeFalse();
    }

    [Fact]
    public void SemiHybrid_DoesNotRequireDeviceHeader_WhenAllowed()
    {
        var success = UAuthJwtPrincipalFactory.TryCreate(
            CreateIdentity(true),
            UAuthMode.SemiHybrid,
            DeviceMismatchBehavior.Allow,
            null,
            "UltimateAuth",
            out _);

        success.Should().BeTrue();
    }

    [Fact]
    public void SemiHybrid_RejectsDeviceRebinding()
    {
        var success = UAuthJwtPrincipalFactory.TryCreate(
            CreateIdentity(true),
            UAuthMode.SemiHybrid,
            DeviceMismatchBehavior.AllowAndRebind,
            Device,
            "UltimateAuth",
            out _);

        success.Should().BeFalse();
    }

    private static ValidatedJwtIdentity CreateIdentity(bool includeSession)
    {
        var claims = new List<Claim>
        {
            new("sub", "user-123"),
            new("tenant", "single"),
            new("device_id", Device.Value)
        };

        if (includeSession)
            claims.Add(new Claim("sid", SessionId));

        return new ValidatedJwtIdentity
        {
            Subject = "user-123",
            TenantId = "single",
            Issuer = "https://issuer.example.com",
            Audience = "test-audience",
            ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(5),
            Claims = claims
        };
    }
}
