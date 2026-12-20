using AwesomeAssertions;
using CodeBeam.UltimateAuth.Client.Infrastructure;
using CodeBeam.UltimateAuth.Core.Contracts;
using System.Text;

namespace CodeBeam.UltimateAuth.Tests.Unit.Client;

public sealed class UAuthJwtIdentityTests
{
    private const string ValidPayload = """
        {
            "sub": "user-1",
            "tenant": "tenant-1",
            "iss": "ultimateauth",
            "device_id": "device-1234567890123456"
        }
        """;

    [Fact]
    public void TryRead_ValidPureJwt_ReturnsIdentity()
    {
        var token = CreateToken(ValidPayload);

        UAuthJwtIdentity.TryRead(token, out var identity)
            .Should().BeTrue();

        identity.Should().NotBeNull();
        identity!.Subject.Should().Be("user-1");
        identity.Tenant.Should().Be("tenant-1");
        identity.Issuer.Should().Be("ultimateauth");
        identity.DeviceId.Should().Be("device-1234567890123456");
        identity.SessionId.Should().BeNull();
    }

    [Fact]
    public void TryRead_ValidSemiHybridJwt_ReturnsSessionBinding()
    {
        var payload = """
            {
                "sub": "user-1",
                "tenant": "tenant-1",
                "iss": "ultimateauth",
                "device_id": "device-1234567890123456",
                "sid": "session-123456789012345678901234567890"
            }
            """;

        UAuthJwtIdentity.TryRead(
            CreateToken(payload), out var identity)
            .Should().BeTrue();

        identity.Should().NotBeNull();
        identity!.SessionId.Should()
            .Be("session-123456789012345678901234567890");
    }

    [Fact]
    public void TryRead_OpaqueToken_ReturnsFalse()
    {
        var token = CreateAccessToken(
            "opaque-token", TokenFormat.Opaque);

        AssertRejected(token);
    }

    [Theory]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("token")]
    [InlineData("header.payload")]
    [InlineData("a.b.c.d")]
    [InlineData("header.a.signature")]
    [InlineData("header.%%%%.signature")]
    [InlineData("header..signature")]
    public void TryRead_InvalidTokenEncoding_ReturnsFalse(
        string value)
    {
        AssertRejected(CreateAccessToken(value));
    }

    [Theory]
    [InlineData("not-json")]
    [InlineData("{")]
    [InlineData("[]")]
    [InlineData("null")]
    [InlineData("123")]
    [InlineData("\"text\"")]
    public void TryRead_InvalidPayload_ReturnsFalse(
        string payload)
    {
        AssertRejected(CreateToken(payload));
    }

    [Theory]
    [InlineData("sub")]
    [InlineData("tenant")]
    [InlineData("iss")]
    [InlineData("device_id")]
    public void TryRead_MissingRequiredClaim_ReturnsFalse(
        string claim)
    {
        var claims = CreateClaims();
        claims.Remove(claim);

        AssertRejected(CreateToken(
            System.Text.Json.JsonSerializer.Serialize(claims)));
    }

    [Theory]
    [InlineData("sub")]
    [InlineData("tenant")]
    [InlineData("iss")]
    [InlineData("device_id")]
    [InlineData("sid")]
    public void TryRead_DuplicateClaim_ReturnsFalse(
        string claim)
    {
        var claims = CreateClaims();
        claims["sid"] = "session-123456789012345678901234567890";

        var payload = System.Text.Json.JsonSerializer
            .Serialize(claims);

        payload = payload[..^1] +
            $",\"{claim}\":\"duplicate-value\"}}";

        AssertRejected(CreateToken(payload));
    }

    [Theory]
    [InlineData("sub", "123")]
    [InlineData("tenant", "null")]
    [InlineData("iss", "true")]
    [InlineData("device_id", "[]")]
    [InlineData("sid", "{}")]
    [InlineData("sid", "null")]
    [InlineData("sub", "\"\"")]
    [InlineData("tenant", "\" \"")]
    [InlineData("iss", "\"\"")]
    [InlineData("device_id", "\" \"")]
    [InlineData("sid", "\"\"")]
    public void TryRead_InvalidClaimValue_ReturnsFalse(
        string claim,
        string value)
    {
        var claims = CreateClaims();
        claims.Remove(claim);

        var payload = System.Text.Json.JsonSerializer
            .Serialize(claims);

        payload = payload[..^1] +
            $",\"{claim}\":{value}}}";

        AssertRejected(CreateToken(payload));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    public void TryRead_ValidBase64UrlPadding_ReturnsIdentity(
        int remainder)
    {
        var payload = ValidPayload;

        while (Encoding.UTF8.GetByteCount(payload) % 3
            != remainder)
        {
            payload += " ";
        }

        UAuthJwtIdentity.TryRead(
            CreateToken(payload), out var identity)
            .Should().BeTrue();

        identity.Should().NotBeNull();
        identity!.Subject.Should().Be("user-1");
    }

    [Fact]
    public void TryRead_AdditionalClaims_DoNotAffectIdentity()
    {
        var claims = CreateClaims();

        claims["jti"] = Guid.NewGuid().ToString("N");
        claims["role"] = "admin";
        claims["custom"] = "custom-value";

        var payload = System.Text.Json.JsonSerializer
            .Serialize(claims);

        UAuthJwtIdentity.TryRead(
            CreateToken(payload), out var identity)
            .Should().BeTrue();

        identity.Should().NotBeNull();
        identity!.Subject.Should().Be("user-1");
    }

    private static Dictionary<string, string> CreateClaims()
    {
        return new()
        {
            ["sub"] = "user-1",
            ["tenant"] = "tenant-1",
            ["iss"] = "ultimateauth",
            ["device_id"] = "device-1234567890123456"
        };
    }

    private static void AssertRejected(AccessToken token)
    {
        UAuthJwtIdentity.TryRead(token, out var identity)
            .Should().BeFalse();

        identity.Should().BeNull();
    }

    private static AccessToken CreateToken(string payload)
    {
        var encoded = Convert
            .ToBase64String(Encoding.UTF8.GetBytes(payload))
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');

        return CreateAccessToken(
            $"header.{encoded}.signature");
    }

    private static AccessToken CreateAccessToken(
        string value,
        TokenFormat format = TokenFormat.Jwt)
    {
        return new AccessToken
        {
            Token = value,
            Format = format,
            ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(10)
        };
    }
}
