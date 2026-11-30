using AwesomeAssertions;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Options;
using CodeBeam.UltimateAuth.Server.Auth;
using CodeBeam.UltimateAuth.Server.Domain;
using CodeBeam.UltimateAuth.Server.Infrastructure;
using CodeBeam.UltimateAuth.Server.Options;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Primitives;

namespace CodeBeam.UltimateAuth.Tests.Unit.Server;

public sealed class GrantCredentialReaderTests
{
    private const string Token = "valid-token-value";

    [Theory]
    [InlineData(GrantKind.Session, "uas")]
    [InlineData(GrantKind.AccessToken, "uat")]
    [InlineData(GrantKind.RefreshToken, "uar")]
    public void Read_WhenCookieIsConfigured_ShouldReadConfiguredCookie(GrantKind kind, string name)
    {
        var context = new DefaultHttpContext();
        context.Request.Headers.Cookie = $"{name}={Token}";

        var delivery = CreateCookieDelivery(kind, name);

        GrantCredentialReader.Read(context, delivery)
            .Should().Be(Token);
    }

    [Theory]
    [InlineData(GrantKind.Session, "uas")]
    [InlineData(GrantKind.AccessToken, "Authorization")]
    [InlineData(GrantKind.RefreshToken, "uar")]
    public void Read_WhenHeaderIsConfigured_ShouldReadConfiguredHeader(GrantKind kind, string name)
    {
        var context = new DefaultHttpContext();
        context.Request.Headers[name] = $"Bearer {Token}";

        var delivery = CreateHeaderDelivery(kind, name);

        GrantCredentialReader.Read(context, delivery)
            .Should().Be(Token);
    }

    [Fact]
    public void Read_ShouldUseRequestHeaderInsteadOfResponseHeader()
    {
        var context = new DefaultHttpContext();

        context.Request.Headers["uat"] = "wrong-token";
        context.Request.Headers.Authorization = $"Bearer {Token}";

        var delivery = new EffectiveGrantDelivery(
            GrantKind.AccessToken,
            TokenFormat.Jwt,
            GrantDeliveryMode.Header,
            name: "uat",
            headerFormat: HeaderTokenFormat.Raw,
            requestHeaderName: "Authorization",
            requestHeaderFormat: HeaderTokenFormat.Bearer);

        GrantCredentialReader.Read(context, delivery)
            .Should().Be(Token);
    }

    [Fact]
    public void Read_WhenRequestHeaderIsMissing_ShouldNotUseResponseHeader()
    {
        var context = new DefaultHttpContext();
        context.Request.Headers["uat"] = Token;

        var delivery = new EffectiveGrantDelivery(
            GrantKind.AccessToken,
            TokenFormat.Jwt,
            GrantDeliveryMode.Header,
            name: "uat",
            headerFormat: HeaderTokenFormat.Raw,
            requestHeaderName: "Authorization",
            requestHeaderFormat: HeaderTokenFormat.Bearer);

        GrantCredentialReader.Read(context, delivery)
            .Should().BeNull();
    }

    [Fact]
    public void Read_WhenCookieIsConfigured_ShouldIgnoreHeader()
    {
        var context = new DefaultHttpContext();

        context.Request.Headers.Cookie = $"uas={Token}";
        context.Request.Headers.Authorization = "Bearer wrong-token";

        var delivery = CreateCookieDelivery(
            GrantKind.Session, "uas");

        GrantCredentialReader.Read(context, delivery)
            .Should().Be(Token);
    }

    [Fact]
    public void Read_WhenHeaderIsConfigured_ShouldIgnoreCookie()
    {
        var context = new DefaultHttpContext();

        context.Request.Headers.Cookie = "uas=wrong-token";
        context.Request.Headers.Authorization = $"Bearer {Token}";

        var delivery = CreateHeaderDelivery(
            GrantKind.Session, "Authorization");

        GrantCredentialReader.Read(context, delivery)
            .Should().Be(Token);
    }

    [Fact]
    public void Read_WhenCookieIsMissing_ShouldNotFallbackToHeader()
    {
        var context = new DefaultHttpContext();

        context.Request.Headers.Authorization = $"Bearer {Token}";
        context.Request.Headers["uas"] = Token;

        var delivery = CreateCookieDelivery(
            GrantKind.Session, "uas");

        GrantCredentialReader.Read(context, delivery)
            .Should().BeNull();
    }

    [Fact]
    public void Read_WhenHeaderIsMissing_ShouldNotFallbackToCookie()
    {
        var context = new DefaultHttpContext();
        context.Request.Headers.Cookie = $"uas={Token}";

        var delivery = CreateHeaderDelivery(
            GrantKind.Session, "Authorization");

        GrantCredentialReader.Read(context, delivery)
            .Should().BeNull();
    }

    [Fact]
    public void Read_WhenHeaderIsMalformed_ShouldNotFallbackToCookie()
    {
        var context = new DefaultHttpContext();

        context.Request.Headers.Authorization = "invalid-header";
        context.Request.Headers.Cookie = $"uas={Token}";

        var delivery = CreateHeaderDelivery(
            GrantKind.Session, "Authorization");

        GrantCredentialReader.Read(context, delivery)
            .Should().BeNull();
    }

    [Theory]
    [InlineData("Bearer valid-token-value")]
    [InlineData("bearer valid-token-value")]
    [InlineData("BEARER valid-token-value")]
    [InlineData("  Bearer valid-token-value  ")]
    public void ReadHeader_WhenBearerIsValid_ShouldReturnToken(
        string value)
    {
        var context = new DefaultHttpContext();
        context.Request.Headers.Authorization = value;

        GrantCredentialReader.ReadHeader(
            context,
            "Authorization",
            HeaderTokenFormat.Bearer)
            .Should().Be(Token);
    }

    [Theory]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("Bearer")]
    [InlineData("Bearer ")]
    [InlineData("Basic valid-token-value")]
    [InlineData("valid-token-value")]
    [InlineData("Bearer token with spaces")]
    [InlineData("Bearer token\tvalue")]
    [InlineData("Bearer token,value")]
    [InlineData("Bearer token1, Bearer token2")]
    public void ReadHeader_WhenBearerIsMalformed_ShouldReturnNull(
        string value)
    {
        var context = new DefaultHttpContext();
        context.Request.Headers.Authorization = value;

        GrantCredentialReader.ReadHeader(
            context,
            "Authorization",
            HeaderTokenFormat.Bearer)
            .Should().BeNull();
    }

    [Theory]
    [InlineData("valid-token-value")]
    [InlineData("  valid-token-value  ")]
    public void ReadHeader_WhenRawIsConfigured_ShouldReturnToken(
        string value)
    {
        var context = new DefaultHttpContext();
        context.Request.Headers["uat"] = value;

        GrantCredentialReader.ReadHeader(
            context,
            "uat",
            HeaderTokenFormat.Raw)
            .Should().Be(Token);
    }

    [Theory]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("Bearer valid-token-value")]
    [InlineData("token with spaces")]
    [InlineData("token\tvalue")]
    [InlineData("token,value")]
    public void ReadHeader_WhenRawIsMalformed_ShouldReturnNull(
        string value)
    {
        var context = new DefaultHttpContext();
        context.Request.Headers["uat"] = value;

        GrantCredentialReader.ReadHeader(
            context,
            "uat",
            HeaderTokenFormat.Raw)
            .Should().BeNull();
    }

    [Theory]
    [InlineData("Bearer token1", "Bearer token2")]
    [InlineData("Bearer token1", "Bearer token1")]
    [InlineData("Bearer token1", "")]
    public void ReadHeader_WhenMultipleValuesExist_ShouldReturnNull(
        string first,
        string second)
    {
        var context = new DefaultHttpContext();

        context.Request.Headers.Authorization =
            new StringValues(new[] { first, second });

        GrantCredentialReader.ReadHeader(
            context,
            "Authorization",
            HeaderTokenFormat.Bearer)
            .Should().BeNull();
    }

    [Fact]
    public void ReadHeader_WhenMultipleRawValuesExist_ShouldReturnNull()
    {
        var context = new DefaultHttpContext();

        context.Request.Headers["uat"] =
            new StringValues(new[] { "token1", "token2" });

        GrantCredentialReader.ReadHeader(
            context,
            "uat",
            HeaderTokenFormat.Raw)
            .Should().BeNull();
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData(" ")]
    public void ReadHeader_WhenNameIsInvalid_ShouldReturnNull(
        string? name)
    {
        var context = new DefaultHttpContext();

        GrantCredentialReader.ReadHeader(
            context,
            name,
            HeaderTokenFormat.Bearer)
            .Should().BeNull();
    }

    [Fact]
    public void ReadHeader_WhenFormatIsUnsupported_ShouldReturnNull()
    {
        var context = new DefaultHttpContext();
        context.Request.Headers.Authorization = $"Bearer {Token}";

        GrantCredentialReader.ReadHeader(
            context,
            "Authorization",
            (HeaderTokenFormat)999)
            .Should().BeNull();
    }

    [Fact]
    public void ReadCookie_WhenCookieIsMissing_ShouldReturnNull()
    {
        var context = new DefaultHttpContext();
        context.Request.Headers.Cookie = "other-cookie=other-value";

        GrantCredentialReader.ReadCookie(context, "uas")
            .Should().BeNull();
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData(" ")]
    public void ReadCookie_WhenNameIsInvalid_ShouldReturnNull(
        string? name)
    {
        var context = new DefaultHttpContext();

        GrantCredentialReader.ReadCookie(context, name)
            .Should().BeNull();
    }

    [Fact]
    public void ReadCookie_WhenCookieIsEmpty_ShouldReturnNull()
    {
        var context = new DefaultHttpContext();
        context.Request.Headers.Cookie = "uas=";

        GrantCredentialReader.ReadCookie(context, "uas")
            .Should().BeNull();
    }

    [Fact]
    public void ReadCookie_ShouldIgnoreUnrelatedCookies()
    {
        var context = new DefaultHttpContext();

        context.Request.Headers.Cookie =
            $"other=other-value; uas={Token}; uar=refresh-token";

        GrantCredentialReader.ReadCookie(context, "uas")
            .Should().Be(Token);
    }

    [Theory]
    [InlineData(GrantKind.Session)]
    [InlineData(GrantKind.AccessToken)]
    [InlineData(GrantKind.RefreshToken)]
    public void Read_WhenDeliveryIsDisabled_ShouldReturnNull(
        GrantKind kind)
    {
        var context = new DefaultHttpContext();

        context.Request.Headers.Cookie =
            $"uas={Token}; uat={Token}; uar={Token}";

        context.Request.Headers.Authorization = $"Bearer {Token}";

        GrantCredentialReader.Read(
            context,
            EffectiveGrantDelivery.Disabled(kind))
            .Should().BeNull();
    }

    [Fact]
    public void Read_ShouldNeverResolveCredentialFromQueryString()
    {
        var context = new DefaultHttpContext();

        context.Request.QueryString = new QueryString(
            $"?uas={Token}&sessionId={Token}&uat={Token}");

        GrantCredentialReader.Read(
            context,
            CreateCookieDelivery(GrantKind.Session, "uas"))
            .Should().BeNull();

        GrantCredentialReader.Read(
            context,
            CreateHeaderDelivery(GrantKind.Session, "uas"))
            .Should().BeNull();
    }

    [Theory]
    [InlineData("uas=token1; uas=token2")]
    [InlineData("uas=token1; uas=token1")]
    [InlineData("uas=token1; uas=")]
    [InlineData("uas=; uas=token2")]
    [InlineData("uas=token1; UAS=token2")]
    [InlineData("other=value; uas=token1; uas=token2")]
    public void ReadCookie_WhenDuplicateCredentialsExist_ShouldReturnNull(
    string cookieHeader)
    {
        var context = new DefaultHttpContext();
        context.Request.Headers.Cookie = cookieHeader;

        GrantCredentialReader.ReadCookie(context, "uas")
            .Should().BeNull();
    }

    [Fact]
    public void ReadCookie_WhenDuplicateCredentialsExistAcrossHeaders_ShouldReturnNull()
    {
        var context = new DefaultHttpContext();

        context.Request.Headers.Cookie = new StringValues(
            new[]
            {
            "uas=token1",
            "uas=token2"
            });

        GrantCredentialReader.ReadCookie(context, "uas")
            .Should().BeNull();
    }

    [Fact]
    public void ReadCookie_WhenUnrelatedCookieIsDuplicated_ShouldResolveCredential()
    {
        var context = new DefaultHttpContext();

        context.Request.Headers.Cookie =
            "other=value1; uas=valid-token; other=value2";

        GrantCredentialReader.ReadCookie(context, "uas")
            .Should().Be("valid-token");
    }

    [Fact]
    public void ReadCookie_WhenSimilarCookieNamesExist_ShouldResolveCredential()
    {
        var context = new DefaultHttpContext();

        context.Request.Headers.Cookie =
            "uas=valid-token; uas-other=other-token";

        GrantCredentialReader.ReadCookie(context, "uas")
            .Should().Be("valid-token");
    }


    private static EffectiveGrantDelivery CreateCookieDelivery(GrantKind kind, string name)
    {
        return new EffectiveGrantDelivery(
            kind,
            TokenFormat.Opaque,
            GrantDeliveryMode.Cookie,
            cookie: new UAuthCookieOptions
            {
                Name = name
            });
    }

    private static EffectiveGrantDelivery CreateHeaderDelivery(GrantKind kind, string name)
    {
        return new EffectiveGrantDelivery(
            kind,
            TokenFormat.Opaque,
            GrantDeliveryMode.Header,
            name: name,
            headerFormat: HeaderTokenFormat.Bearer);
    }
}
