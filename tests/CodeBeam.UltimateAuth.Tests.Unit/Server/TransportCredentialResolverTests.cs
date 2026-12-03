using AwesomeAssertions;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Defaults;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.Server.Abstractions;
using CodeBeam.UltimateAuth.Server.Auth;
using CodeBeam.UltimateAuth.Server.Domain;
using CodeBeam.UltimateAuth.Server.Extensions;
using CodeBeam.UltimateAuth.Server.Infrastructure;
using CodeBeam.UltimateAuth.Server.Options;
using CodeBeam.UltimateAuth.Tests.Unit.Helpers;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Moq;

namespace CodeBeam.UltimateAuth.Tests.Unit.Server;

public sealed class TransportCredentialResolverTests
{
    private const string SessionToken = "session-token-value";
    private const string AccessToken = "access-token-value";
    private const string RefreshToken = "refresh-token-value";

    [Theory]
    [InlineData(UAuthMode.PureOpaque, SurrogateKind.SessionId, SessionToken)]
    [InlineData(UAuthMode.Hybrid, SurrogateKind.SessionId, SessionToken)]
    [InlineData(UAuthMode.SemiHybrid, SurrogateKind.AccessToken, AccessToken)]
    [InlineData(UAuthMode.PureJwt, SurrogateKind.AccessToken, AccessToken)]
    public async Task ResolveAsync_ShouldSelectPrimaryCredentialAccordingToMode(
        UAuthMode mode,
        SurrogateKind expectedKind,
        string expectedValue)
    {
        var context = CreateContext();
        var device = TestDevice.DefaultDeviceInfo();

        var deviceResolver = new Mock<IDeviceResolver>(MockBehavior.Strict);

        deviceResolver
            .Setup(x => x.ResolveAsync(context))
            .ReturnsAsync(device);

        using var services = new ServiceCollection()
            .AddSingleton(deviceResolver.Object)
            .BuildServiceProvider();

        context.RequestServices = services;

        context.Request.Headers.Cookie =
            $"uas={SessionToken}; uar={RefreshToken}";

        context.Request.Headers.Authorization =
            $"Bearer {AccessToken}";

        var sut = CreateSut();

        var result = await sut.ResolvePrimaryAsync(
            context,
            mode,
            CreateResponse());

        result.Should().NotBeNull();
        result!.Kind.Should().Be(expectedKind);
        result.Value.Should().Be(expectedValue);
        result.TenantId.Should().Be(TenantKey.Single.Value);
        result.Device.Should().Be(device);

        deviceResolver.Verify(
            x => x.ResolveAsync(context),
            Times.Once);
    }

    [Theory]
    [InlineData(UAuthMode.PureOpaque)]
    [InlineData(UAuthMode.Hybrid)]
    public async Task ResolveAsync_WhenSessionIsMissing_ShouldNotFallbackToAccessToken(
        UAuthMode mode)
    {
        var context = CreateContext();

        context.Request.Headers.Authorization =
            $"Bearer {AccessToken}";

        var sut = CreateSut();

        var result = await sut.ResolvePrimaryAsync(
            context,
            mode,
            CreateResponse());

        result.Should().BeNull();
    }

    [Theory]
    [InlineData(UAuthMode.SemiHybrid)]
    [InlineData(UAuthMode.PureJwt)]
    public async Task ResolveAsync_WhenAccessTokenIsMissing_ShouldNotFallbackToSession(
        UAuthMode mode)
    {
        var context = CreateContext();

        context.Request.Headers.Cookie =
            $"uas={SessionToken}";

        var sut = CreateSut();

        var result = await sut.ResolvePrimaryAsync(
            context,
            mode,
            CreateResponse());

        result.Should().BeNull();
    }

    [Theory]
    [InlineData(UAuthMode.PureOpaque)]
    [InlineData(UAuthMode.Hybrid)]
    [InlineData(UAuthMode.SemiHybrid)]
    [InlineData(UAuthMode.PureJwt)]
    public async Task ResolveAsync_ShouldNeverUseRefreshTokenAsPrimaryCredential(
        UAuthMode mode)
    {
        var context = CreateContext();

        context.Request.Headers.Cookie =
            $"uar={RefreshToken}";

        var sut = CreateSut();

        var result = await sut.ResolvePrimaryAsync(
            context,
            mode,
            CreateResponse());

        result.Should().BeNull();
    }

    [Theory]
    [InlineData(UAuthMode.PureOpaque)]
    [InlineData(UAuthMode.Hybrid)]
    [InlineData(UAuthMode.SemiHybrid)]
    [InlineData(UAuthMode.PureJwt)]
    public async Task ResolveAsync_WhenPrimaryDeliveryIsDisabled_ShouldReturnNull(
        UAuthMode mode)
    {
        var context = CreateContext();

        context.Request.Headers.Cookie =
            $"uas={SessionToken}; uar={RefreshToken}";

        context.Request.Headers.Authorization =
            $"Bearer {AccessToken}";

        var response = new EffectiveAuthResponse(
            EffectiveSurrogateTransport.Disabled(SurrogateKind.SessionId),
            EffectiveSurrogateTransport.Disabled(SurrogateKind.AccessToken),
            EffectiveSurrogateTransport.Disabled(SurrogateKind.RefreshToken),
            EffectiveRedirectResponse.Disabled);

        var sut = CreateSut();

        var result = await sut.ResolvePrimaryAsync(
            context,
            mode,
            response);

        result.Should().BeNull();
    }

    [Theory]
    [InlineData(UAuthMode.SemiHybrid)]
    [InlineData(UAuthMode.PureJwt)]
    public async Task ResolveAsync_WhenAccessTokenIsMalformed_ShouldNotFallbackToSession(
        UAuthMode mode)
    {
        var context = CreateContext();

        context.Request.Headers.Authorization =
            "Basic invalid-token";

        context.Request.Headers.Cookie =
            $"uas={SessionToken}";

        var sut = CreateSut();

        var result = await sut.ResolvePrimaryAsync(
            context,
            mode,
            CreateResponse());

        result.Should().BeNull();
    }

    [Fact]
    public async Task ResolveAsync_WhenSessionUsesHeader_ShouldResolveConfiguredHeader()
    {
        var context = CreateContext();
        var device = TestDevice.DefaultDeviceInfo();

        var deviceResolver = new Mock<IDeviceResolver>();

        deviceResolver
            .Setup(x => x.ResolveAsync(context))
            .ReturnsAsync(device);

        using var services = new ServiceCollection()
            .AddSingleton(deviceResolver.Object)
            .BuildServiceProvider();

        context.RequestServices = services;

        context.Request.Headers["X-Session"] = SessionToken;
        context.Request.Headers.Cookie = "uas=wrong-token";

        var response = new EffectiveAuthResponse(
            new EffectiveSurrogateTransport(
                SurrogateKind.SessionId,
                TokenFormat.Opaque,
                SurrogateTransport.Header,
                name: "X-Session",
                headerFormat: HeaderValueFormat.Raw),
            EffectiveSurrogateTransport.Disabled(SurrogateKind.AccessToken),
            EffectiveSurrogateTransport.Disabled(SurrogateKind.RefreshToken),
            EffectiveRedirectResponse.Disabled);

        var sut = CreateSut();

        var result = await sut.ResolvePrimaryAsync(
            context,
            UAuthMode.PureOpaque,
            response);

        result.Should().NotBeNull();
        result!.Kind.Should().Be(SurrogateKind.SessionId);
        result.Value.Should().Be(SessionToken);
    }

    [Fact]
    public async Task ResolveAsync_WhenAccessTokenUsesCookie_ShouldResolveConfiguredCookie()
    {
        var context = CreateContext();
        var device = TestDevice.DefaultDeviceInfo();

        var deviceResolver = new Mock<IDeviceResolver>();

        deviceResolver
            .Setup(x => x.ResolveAsync(context))
            .ReturnsAsync(device);

        using var services = new ServiceCollection()
            .AddSingleton(deviceResolver.Object)
            .BuildServiceProvider();

        context.RequestServices = services;

        context.Request.Headers.Cookie =
            $"uat={AccessToken}";

        context.Request.Headers.Authorization =
            "Bearer wrong-token";

        var response = new EffectiveAuthResponse(
            EffectiveSurrogateTransport.Disabled(SurrogateKind.SessionId),
            new EffectiveSurrogateTransport(
                SurrogateKind.AccessToken,
                TokenFormat.Jwt,
                SurrogateTransport.Cookie,
                cookie: new UAuthCookieOptions
                {
                    Name = "uat"
                }),
            EffectiveSurrogateTransport.Disabled(SurrogateKind.RefreshToken),
            EffectiveRedirectResponse.Disabled);

        var sut = CreateSut();

        var result = await sut.ResolvePrimaryAsync(
            context,
            UAuthMode.PureJwt,
            response);

        result.Should().NotBeNull();
        result!.Kind.Should().Be(SurrogateKind.AccessToken);
        result.Value.Should().Be(AccessToken);
    }

    private static SurrogateResolver CreateSut()
    {
        return new SurrogateResolver();
    }

    private static DefaultHttpContext CreateContext()
    {
        var context = new DefaultHttpContext();

        context.Items[UAuthConstants.HttpItems.TenantContextKey] =
            UAuthTenantContext.Resolved(TenantKey.Single);

        return context;
    }

    private static EffectiveAuthResponse CreateResponse()
    {
        return new EffectiveAuthResponse(
            new EffectiveSurrogateTransport(
                SurrogateKind.SessionId,
                TokenFormat.Opaque,
                SurrogateTransport.Cookie,
                cookie: new UAuthCookieOptions
                {
                    Name = "uas"
                }),
            new EffectiveSurrogateTransport(
                SurrogateKind.AccessToken,
                TokenFormat.Jwt,
                SurrogateTransport.Header,
                name: "uat",
                headerFormat: HeaderValueFormat.Raw,
                requestHeaderName: "Authorization",
                requestHeaderFormat: HeaderValueFormat.Bearer),
            new EffectiveSurrogateTransport(
                SurrogateKind.RefreshToken,
                TokenFormat.Opaque,
                SurrogateTransport.Cookie,
                cookie: new UAuthCookieOptions
                {
                    Name = "uar"
                }),
            EffectiveRedirectResponse.Disabled);
    }
}
