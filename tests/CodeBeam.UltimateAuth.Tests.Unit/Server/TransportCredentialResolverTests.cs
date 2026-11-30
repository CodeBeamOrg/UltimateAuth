using AwesomeAssertions;
using CodeBeam.UltimateAuth.Core;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Defaults;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.Core.Options;
using CodeBeam.UltimateAuth.Server.Abstractions;
using CodeBeam.UltimateAuth.Server.Auth;
using CodeBeam.UltimateAuth.Server.Domain;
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
    [InlineData(UAuthMode.PureOpaque, TransportCredentialKind.Session, SessionToken)]
    [InlineData(UAuthMode.Hybrid, TransportCredentialKind.Session, SessionToken)]
    [InlineData(UAuthMode.SemiHybrid, TransportCredentialKind.AccessToken, AccessToken)]
    [InlineData(UAuthMode.PureJwt, TransportCredentialKind.AccessToken, AccessToken)]
    public async Task ResolveAsync_ShouldSelectPrimaryCredentialAccordingToMode(
        UAuthMode mode,
        TransportCredentialKind expectedKind,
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

        var result = await sut.ResolveAsync(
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

        var result = await sut.ResolveAsync(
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

        var result = await sut.ResolveAsync(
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

        var result = await sut.ResolveAsync(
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
            EffectiveGrantDelivery.Disabled(GrantKind.Session),
            EffectiveGrantDelivery.Disabled(GrantKind.AccessToken),
            EffectiveGrantDelivery.Disabled(GrantKind.RefreshToken),
            EffectiveRedirectResponse.Disabled);

        var sut = CreateSut();

        var result = await sut.ResolveAsync(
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

        var result = await sut.ResolveAsync(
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
            new EffectiveGrantDelivery(
                GrantKind.Session,
                TokenFormat.Opaque,
                GrantDeliveryMode.Header,
                name: "X-Session",
                headerFormat: HeaderTokenFormat.Raw),
            EffectiveGrantDelivery.Disabled(GrantKind.AccessToken),
            EffectiveGrantDelivery.Disabled(GrantKind.RefreshToken),
            EffectiveRedirectResponse.Disabled);

        var sut = CreateSut();

        var result = await sut.ResolveAsync(
            context,
            UAuthMode.PureOpaque,
            response);

        result.Should().NotBeNull();
        result!.Kind.Should().Be(TransportCredentialKind.Session);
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
            EffectiveGrantDelivery.Disabled(GrantKind.Session),
            new EffectiveGrantDelivery(
                GrantKind.AccessToken,
                TokenFormat.Jwt,
                GrantDeliveryMode.Cookie,
                cookie: new UAuthCookieOptions
                {
                    Name = "uat"
                }),
            EffectiveGrantDelivery.Disabled(GrantKind.RefreshToken),
            EffectiveRedirectResponse.Disabled);

        var sut = CreateSut();

        var result = await sut.ResolveAsync(
            context,
            UAuthMode.PureJwt,
            response);

        result.Should().NotBeNull();
        result!.Kind.Should().Be(TransportCredentialKind.AccessToken);
        result.Value.Should().Be(AccessToken);
    }

    [Fact]
    public async Task ResolveAsync_WhenModeIsUnsupported_ShouldThrow()
    {
        var context = CreateContext();
        var sut = CreateSut();

        Func<Task> act = async () =>
        {
            await sut.ResolveAsync(
                context,
                (UAuthMode)999,
                CreateResponse());
        };

        await act.Should().ThrowAsync<InvalidOperationException>();
    }

    private static TransportCredentialResolver CreateSut()
    {
        return new TransportCredentialResolver(
            new PrimaryTokenResolver());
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
            new EffectiveGrantDelivery(
                GrantKind.Session,
                TokenFormat.Opaque,
                GrantDeliveryMode.Cookie,
                cookie: new UAuthCookieOptions
                {
                    Name = "uas"
                }),
            new EffectiveGrantDelivery(
                GrantKind.AccessToken,
                TokenFormat.Jwt,
                GrantDeliveryMode.Header,
                name: "uat",
                headerFormat: HeaderTokenFormat.Raw,
                requestHeaderName: "Authorization",
                requestHeaderFormat: HeaderTokenFormat.Bearer),
            new EffectiveGrantDelivery(
                GrantKind.RefreshToken,
                TokenFormat.Opaque,
                GrantDeliveryMode.Cookie,
                cookie: new UAuthCookieOptions
                {
                    Name = "uar"
                }),
            EffectiveRedirectResponse.Disabled);
    }
}
