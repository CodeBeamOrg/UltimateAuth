using AwesomeAssertions;
using CodeBeam.UltimateAuth.Core;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Options;
using CodeBeam.UltimateAuth.Server.Auth;
using CodeBeam.UltimateAuth.Server.Domain;
using CodeBeam.UltimateAuth.Server.Infrastructure;
using CodeBeam.UltimateAuth.Server.Options;
using CodeBeam.UltimateAuth.Server.ResourceApi;
using CodeBeam.UltimateAuth.Tests.Unit.Helpers;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;
using Moq;

namespace CodeBeam.UltimateAuth.Tests.Unit.Server;

public sealed class ResourceSessionIdResolverTests
{
    [Theory]
    [InlineData(UAuthMode.PureOpaque)]
    [InlineData(UAuthMode.Hybrid)]
    public async Task ResolveAsync_WhenSessionBasedMode_ShouldResolveSession(UAuthMode mode)
    {
        var sessionId = TestIds.Session("resource-session");

        var (sut, context, transport) = CreateSut(
            mode,
            CreateCredential(
                TransportCredentialKind.Session,
                sessionId.Value));

        var result = await sut.ResolveAsync(
            context,
            TestContext.Current.CancellationToken);

        result.Should().Be(sessionId);

        transport.Verify(x => x.ResolveAsync(
            context,
            mode,
            It.IsAny<EffectiveAuthResponse>()),
            Times.Once);
    }

    [Theory]
    [InlineData(UAuthMode.PureJwt)]
    [InlineData(UAuthMode.SemiHybrid)]
    public async Task ResolveAsync_WhenJwtBasedMode_ShouldNotResolveSession(UAuthMode mode)
    {
        var (sut, context, transport) = CreateSut(mode);

        var result = await sut.ResolveAsync(
            context,
            TestContext.Current.CancellationToken);

        result.Should().BeNull();

        transport.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(UAuthMode.PureOpaque)]
    [InlineData(UAuthMode.Hybrid)]
    public async Task ResolveAsync_WhenCredentialIsMissing_ShouldReturnNull(UAuthMode mode)
    {
        var (sut, context, _) = CreateSut(mode);

        var result = await sut.ResolveAsync(
            context,
            TestContext.Current.CancellationToken);

        result.Should().BeNull();
    }

    [Theory]
    [InlineData(UAuthMode.PureOpaque)]
    [InlineData(UAuthMode.Hybrid)]
    public async Task ResolveAsync_WhenCredentialIsAccessToken_ShouldReturnNull(UAuthMode mode)
    {
        var sessionId = TestIds.Session("resource-session");

        var (sut, context, _) = CreateSut(
            mode,
            CreateCredential(
                TransportCredentialKind.AccessToken,
                sessionId.Value));

        var result = await sut.ResolveAsync(
            context,
            TestContext.Current.CancellationToken);

        result.Should().BeNull();
    }

    [Theory]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("invalid")]
    public async Task ResolveAsync_WhenSessionIdIsInvalid_ShouldReturnNull(string value)
    {
        var (sut, context, _) = CreateSut(
            UAuthMode.PureOpaque,
            CreateCredential(
                TransportCredentialKind.Session,
                value));

        var result = await sut.ResolveAsync(
            context,
            TestContext.Current.CancellationToken);

        result.Should().BeNull();
    }

    [Theory]
    [InlineData(UAuthMode.PureOpaque)]
    [InlineData(UAuthMode.Hybrid)]
    public async Task ResolveAsync_ShouldUseConfiguredSessionCookie(UAuthMode mode)
    {
        var (sut, context, transport) = CreateSut(
            mode,
            deliveryMode: GrantDeliveryMode.Cookie,
            cookieName: "custom-resource-session");

        await sut.ResolveAsync(
            context,
            TestContext.Current.CancellationToken);

        transport.Verify(x => x.ResolveAsync(
            context,
            mode,
            It.Is<EffectiveAuthResponse>(response =>
                response.SessionIdDelivery.Mode ==
                    GrantDeliveryMode.Cookie &&
                response.SessionIdDelivery.Kind ==
                    GrantKind.Session &&
                response.SessionIdDelivery.TokenFormat ==
                    TokenFormat.Opaque &&
                response.SessionIdDelivery.Cookie != null &&
                response.SessionIdDelivery.Cookie.Name ==
                    "custom-resource-session")),
            Times.Once);
    }

    [Theory]
    [InlineData(UAuthMode.PureOpaque)]
    [InlineData(UAuthMode.Hybrid)]
    public async Task ResolveAsync_WhenHeaderIsConfigured_ShouldUseAuthorizationBearer(UAuthMode mode)
    {
        var (sut, context, transport) = CreateSut(
            mode,
            deliveryMode: GrantDeliveryMode.Header);

        await sut.ResolveAsync(
            context,
            TestContext.Current.CancellationToken);

        transport.Verify(x => x.ResolveAsync(
            context,
            mode,
            It.Is<EffectiveAuthResponse>(response =>
                response.SessionIdDelivery.Mode ==
                    GrantDeliveryMode.Header &&
                response.SessionIdDelivery.RequestHeaderName ==
                    "Authorization" &&
                response.SessionIdDelivery.RequestHeaderFormat ==
                    HeaderTokenFormat.Bearer)),
            Times.Once);
    }

    [Theory]
    [InlineData(UAuthMode.PureOpaque)]
    [InlineData(UAuthMode.Hybrid)]
    public async Task ResolveAsync_ShouldDisableNonSessionGrants(UAuthMode mode)
    {
        var (sut, context, transport) = CreateSut(mode);

        await sut.ResolveAsync(
            context,
            TestContext.Current.CancellationToken);

        transport.Verify(x => x.ResolveAsync(
            context,
            mode,
            It.Is<EffectiveAuthResponse>(response =>
                response.AccessTokenDelivery.Mode ==
                    GrantDeliveryMode.None &&
                response.RefreshTokenDelivery.Mode ==
                    GrantDeliveryMode.None)),
            Times.Once);
    }

    [Fact]
    public async Task ResolveAsync_WhenCancelled_ShouldThrowBeforeResolvingCredential()
    {
        var (sut, context, transport) =
            CreateSut(UAuthMode.PureOpaque);

        using var cancellation = new CancellationTokenSource();
        cancellation.Cancel();

        Func<Task> act = async () =>
        {
            await sut.ResolveAsync(
                context,
                cancellation.Token);
        };

        await act.Should()
            .ThrowAsync<OperationCanceledException>();

        transport.VerifyNoOtherCalls();
    }

    private static (
        ResourceSessionIdResolver Sut,
        DefaultHttpContext Context,
        Mock<ITransportCredentialResolver> Transport)
        CreateSut(
            UAuthMode mode,
            TransportCredential? credential = null,
            GrantDeliveryMode deliveryMode = GrantDeliveryMode.Cookie,
            string cookieName = "uas")
    {
        var context = new DefaultHttpContext();

        var options = new UAuthResourceApiOptions();

        options.Auth.Mode = mode;
        options.Auth.Session.DeliveryMode = deliveryMode;
        options.Auth.Session.CookieName = cookieName;

        var wrappedOptions = Options.Create(options);

        var modeProvider = new ResourceApiAuthModeProvider(
            wrappedOptions,
            Mock.Of<IEffectiveAuthModeResolver>());

        var transport = new Mock<ITransportCredentialResolver>(
            MockBehavior.Strict);

        transport
            .Setup(x => x.ResolveAsync(
                context,
                mode,
                It.IsAny<EffectiveAuthResponse>()))
            .ReturnsAsync(credential);

        var sut = new ResourceSessionIdResolver(
            modeProvider,
            wrappedOptions,
            transport.Object);

        return (sut, context, transport);
    }

    private static TransportCredential CreateCredential(TransportCredentialKind kind, string value)
    {
        return new TransportCredential
        {
            Kind = kind,
            Value = value,
            TenantId = "__single__",
            Device = TestDevice.DefaultDeviceInfo()
        };
    }
}
