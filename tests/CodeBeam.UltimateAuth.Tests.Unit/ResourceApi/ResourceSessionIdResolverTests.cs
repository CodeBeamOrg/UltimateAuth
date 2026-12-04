using AwesomeAssertions;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Defaults;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Options;
using CodeBeam.UltimateAuth.Server.Auth;
using CodeBeam.UltimateAuth.Server.Domain;
using CodeBeam.UltimateAuth.Server.Extensions;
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
                SurrogateKind.SessionId,
                sessionId.Value));

        var result = await sut.ResolveAsync(
            context,
            TestContext.Current.CancellationToken);

        result.Should().Be(sessionId);

        transport.Verify(x => x.ResolveAsync(
            context,
            It.IsAny<EffectiveSurrogateTransport>()),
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
                SurrogateKind.AccessToken,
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
                SurrogateKind.SessionId,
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
            deliveryMode: SurrogateTransport.Cookie,
            cookieName: "custom-resource-session");

        await sut.ResolveAsync(
            context,
            TestContext.Current.CancellationToken);

        transport.Verify(x => x.ResolveAsync(
            context,
            It.Is<EffectiveSurrogateTransport>(t =>
                t.Mode == SurrogateTransport.Cookie &&
                t.Kind == SurrogateKind.SessionId &&
                t.TokenFormat == TokenFormat.Opaque &&
                t.Cookie != null &&
                t.Cookie.Name == "custom-resource-session")),
            Times.Once);

        transport.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(UAuthMode.PureOpaque)]
    [InlineData(UAuthMode.Hybrid)]
    public async Task ResolveAsync_WhenHeaderIsConfigured_ShouldUseAuthorizationBearer(UAuthMode mode)
    {
        var (sut, context, transport) = CreateSut(
            mode,
            deliveryMode: SurrogateTransport.Header);

        await sut.ResolveAsync(
            context,
            TestContext.Current.CancellationToken);

        transport.Verify(x => x.ResolveAsync(
            context,
            It.Is<EffectiveSurrogateTransport>(t =>
                t.Kind == SurrogateKind.SessionId &&
                t.TokenFormat == TokenFormat.Opaque &&
                t.Mode == SurrogateTransport.Header &&
                t.RequestHeaderName == "Authorization" &&
                t.RequestHeaderFormat == HeaderValueFormat.Bearer)),
            Times.Once);

        transport.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData(UAuthMode.PureOpaque)]
    [InlineData(UAuthMode.Hybrid)]
    public async Task ResolveAsync_ShouldResolveOnlySessionIdSurrogate(UAuthMode mode)
    {
        var (sut, context, transport) = CreateSut(mode);

        await sut.ResolveAsync(
            context,
            TestContext.Current.CancellationToken);

        transport.Verify(x => x.ResolveAsync(
            context,
            It.Is<EffectiveSurrogateTransport>(t =>
                t.Kind == SurrogateKind.SessionId &&
                t.TokenFormat == TokenFormat.Opaque)),
            Times.Once);

        transport.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task ResolveAsync_WhenCancelled_ShouldThrowBeforeResolvingCredential()
    {
        var (sut, context, transport) = CreateSut(UAuthMode.PureOpaque);

        using var cancellation = new CancellationTokenSource();
        cancellation.Cancel();

        Func<Task> act = async () =>
        {
            await sut.ResolveAsync(context, cancellation.Token);
        };

        await act.Should().ThrowAsync<OperationCanceledException>();

        transport.VerifyNoOtherCalls();
    }

    private static (
        ResourceSessionIdResolver Sut,
        DefaultHttpContext Context,
        Mock<ISurrogateResolver> Transport)
        CreateSut(
            UAuthMode mode,
            ResolvedSurrogate? credential = null,
            SurrogateTransport deliveryMode = SurrogateTransport.Cookie,
            string cookieName = UAuthConstants.Cookies.SessionId)
    {
        var context = new DefaultHttpContext();

        var options = new UAuthResourceApiOptions();

        options.Auth.Mode = mode;
        options.Auth.SessionId.Mode = deliveryMode;
        options.Auth.SessionId.CookieName = cookieName;

        var wrappedOptions = Options.Create(options);

        var modeProvider = new ResourceApiAuthModeProvider(
            wrappedOptions,
            Mock.Of<IEffectiveAuthModeResolver>());

        var transport = new Mock<ISurrogateResolver>(
            MockBehavior.Strict);

        transport
            .Setup(x => x.ResolveAsync(
                context,
                It.IsAny<EffectiveSurrogateTransport>()))
            .ReturnsAsync(credential);

        var sut = new ResourceSessionIdResolver(
            modeProvider,
            wrappedOptions,
            transport.Object);

        return (sut, context, transport);
    }

    private static ResolvedSurrogate CreateCredential(SurrogateKind kind, string value)
    {
        return new ResolvedSurrogate
        {
            Kind = kind,
            Value = value,
            TenantId = "__single__",
            Device = TestDevice.DefaultDeviceInfo()
        };
    }
}
