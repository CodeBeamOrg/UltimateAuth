using AwesomeAssertions;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Options;
using CodeBeam.UltimateAuth.Server.Abstractions;
using CodeBeam.UltimateAuth.Server.Auth;
using CodeBeam.UltimateAuth.Server.Domain;
using CodeBeam.UltimateAuth.Server.Extensions;
using CodeBeam.UltimateAuth.Server.Infrastructure;
using CodeBeam.UltimateAuth.Server.Options;
using CodeBeam.UltimateAuth.Tests.Unit.Helpers;
using Microsoft.AspNetCore.Http;
using Moq;

namespace CodeBeam.UltimateAuth.Tests.Unit;

public sealed class SessionIdResolverTests
{
    private const UAuthApplicationProfile Profile = UAuthApplicationProfile.BlazorServer;

    private const string SessionValue = "valid-session-00000000000000000000000001";

    [Theory]
    [InlineData(UAuthMode.PureOpaque)]
    [InlineData(UAuthMode.Hybrid)]
    public async Task ResolveAsync_ShouldResolveSessionCredential(UAuthMode mode)
    {
        var expected = CreateSessionId(SessionValue);

        var (sut, context, transport) = CreateSut(
            mode,
            CreateCredential(SurrogateKind.SessionId, SessionValue));

        var result = await sut.ResolveAsync(
            context,
            TestContext.Current.CancellationToken);

        result.Should().Be(expected);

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
        var (sut, context, transport) = CreateSut(
            mode,
            CreateCredential(SurrogateKind.SessionId, SessionValue));

        var result = await sut.ResolveAsync(
            context,
            TestContext.Current.CancellationToken);

        result.Should().BeNull();

        transport.Verify(x => x.ResolveAsync(
            It.IsAny<HttpContext>(),
            It.IsAny<EffectiveSurrogateTransport>()),
            Times.Never);
    }

    [Theory]
    [InlineData(UAuthMode.PureOpaque)]
    [InlineData(UAuthMode.Hybrid)]
    public async Task ResolveAsync_WhenCredentialIsMissing_ShouldReturnNull(UAuthMode mode)
    {
        var (sut, context, transport) = CreateSut(mode, null);

        var result = await sut.ResolveAsync(
            context,
            TestContext.Current.CancellationToken);

        result.Should().BeNull();

        transport.Verify(x => x.ResolveAsync(
            context,
            It.IsAny<EffectiveSurrogateTransport>()),
            Times.Once);
    }

    [Theory]
    [InlineData(UAuthMode.PureOpaque)]
    [InlineData(UAuthMode.Hybrid)]
    public async Task ResolveAsync_WhenCredentialIsNotSession_ShouldReturnNull(UAuthMode mode)
    {
        var (sut, context, _) = CreateSut(
            mode,
            CreateCredential(
                SurrogateKind.AccessToken,
                SessionValue));

        var result = await sut.ResolveAsync(
            context,
            TestContext.Current.CancellationToken);

        result.Should().BeNull();
    }

    [Theory]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("invalid")]
    public async Task ResolveAsync_WhenSessionIdIsInvalid_ShouldReturnNull(
        string value)
    {
        var (sut, context, _) = CreateSut(
            UAuthMode.PureOpaque,
            CreateCredential(SurrogateKind.SessionId, value));

        var result = await sut.ResolveAsync(
            context,
            TestContext.Current.CancellationToken);

        result.Should().BeNull();
    }

    [Theory]
    [InlineData(UAuthMode.PureOpaque)]
    [InlineData(UAuthMode.Hybrid)]
    public async Task ResolveAsync_ShouldUseEffectiveModeAndApplicationProfile(UAuthMode mode)
    {
        var context = new DefaultHttpContext();

        var profileReader = new Mock<IApplicationProfileReader>();
        var effectiveProvider = new Mock<IEffectiveServerOptionsProvider>();
        var responseResolver = new Mock<IAuthResponseResolver>();
        var transport = new Mock<ISurrogateResolver>();

        var effective = new EffectiveUAuthServerOptions
        {
            Mode = mode,
            Options = TestServerOptions.Default()
        };

        var response = CreateResponse();

        profileReader
            .Setup(x => x.ReadAsync(context))
            .ReturnsAsync(Profile);

        effectiveProvider
            .Setup(x => x.GetEffective(context, Profile))
            .Returns(effective);

        responseResolver
            .Setup(x => x.ResolveForAuthentication(
                mode,
                Profile,
                effective))
            .Returns(response);

        transport
            .Setup(x => x.ResolveAsync(context, response.SessionIdTransport))
            .ReturnsAsync(CreateCredential(
                SurrogateKind.SessionId,
                SessionValue));

        var sut = new SessionIdResolver(
            profileReader.Object,
            effectiveProvider.Object,
            responseResolver.Object,
            transport.Object);

        var result = await sut.ResolveAsync(
            context,
            TestContext.Current.CancellationToken);

        result.Should().Be(CreateSessionId(SessionValue));

        profileReader.Verify(
            x => x.ReadAsync(context),
            Times.Once);

        effectiveProvider.Verify(
            x => x.GetEffective(context, Profile),
            Times.Once);

        responseResolver.Verify(
            x => x.ResolveForAuthentication(mode, Profile, effective),
            Times.Once);

        transport.Verify(
            x => x.ResolveAsync(context, response.SessionIdTransport),
            Times.Once);
    }

    private static (
    SessionIdResolver Sut,
    DefaultHttpContext Context,
    Mock<ISurrogateResolver> Transport)
    CreateSut(UAuthMode mode, ResolvedSurrogate? surrogate)
    {
        var context = new DefaultHttpContext();

        var profileReader = new Mock<IApplicationProfileReader>();
        var effectiveProvider = new Mock<IEffectiveServerOptionsProvider>();
        var responseResolver = new Mock<IAuthResponseResolver>();
        var transport = new Mock<ISurrogateResolver>();

        var effective = new EffectiveUAuthServerOptions
        {
            Mode = mode,
            Options = TestServerOptions.Default()
        };

        var response = CreateResponse();

        profileReader
            .Setup(x => x.ReadAsync(context))
            .ReturnsAsync(Profile);

        effectiveProvider
            .Setup(x => x.GetEffective(context, Profile))
            .Returns(effective);

        responseResolver
            .Setup(x => x.ResolveForAuthentication(
                mode,
                Profile,
                effective))
            .Returns(response);

        transport
            .Setup(x => x.ResolveAsync(
                context,
                response.SessionIdTransport))
            .ReturnsAsync(surrogate);

        var sut = new SessionIdResolver(
            profileReader.Object,
            effectiveProvider.Object,
            responseResolver.Object,
            transport.Object);

        return (sut, context, transport);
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
            EffectiveSurrogateTransport.Disabled(SurrogateKind.AccessToken),
            EffectiveSurrogateTransport.Disabled(SurrogateKind.RefreshToken),
            EffectiveRedirectResponse.Disabled);
    }

    private static ResolvedSurrogate CreateCredential(SurrogateKind kind, string value)
    {
        return new ResolvedSurrogate
        {
            Kind = kind,
            Value = value,
            TenantId = "__single__",
            Device = default!
        };
    }

    private static AuthSessionId CreateSessionId(string value)
    {
        AuthSessionId.TryCreate(value, out var id).Should().BeTrue();
        return id;
    }
}
