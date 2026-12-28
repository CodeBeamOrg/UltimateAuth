using AwesomeAssertions;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Options;
using CodeBeam.UltimateAuth.Server.Auth;
using CodeBeam.UltimateAuth.Server.Domain;
using CodeBeam.UltimateAuth.Server.Options;
using CodeBeam.UltimateAuth.Server.Security;
using CodeBeam.UltimateAuth.Tests.Unit.Helpers;

namespace CodeBeam.UltimateAuth.Tests.Unit.Server;

public sealed class UAuthCsrfPolicyEvaluatorTests
{
    [Theory]
    [InlineData(UAuthCsrfOperation.Login)]
    [InlineData(UAuthCsrfOperation.PkceCompletion)]
    [InlineData(UAuthCsrfOperation.AuthenticatedMutation)]
    public void RequiresProtection_WhenAuthenticationUsesCookie_ShouldReturnTrue(UAuthCsrfOperation operation)
    {
        UAuthCsrfPolicyEvaluator.RequiresProtection(operation, usesAuthenticationCookie: true).Should().BeTrue();
    }

    [Theory]
    [InlineData(UAuthCsrfOperation.Login)]
    [InlineData(UAuthCsrfOperation.PkceCompletion)]
    [InlineData(UAuthCsrfOperation.AuthenticatedMutation)]
    public void RequiresProtection_WhenAuthenticationDoesNotUseCookie_ShouldReturnFalse(UAuthCsrfOperation operation)
    {
        UAuthCsrfPolicyEvaluator.RequiresProtection(operation, usesAuthenticationCookie: false).Should().BeFalse();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void RequiresProtection_WhenOperationIsUnknown_ShouldFailClosed(bool usesAuthenticationCookie)
    {
        var operation = (UAuthCsrfOperation)999;

        UAuthCsrfPolicyEvaluator.RequiresProtection(operation, usesAuthenticationCookie).Should().BeTrue();
    }

    [Theory]
    [InlineData(SurrogateKind.SessionId)]
    [InlineData(SurrogateKind.AccessToken)]
    [InlineData(SurrogateKind.RefreshToken)]
    public void RequiresProtection_WhenAnyGrantUsesCookie_ShouldReturnTrue(
        SurrogateKind cookieGrant)
    {
        var response = CreateResponse(
            sessionMode: cookieGrant == SurrogateKind.SessionId
                ? SurrogateTransport.Cookie
                : SurrogateTransport.Header,
            accessMode: cookieGrant == SurrogateKind.AccessToken
                ? SurrogateTransport.Cookie
                : SurrogateTransport.Header,
            refreshMode: cookieGrant == SurrogateKind.RefreshToken
                ? SurrogateTransport.Cookie
                : SurrogateTransport.Header);

        var flow = AuthFlowTestFactory.CreateLogin(isAuthenticated: true, response: response);

        var sut = new UAuthCsrfPolicyEvaluator();

        sut.RequiresProtection(
            flow,
            UAuthCsrfOperation.AuthenticatedMutation)
            .Should().BeTrue();
    }

    [Theory]
    [InlineData(UAuthCsrfOperation.Login)]
    [InlineData(UAuthCsrfOperation.PkceCompletion)]
    [InlineData(UAuthCsrfOperation.AuthenticatedMutation)]
    public void RequiresProtection_WhenAllGrantsUseHeader_ShouldReturnFalse(
        UAuthCsrfOperation operation)
    {
        var response = CreateResponse(
            SurrogateTransport.Header,
            SurrogateTransport.Header,
            SurrogateTransport.Header);

        var flow = AuthFlowTestFactory.CreateLogin(isAuthenticated: true, response: response);

        var sut = new UAuthCsrfPolicyEvaluator();

        sut.RequiresProtection(flow, operation)
            .Should().BeFalse();
    }

    [Theory]
    [InlineData(UAuthCsrfOperation.Login)]
    [InlineData(UAuthCsrfOperation.PkceCompletion)]
    [InlineData(UAuthCsrfOperation.AuthenticatedMutation)]
    public void RequiresProtection_WhenAllGrantsAreDisabled_ShouldReturnFalse(
        UAuthCsrfOperation operation)
    {
        var response = CreateResponse(
            SurrogateTransport.None,
            SurrogateTransport.None,
            SurrogateTransport.None);

        var flow = AuthFlowTestFactory.CreateLogin(isAuthenticated: true, response: response);

        var sut = new UAuthCsrfPolicyEvaluator();

        sut.RequiresProtection(flow, operation)
            .Should().BeFalse();
    }

    [Fact]
    public void RequiresProtection_WhenAccessTokenUsesHeaderAndRefreshUsesCookie_ShouldReturnTrue()
    {
        var response = CreateResponse(
            SurrogateTransport.None,
            SurrogateTransport.Header,
            SurrogateTransport.Cookie);

        var flow = AuthFlowTestFactory.CreateLogin(isAuthenticated: true, response: response);

        var sut = new UAuthCsrfPolicyEvaluator();

        sut.RequiresProtection(
            flow,
            UAuthCsrfOperation.AuthenticatedMutation)
            .Should().BeTrue();
    }

    private static EffectiveAuthResponse CreateResponse(
        SurrogateTransport sessionMode,
        SurrogateTransport accessMode,
        SurrogateTransport refreshMode)
    {
        return new EffectiveAuthResponse(
            CreateDelivery(SurrogateKind.SessionId, sessionMode, "uas"),
            CreateDelivery(SurrogateKind.AccessToken, accessMode, "uat"),
            CreateDelivery(SurrogateKind.RefreshToken, refreshMode, "uar"),
            EffectiveRedirectResponse.Disabled);
    }

    private static EffectiveSurrogateTransport CreateDelivery(
        SurrogateKind kind,
        SurrogateTransport mode,
        string name)
    {
        return new EffectiveSurrogateTransport(
            kind,
            TokenFormat.Opaque,
            mode,
            name: name,
            headerFormat: HeaderValueFormat.Bearer,
            cookie: mode == SurrogateTransport.Cookie
                ? new UAuthCookieOptions { Name = name }
                : null);
    }
}
