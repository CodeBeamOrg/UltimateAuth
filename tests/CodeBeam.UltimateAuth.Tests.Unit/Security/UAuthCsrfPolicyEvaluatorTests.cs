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
    [InlineData(GrantKind.Session)]
    [InlineData(GrantKind.AccessToken)]
    [InlineData(GrantKind.RefreshToken)]
    public void RequiresProtection_WhenAnyGrantUsesCookie_ShouldReturnTrue(
        GrantKind cookieGrant)
    {
        var response = CreateResponse(
            sessionMode: cookieGrant == GrantKind.Session
                ? GrantDeliveryMode.Cookie
                : GrantDeliveryMode.Header,
            accessMode: cookieGrant == GrantKind.AccessToken
                ? GrantDeliveryMode.Cookie
                : GrantDeliveryMode.Header,
            refreshMode: cookieGrant == GrantKind.RefreshToken
                ? GrantDeliveryMode.Cookie
                : GrantDeliveryMode.Header);

        var flow = AuthFlowTestFactory.New(response: response);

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
            GrantDeliveryMode.Header,
            GrantDeliveryMode.Header,
            GrantDeliveryMode.Header);

        var flow = AuthFlowTestFactory.New(response: response);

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
            GrantDeliveryMode.None,
            GrantDeliveryMode.None,
            GrantDeliveryMode.None);

        var flow = AuthFlowTestFactory.New(response: response);

        var sut = new UAuthCsrfPolicyEvaluator();

        sut.RequiresProtection(flow, operation)
            .Should().BeFalse();
    }

    [Fact]
    public void RequiresProtection_WhenAccessTokenUsesHeaderAndRefreshUsesCookie_ShouldReturnTrue()
    {
        var response = CreateResponse(
            GrantDeliveryMode.None,
            GrantDeliveryMode.Header,
            GrantDeliveryMode.Cookie);

        var flow = AuthFlowTestFactory.New(response: response);

        var sut = new UAuthCsrfPolicyEvaluator();

        sut.RequiresProtection(
            flow,
            UAuthCsrfOperation.AuthenticatedMutation)
            .Should().BeTrue();
    }

    private static EffectiveAuthResponse CreateResponse(
        GrantDeliveryMode sessionMode,
        GrantDeliveryMode accessMode,
        GrantDeliveryMode refreshMode)
    {
        return new EffectiveAuthResponse(
            CreateDelivery(GrantKind.Session, sessionMode, "uas"),
            CreateDelivery(GrantKind.AccessToken, accessMode, "uat"),
            CreateDelivery(GrantKind.RefreshToken, refreshMode, "uar"),
            EffectiveRedirectResponse.Disabled);
    }

    private static EffectiveGrantDelivery CreateDelivery(
        GrantKind kind,
        GrantDeliveryMode mode,
        string name)
    {
        return new EffectiveGrantDelivery(
            kind,
            TokenFormat.Opaque,
            mode,
            name: name,
            headerFormat: HeaderTokenFormat.Bearer,
            cookie: mode == GrantDeliveryMode.Cookie
                ? new UAuthCookieOptions { Name = name }
                : null);
    }
}
