using AwesomeAssertions;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Options;
using CodeBeam.UltimateAuth.Server.Auth;
using CodeBeam.UltimateAuth.Server.Domain;
using CodeBeam.UltimateAuth.Server.Options;

namespace CodeBeam.UltimateAuth.Tests.Unit.Server;

public sealed class GrantDeliveryCollisionValidatorTests
{
    [Fact]
    public void Validate_WhenGrantNamesAreDistinct_ShouldPass()
    {
        var response = CreateResponse(
            Cookie(GrantKind.Session, "uas"),
            Header(GrantKind.AccessToken, "uat", "Authorization"),
            Cookie(GrantKind.RefreshToken, "uar"));

        Action act = () =>
            GrantDeliveryCollisionValidator.Validate(response);

        act.Should().NotThrow();
    }

    [Theory]
    [InlineData("token", "token")]
    [InlineData("token", "TOKEN")]
    public void Validate_WhenCookieNamesCollide_ShouldThrow(
        string sessionName,
        string refreshName)
    {
        var response = CreateResponse(
            Cookie(GrantKind.Session, sessionName),
            Header(GrantKind.AccessToken, "uat", "Authorization"),
            Cookie(GrantKind.RefreshToken, refreshName));

        Action act = () =>
            GrantDeliveryCollisionValidator.Validate(response);

        act.Should()
            .Throw<InvalidOperationException>()
            .WithMessage("*same cookie*");
    }

    [Theory]
    [InlineData("token", "token")]
    [InlineData("token", "TOKEN")]
    public void Validate_WhenResponseHeaderNamesCollide_ShouldThrow(
        string sessionName,
        string accessName)
    {
        var response = CreateResponse(
            Header(GrantKind.Session, sessionName, "uas"),
            Header(GrantKind.AccessToken, accessName, "Authorization"),
            Cookie(GrantKind.RefreshToken, "uar"));

        Action act = () =>
            GrantDeliveryCollisionValidator.Validate(response);

        act.Should()
            .Throw<InvalidOperationException>()
            .WithMessage("*same response header*");
    }

    [Theory]
    [InlineData("Authorization", "Authorization")]
    [InlineData("Authorization", "authorization")]
    public void Validate_WhenRequestHeaderNamesCollide_ShouldThrow(
        string sessionName,
        string accessName)
    {
        var response = CreateResponse(
            Header(GrantKind.Session, "uas", sessionName),
            Header(GrantKind.AccessToken, "uat", accessName),
            Cookie(GrantKind.RefreshToken, "uar"));

        Action act = () =>
            GrantDeliveryCollisionValidator.Validate(response);

        act.Should()
            .Throw<InvalidOperationException>()
            .WithMessage("*same request header*");
    }

    [Fact]
    public void Validate_WhenCookieAndHeaderShareName_ShouldPass()
    {
        var response = CreateResponse(
            Cookie(GrantKind.Session, "token"),
            Header(GrantKind.AccessToken, "token", "token"),
            Cookie(GrantKind.RefreshToken, "uar"));

        Action act = () =>
            GrantDeliveryCollisionValidator.Validate(response);

        act.Should().NotThrow();
    }

    [Fact]
    public void Validate_WhenRequestAndResponseHeadersShareName_ShouldPass()
    {
        var response = CreateResponse(
            Header(GrantKind.Session, "uas", "uat"),
            Header(GrantKind.AccessToken, "uat", "Authorization"),
            Cookie(GrantKind.RefreshToken, "uar"));

        Action act = () =>
            GrantDeliveryCollisionValidator.Validate(response);

        act.Should().NotThrow();
    }

    [Fact]
    public void Validate_ShouldIgnoreDisabledGrants()
    {
        var response = CreateResponse(
            EffectiveGrantDelivery.Disabled(GrantKind.Session),
            Header(GrantKind.AccessToken, "uat", "Authorization"),
            EffectiveGrantDelivery.Disabled(GrantKind.RefreshToken));

        Action act = () =>
            GrantDeliveryCollisionValidator.Validate(response);

        act.Should().NotThrow();
    }

    [Theory]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData(null)]
    public void Validate_WhenHeaderNameIsMissing_ShouldThrow(
        string? name)
    {
        var response = CreateResponse(
            Header(GrantKind.Session, name, "uas"),
            EffectiveGrantDelivery.Disabled(GrantKind.AccessToken),
            EffectiveGrantDelivery.Disabled(GrantKind.RefreshToken));

        Action act = () =>
            GrantDeliveryCollisionValidator.Validate(response);

        act.Should()
            .Throw<InvalidOperationException>()
            .WithMessage("*requires a valid response header name*");
    }

    private static EffectiveAuthResponse CreateResponse(
        EffectiveGrantDelivery session,
        EffectiveGrantDelivery access,
        EffectiveGrantDelivery refresh)
    {
        return new EffectiveAuthResponse(
            session,
            access,
            refresh,
            EffectiveRedirectResponse.Disabled);
    }

    private static EffectiveGrantDelivery Cookie(
        GrantKind kind,
        string name)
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

    private static EffectiveGrantDelivery Header(
        GrantKind kind,
        string? responseName,
        string? requestName)
    {
        return new EffectiveGrantDelivery(
            kind,
            TokenFormat.Opaque,
            GrantDeliveryMode.Header,
            name: responseName,
            headerFormat: HeaderTokenFormat.Bearer,
            requestHeaderName: requestName,
            requestHeaderFormat: HeaderTokenFormat.Bearer);
    }
}
