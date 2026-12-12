using AwesomeAssertions;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Server.Auth;
using CodeBeam.UltimateAuth.Server.Domain;
using CodeBeam.UltimateAuth.Server.Options;

namespace CodeBeam.UltimateAuth.Tests.Unit.Server;

public sealed class SurrogateTransportCollisionValidatorTests
{
    [Fact]
    public void Validate_WhenGrantNamesAreDistinct_ShouldPass()
    {
        var response = CreateResponse(
            Cookie(SurrogateKind.SessionId, "uas"),
            Header(SurrogateKind.AccessToken, "uat", "Authorization"),
            Cookie(SurrogateKind.RefreshToken, "uar"));

        Action act = () =>
            SurrogateTransportCollisionValidator.Validate(response);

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
            Cookie(SurrogateKind.SessionId, sessionName),
            Header(SurrogateKind.AccessToken, "uat", "Authorization"),
            Cookie(SurrogateKind.RefreshToken, refreshName));

        Action act = () =>
            SurrogateTransportCollisionValidator.Validate(response);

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
            Header(SurrogateKind.SessionId, sessionName, "uas"),
            Header(SurrogateKind.AccessToken, accessName, "Authorization"),
            Cookie(SurrogateKind.RefreshToken, "uar"));

        Action act = () =>
            SurrogateTransportCollisionValidator.Validate(response);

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
            Header(SurrogateKind.SessionId, "uas", sessionName),
            Header(SurrogateKind.AccessToken, "uat", accessName),
            Cookie(SurrogateKind.RefreshToken, "uar"));

        Action act = () =>
            SurrogateTransportCollisionValidator.Validate(response);

        act.Should()
            .Throw<InvalidOperationException>()
            .WithMessage("*same request header*");
    }

    [Fact]
    public void Validate_WhenCookieAndHeaderShareName_ShouldPass()
    {
        var response = CreateResponse(
            Cookie(SurrogateKind.SessionId, "token"),
            Header(SurrogateKind.AccessToken, "token", "token"),
            Cookie(SurrogateKind.RefreshToken, "uar"));

        Action act = () =>
            SurrogateTransportCollisionValidator.Validate(response);

        act.Should().NotThrow();
    }

    [Fact]
    public void Validate_WhenRequestAndResponseHeadersShareName_ShouldPass()
    {
        var response = CreateResponse(
            Header(SurrogateKind.SessionId, "uas", "uat"),
            Header(SurrogateKind.AccessToken, "uat", "Authorization"),
            Cookie(SurrogateKind.RefreshToken, "uar"));

        Action act = () =>
            SurrogateTransportCollisionValidator.Validate(response);

        act.Should().NotThrow();
    }

    [Fact]
    public void Validate_ShouldIgnoreDisabledGrants()
    {
        var response = CreateResponse(
            EffectiveSurrogateTransport.Disabled(SurrogateKind.SessionId),
            Header(SurrogateKind.AccessToken, "uat", "Authorization"),
            EffectiveSurrogateTransport.Disabled(SurrogateKind.RefreshToken));

        Action act = () =>
            SurrogateTransportCollisionValidator.Validate(response);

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
            Header(SurrogateKind.SessionId, name, "uas"),
            EffectiveSurrogateTransport.Disabled(SurrogateKind.AccessToken),
            EffectiveSurrogateTransport.Disabled(SurrogateKind.RefreshToken));

        Action act = () =>
            SurrogateTransportCollisionValidator.Validate(response);

        act.Should()
            .Throw<InvalidOperationException>()
            .WithMessage("*requires a valid response header name*");
    }

    private static EffectiveAuthResponse CreateResponse(
        EffectiveSurrogateTransport session,
        EffectiveSurrogateTransport access,
        EffectiveSurrogateTransport refresh)
    {
        return new EffectiveAuthResponse(
            session,
            access,
            refresh,
            EffectiveRedirectResponse.Disabled);
    }

    private static EffectiveSurrogateTransport Cookie(
        SurrogateKind kind,
        string name)
    {
        return new EffectiveSurrogateTransport(
            kind,
            TokenFormat.Opaque,
            SurrogateTransport.Cookie,
            cookie: new UAuthCookieOptions
            {
                Name = name
            });
    }

    private static EffectiveSurrogateTransport Header(
        SurrogateKind kind,
        string? responseName,
        string? requestName)
    {
        return new EffectiveSurrogateTransport(
            kind,
            TokenFormat.Opaque,
            SurrogateTransport.Header,
            name: responseName,
            headerFormat: HeaderValueFormat.Bearer,
            requestHeaderName: requestName,
            requestHeaderFormat: HeaderValueFormat.Bearer);
    }
}
