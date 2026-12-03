using AwesomeAssertions;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Options;
using CodeBeam.UltimateAuth.Server.Auth;
using CodeBeam.UltimateAuth.Server.Domain;
using CodeBeam.UltimateAuth.Server.Infrastructure;
using CodeBeam.UltimateAuth.Server.Options;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;

namespace CodeBeam.UltimateAuth.Tests.Unit;

public class CredentialInfrastructureTests
{
    [Theory]
    [InlineData("token", "Bearer token")]
    [InlineData("abc123", "Bearer abc123")]
    public void Header_builder_should_format_bearer_tokens(
        string raw,
        string expected)
    {
        var builder = new UAuthHeaderPolicyBuilder();
        var delivery = HeaderDelivery(HeaderValueFormat.Bearer);

        builder.BuildHeaderValue(raw, delivery, null!)
            .Should().Be(expected);
    }

    [Fact]
    public void Header_builder_should_preserve_raw_tokens()
    {
        var builder = new UAuthHeaderPolicyBuilder();
        var delivery = HeaderDelivery(HeaderValueFormat.Raw);

        builder.BuildHeaderValue("raw-token", delivery, null!)
            .Should().Be("raw-token");
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public void Header_builder_should_reject_empty_values(string? value)
    {
        var builder = new UAuthHeaderPolicyBuilder();
        var delivery = HeaderDelivery(HeaderValueFormat.Bearer);

        Action act = () =>
            builder.BuildHeaderValue(value!, delivery, null!);

        act.Should()
            .Throw<ArgumentException>()
            .WithParameterName("rawValue");
    }

    [Fact]
    public void Header_builder_should_reject_unsupported_format()
    {
        var builder = new UAuthHeaderPolicyBuilder();

        var delivery = HeaderDelivery((HeaderValueFormat)999);

        Action act = () =>
            builder.BuildHeaderValue("token", delivery, null!);

        act.Should()
            .Throw<InvalidOperationException>()
            .WithMessage("*Unsupported header token format*");
    }

    [Theory]
    [InlineData(SurrogateTransport.None)]
    [InlineData(SurrogateTransport.Cookie)]
    [InlineData(SurrogateTransport.Body)]
    public void Header_builder_should_reject_non_header_delivery(
        SurrogateTransport mode)
    {
        var builder = new UAuthHeaderPolicyBuilder();

        var delivery = new EffectiveSurrogateTransport(
            kind: SurrogateKind.AccessToken,
            tokenFormat: TokenFormat.Jwt,
            mode: mode,
            headerFormat: HeaderValueFormat.Bearer);

        Action act = () =>
            builder.BuildHeaderValue("token", delivery, null!);

        act.Should()
            .Throw<InvalidOperationException>();
    }

    private static EffectiveSurrogateTransport HeaderDelivery(HeaderValueFormat format)
    {
        return new EffectiveSurrogateTransport(
            kind: SurrogateKind.AccessToken,
            tokenFormat: TokenFormat.Jwt,
            mode: SurrogateTransport.Header,
            name: "Authorization",
            headerFormat: format);
    }
}
