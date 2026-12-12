using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Server.Options;
using CodeBeam.UltimateAuth.Server.RateLimiting;

namespace CodeBeam.UltimateAuth.Tests.Unit;

public class UAuthValidationOptionsValidatorTests
{
    private readonly UAuthValidationOptionsValidator _sut = new();

    [Fact]
    public void DefaultOptions_ShouldPass()
    {
        var result = _sut.Validate(
            null,
            new UAuthServerOptions());

        Assert.True(result.Succeeded);
    }

    [Fact]
    public void MissingValidationOptions_ShouldFail()
    {
        var options = new UAuthServerOptions
        {
            Validation = null!
        };

        var result = _sut.Validate(null, options);

        Assert.True(result.Failed);
        Assert.Equal(
            "Validation options are required.",
            result.FailureMessage);
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(1)]
    [InlineData(999)]
    public void InvalidDefaultRequirement_ShouldFail(int value)
    {
        var options = new UAuthServerOptions();

        options.Validation.Default =
            (UAuthValidationRequirement)value;

        var result = _sut.Validate(null, options);

        Assert.True(result.Failed);
        Assert.Equal(
            "Validation.Default is invalid.",
            result.FailureMessage);
    }

    [Fact]
    public void MissingEndpointDictionary_ShouldFail()
    {
        var options = new UAuthServerOptions();

        options.Validation.Endpoints = null!;

        var result = _sut.Validate(null, options);

        Assert.True(result.Failed);
        Assert.Equal(
            "Validation.Endpoints cannot be null.",
            result.FailureMessage);
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(999)]
    public void InvalidEndpoint_ShouldFail(int value)
    {
        var options = new UAuthServerOptions();
        var endpoint = (UAuthEndpoint)value;

        options.Validation.Endpoints[endpoint] =
            UAuthValidationRequirement.Standard;

        var result = _sut.Validate(null, options);

        Assert.True(result.Failed);
        Assert.Equal(
            $"Invalid endpoint: {endpoint}.",
            result.FailureMessage);
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(1)]
    [InlineData(999)]
    public void InvalidEndpointRequirement_ShouldFail(int value)
    {
        var options = new UAuthServerOptions();

        options.Validation.Endpoints[UAuthEndpoint.Logout] =
            (UAuthValidationRequirement)value;

        var result = _sut.Validate(null, options);

        Assert.True(result.Failed);
        Assert.Equal(
            "Invalid validation requirement for Logout.",
            result.FailureMessage);
    }

    [Theory]
    [InlineData(UAuthValidationRequirement.Standard)]
    [InlineData(UAuthValidationRequirement.HubValidated)]
    public void ValidDefaultAndEndpointRequirements_ShouldPass(
        UAuthValidationRequirement requirement)
    {
        var options = new UAuthServerOptions();

        options.Validation.Default = requirement;

        foreach (var endpoint in Enum.GetValues<UAuthEndpoint>())
        {
            options.Validation.Endpoints[endpoint] =
                requirement;
        }

        var result = _sut.Validate(null, options);

        Assert.True(result.Succeeded);
    }

    [Fact]
    public void MixedEndpointRequirements_ShouldPass()
    {
        var options = new UAuthServerOptions();

        options.Validation.Endpoints[
            UAuthEndpoint.GetMyIdentifiers] =
                UAuthValidationRequirement.Standard;

        options.Validation.Endpoints[
            UAuthEndpoint.CredentialChangeSelf] =
                UAuthValidationRequirement.HubValidated;

        var result = _sut.Validate(null, options);

        Assert.True(result.Succeeded);
    }

    [Fact]
    public void InvalidEntryAfterValidEntry_ShouldFail()
    {
        var options = new UAuthServerOptions();

        options.Validation.Endpoints[UAuthEndpoint.Validate] =
            UAuthValidationRequirement.Standard;

        options.Validation.Endpoints[UAuthEndpoint.Logout] =
            (UAuthValidationRequirement)999;

        var result = _sut.Validate(null, options);

        Assert.True(result.Failed);
        Assert.Equal(
            "Invalid validation requirement for Logout.",
            result.FailureMessage);
    }
}
