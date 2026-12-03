using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Server.Auth;
using CodeBeam.UltimateAuth.Server.Options;
using CodeBeam.UltimateAuth.Server.RateLimiting;
using Microsoft.AspNetCore.Http;

namespace CodeBeam.UltimateAuth.Tests.Unit;

public class UAuthValidationRequirementResolverTests
{
    private const UAuthValidationRequirement Standard = UAuthValidationRequirement.Standard;
    private const UAuthValidationRequirement HubValidated = UAuthValidationRequirement.HubValidated;

    private static DefaultHttpContext CreateContext(UAuthEndpoint? endpoint = null, UAuthValidationRequirement? explicitMinimum = null)
    {
        var context = new DefaultHttpContext();
        var metadata = new List<object>();

        if (endpoint.HasValue)
        {
            metadata.Add(UAuthEndpointClassification.Get(endpoint.Value));
        }

        if (explicitMinimum.HasValue)
        {
            metadata.Add(new UAuthRequireAuthenticationMetadata(explicitMinimum.Value));
        }

        context.SetEndpoint(new Endpoint(
            _ => Task.CompletedTask, new EndpointMetadataCollection(metadata), "Test endpoint"));

        return context;
    }

    private static UAuthValidationOptions CreateOptions(
        UAuthValidationRequirement defaultRequirement = Standard,
        UAuthEndpoint? endpoint = null,
        UAuthValidationRequirement endpointRequirement = Standard)
    {
        var options = new UAuthValidationOptions
        {
            Default = defaultRequirement
        };

        if (endpoint.HasValue)
        {
            options.Endpoints[endpoint.Value] = endpointRequirement;
        }

        return options;
    }

    [Fact]
    public void MissingEndpoint_ShouldUseStandard()
    {
        var result = UAuthValidationRequirementResolver.Resolve(new DefaultHttpContext(), UAuthMode.SemiHybrid, CreateOptions());
        Assert.Equal(Standard, result);
    }

    [Fact]
    public void MissingEndpoint_ShouldHonorGlobalDefault()
    {
        var result = UAuthValidationRequirementResolver.Resolve(
            new DefaultHttpContext(),
            UAuthMode.SemiHybrid,
            CreateOptions(HubValidated));

        Assert.Equal(HubValidated, result);
    }

    [Fact]
    public void UnclassifiedEndpoint_ShouldUseStandard()
    {
        var result = UAuthValidationRequirementResolver.Resolve(
            CreateContext(),
            UAuthMode.SemiHybrid,
            CreateOptions());

        Assert.Equal(Standard, result);
    }

    [Fact]
    public void UnclassifiedEndpoint_ShouldHonorExplicitMinimum()
    {
        var result = UAuthValidationRequirementResolver.Resolve(
            CreateContext(explicitMinimum: HubValidated),
            UAuthMode.SemiHybrid,
            CreateOptions());

        Assert.Equal(HubValidated, result);
    }

    [Theory]
    [InlineData(UAuthEndpoint.GetMyIdentifiers, Standard)]
    [InlineData(UAuthEndpoint.ProfileGetSelf, Standard)]
    [InlineData(UAuthEndpoint.GetMyRoles, Standard)]
    [InlineData(UAuthEndpoint.GetMyPermissions, Standard)]
    [InlineData(UAuthEndpoint.AuthorizationCheck, Standard)]
    [InlineData(UAuthEndpoint.ProfileUpdateSelf, HubValidated)]
    [InlineData(UAuthEndpoint.CredentialChangeSelf, HubValidated)]
    [InlineData(UAuthEndpoint.AssignRole, HubValidated)]
    public void SemiHybrid_ShouldUseEndpointClassification(
        UAuthEndpoint endpoint,
        UAuthValidationRequirement expected)
    {
        var result = UAuthValidationRequirementResolver.Resolve(
            CreateContext(endpoint),
            UAuthMode.SemiHybrid,
            CreateOptions());

        Assert.Equal(expected, result);
    }

    [Theory]
    [InlineData(UAuthMode.PureOpaque)]
    [InlineData(UAuthMode.Hybrid)]
    [InlineData(UAuthMode.PureJwt)]
    public void OtherModes_ShouldNotUseSemiHybridClassification(
        UAuthMode mode)
    {
        var result = UAuthValidationRequirementResolver.Resolve(
            CreateContext(UAuthEndpoint.ProfileUpdateSelf),
            mode,
            CreateOptions());

        Assert.Equal(Standard, result);
    }

    [Fact]
    public void EndpointOverride_ShouldRaiseRequirement()
    {
        const UAuthEndpoint endpoint =
            UAuthEndpoint.GetMyIdentifiers;

        var result = UAuthValidationRequirementResolver.Resolve(
            CreateContext(endpoint),
            UAuthMode.SemiHybrid,
            CreateOptions(
                endpoint: endpoint,
                endpointRequirement: HubValidated));

        Assert.Equal(HubValidated, result);
    }

    [Fact]
    public void EndpointOverride_ShouldLowerNonMandatoryRequirement()
    {
        const UAuthEndpoint endpoint =
            UAuthEndpoint.ProfileUpdateSelf;

        var result = UAuthValidationRequirementResolver.Resolve(
            CreateContext(endpoint),
            UAuthMode.SemiHybrid,
            CreateOptions(
                endpoint: endpoint,
                endpointRequirement: Standard));

        Assert.Equal(Standard, result);
    }

    [Fact]
    public void EndpointOverride_ShouldNotAffectOtherEndpoints()
    {
        var result = UAuthValidationRequirementResolver.Resolve(
            CreateContext(UAuthEndpoint.GetMyIdentifiers),
            UAuthMode.SemiHybrid,
            CreateOptions(
                endpoint: UAuthEndpoint.ProfileGetSelf,
                endpointRequirement: HubValidated));

        Assert.Equal(Standard, result);
    }

    [Fact]
    public void GlobalDefault_ShouldPreventLowerEndpointOverride()
    {
        const UAuthEndpoint endpoint =
            UAuthEndpoint.GetMyIdentifiers;

        var result = UAuthValidationRequirementResolver.Resolve(
            CreateContext(endpoint),
            UAuthMode.SemiHybrid,
            CreateOptions(
                HubValidated,
                endpoint,
                Standard));

        Assert.Equal(HubValidated, result);
    }

    [Fact]
    public void ExplicitMinimum_ShouldPreventLowerEndpointOverride()
    {
        const UAuthEndpoint endpoint =
            UAuthEndpoint.GetMyIdentifiers;

        var result = UAuthValidationRequirementResolver.Resolve(
            CreateContext(endpoint, HubValidated),
            UAuthMode.SemiHybrid,
            CreateOptions(
                endpoint: endpoint,
                endpointRequirement: Standard));

        Assert.Equal(HubValidated, result);
    }

    [Fact]
    public void ExplicitStandard_ShouldNotLowerClassification()
    {
        var result = UAuthValidationRequirementResolver.Resolve(
            CreateContext(
                UAuthEndpoint.ProfileUpdateSelf,
                Standard),
            UAuthMode.SemiHybrid,
            CreateOptions());

        Assert.Equal(HubValidated, result);
    }

    [Theory]
    [InlineData(UAuthEndpoint.Logout)]
    [InlineData(UAuthEndpoint.LogoutOthersSelf)]
    [InlineData(UAuthEndpoint.RevokeOtherChains)]
    [InlineData(UAuthEndpoint.RevokeAllMyChains)]
    [InlineData(UAuthEndpoint.GetMyChains)]
    [InlineData(UAuthEndpoint.GetMyChainDetail)]
    [InlineData(UAuthEndpoint.RevokeMyChain)]
    public void MandatorySemiHybridEndpoints_CannotBeDowngraded(
        UAuthEndpoint endpoint)
    {
        var result = UAuthValidationRequirementResolver.Resolve(
            CreateContext(endpoint, Standard),
            UAuthMode.SemiHybrid,
            CreateOptions(
                Standard,
                endpoint,
                Standard));

        Assert.Equal(HubValidated, result);
    }

    [Theory]
    [InlineData(UAuthMode.PureOpaque)]
    [InlineData(UAuthMode.Hybrid)]
    [InlineData(UAuthMode.PureJwt)]
    public void FrameworkMinimum_ShouldBeSemiHybridSpecific(
        UAuthMode mode)
    {
        var result = UAuthValidationRequirementResolver.Resolve(
            CreateContext(UAuthEndpoint.Logout),
            mode,
            CreateOptions());

        Assert.Equal(Standard, result);
    }

    [Theory]
    [InlineData(UAuthEndpoint.Login)]
    [InlineData(UAuthEndpoint.TryLogin)]
    [InlineData(UAuthEndpoint.Refresh)]
    [InlineData(UAuthEndpoint.PkceAuthorize)]
    [InlineData(UAuthEndpoint.PkceComplete)]
    [InlineData(UAuthEndpoint.PkceTryComplete)]
    [InlineData(UAuthEndpoint.CredentialResetBeginAnonymous)]
    [InlineData(UAuthEndpoint.CredentialResetCompleteAnonymous)]
    [InlineData(UAuthEndpoint.CheckIdentifierAvailability)]
    [InlineData(UAuthEndpoint.UserCreateAnonymous)]
    [InlineData(UAuthEndpoint.AntiforgeryToken)]
    [InlineData(UAuthEndpoint.PasswordPolicy)]
    [InlineData(UAuthEndpoint.LoginTransport)]
    [InlineData(UAuthEndpoint.HubEntry)]
    public void IndependentFlows_ShouldIgnoreProtectedRequestRequirements(
        UAuthEndpoint endpoint)
    {
        var result = UAuthValidationRequirementResolver.Resolve(
            CreateContext(endpoint, HubValidated),
            UAuthMode.SemiHybrid,
            CreateOptions(
                HubValidated,
                endpoint,
                HubValidated),
            includeValidateEndpoint: true);

        Assert.Equal(Standard, result);
    }

    [Fact]
    public void ValidateEndpoint_ShouldBeExcludedByDefault()
    {
        var result = UAuthValidationRequirementResolver.Resolve(
            CreateContext(
                UAuthEndpoint.Validate,
                HubValidated),
            UAuthMode.SemiHybrid,
            CreateOptions(
                HubValidated,
                UAuthEndpoint.Validate,
                HubValidated));

        Assert.Equal(Standard, result);
    }

    [Fact]
    public void ValidateEndpoint_WhenIncluded_ShouldHonorGlobalDefault()
    {
        var result = UAuthValidationRequirementResolver.Resolve(
            CreateContext(UAuthEndpoint.Validate),
            UAuthMode.SemiHybrid,
            CreateOptions(HubValidated),
            includeValidateEndpoint: true);

        Assert.Equal(HubValidated, result);
    }

    [Fact]
    public void ValidateEndpoint_WhenIncluded_ShouldHonorEndpointOverride()
    {
        var result = UAuthValidationRequirementResolver.Resolve(
            CreateContext(UAuthEndpoint.Validate),
            UAuthMode.SemiHybrid,
            CreateOptions(
                endpoint: UAuthEndpoint.Validate,
                endpointRequirement: HubValidated),
            includeValidateEndpoint: true);

        Assert.Equal(HubValidated, result);
    }

    [Fact]
    public void ValidateEndpoint_WhenIncluded_ShouldDefaultToStandard()
    {
        var result = UAuthValidationRequirementResolver.Resolve(
            CreateContext(UAuthEndpoint.Validate),
            UAuthMode.SemiHybrid,
            CreateOptions(),
            includeValidateEndpoint: true);

        Assert.Equal(Standard, result);
    }

    [Theory]
    [InlineData(Standard, Standard, Standard)]
    [InlineData(Standard, HubValidated, HubValidated)]
    [InlineData(HubValidated, Standard, HubValidated)]
    [InlineData(HubValidated, HubValidated, HubValidated)]
    public void Max_ShouldReturnStrongerRequirement(
        UAuthValidationRequirement first,
        UAuthValidationRequirement second,
        UAuthValidationRequirement expected)
    {
        var result = UAuthValidationRequirementResolver.Max(
            first,
            second);

        Assert.Equal(expected, result);
    }
}
