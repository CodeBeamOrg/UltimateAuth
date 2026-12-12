using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Server.Options;
using CodeBeam.UltimateAuth.Server.RateLimiting;
using Microsoft.AspNetCore.Http;

namespace CodeBeam.UltimateAuth.Server.Auth;

internal static class UAuthValidationRequirementResolver
{
    public static UAuthValidationRequirement Resolve(HttpContext context, UAuthMode mode, UAuthValidationOptions options, bool includeValidateEndpoint = false)
    {
        var endpoint = context.GetEndpoint();

        var id = endpoint?.Metadata.GetMetadata<UAuthRateLimitMetadata>()?.Endpoint;

        if (id is { } value && IsIndependentFlow(value))
            return UAuthValidationRequirement.Standard;

        if (id == UAuthEndpoint.Validate && !includeValidateEndpoint)
            return UAuthValidationRequirement.Standard;

        var baseline = id is { } classified
            ? UAuthEndpointValidationClassification.Get(classified, mode)
            : UAuthValidationRequirement.Standard;

        if (id is { } configuredEndpoint && options.Endpoints.TryGetValue(configuredEndpoint, out var configured))
        {
            baseline = configured;
        }

        var explicitMinimum = endpoint?.Metadata
            .GetMetadata<UAuthRequireAuthenticationMetadata>()?
            .Requirement ?? UAuthValidationRequirement.Standard;

        var frameworkMinimum = mode == UAuthMode.SemiHybrid && id is { } builtIn
            ? Minimum(builtIn)
            : UAuthValidationRequirement.Standard;

        return Max(Max(baseline, options.Default), Max(explicitMinimum, frameworkMinimum));
    }

    public static UAuthValidationRequirement Max(UAuthValidationRequirement a, UAuthValidationRequirement b)
        => (int)a >= (int)b ? a : b;

    private static UAuthValidationRequirement Minimum(UAuthEndpoint endpoint)
        => endpoint switch
        {
            UAuthEndpoint.Logout
                or UAuthEndpoint.LogoutOthersSelf
                or UAuthEndpoint.RevokeOtherChains
                or UAuthEndpoint.RevokeAllMyChains
                or UAuthEndpoint.GetMyChains
                or UAuthEndpoint.GetMyChainDetail
                or UAuthEndpoint.RevokeMyChain
                    => UAuthValidationRequirement.HubValidated,

            _ => UAuthValidationRequirement.Standard
        };

    private static bool IsIndependentFlow(UAuthEndpoint endpoint)
        => endpoint is
            UAuthEndpoint.Login
            or UAuthEndpoint.TryLogin
            or UAuthEndpoint.Refresh
            or UAuthEndpoint.PkceAuthorize
            or UAuthEndpoint.PkceComplete
            or UAuthEndpoint.PkceTryComplete
            or UAuthEndpoint.CredentialResetBeginAnonymous
            or UAuthEndpoint.CredentialResetCompleteAnonymous
            or UAuthEndpoint.CheckIdentifierAvailability
            or UAuthEndpoint.UserCreateAnonymous
            or UAuthEndpoint.AntiforgeryToken
            or UAuthEndpoint.PasswordPolicy
            or UAuthEndpoint.LoginTransport
            or UAuthEndpoint.HubEntry;
}
