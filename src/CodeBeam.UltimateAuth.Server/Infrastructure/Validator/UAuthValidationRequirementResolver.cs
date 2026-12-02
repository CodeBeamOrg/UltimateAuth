using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Server.Options;
using CodeBeam.UltimateAuth.Server.RateLimiting;

namespace CodeBeam.UltimateAuth.Server.Infrastructure;

internal static class UAuthValidationRequirementResolver
{
    public static UAuthValidationRequirement Resolve(
        UAuthValidationOptions options,
        UAuthEndpoint? endpoint,
        UAuthValidationRequirement frameworkDefault,
        UAuthValidationRequirement frameworkMinimum,
        UAuthValidationRequirement endpointMinimum)
    {
        var requirement = frameworkDefault;

        if (endpoint is { } value && options.Endpoints.TryGetValue(value, out var configured))
        {
            requirement = configured;
        }

        return Max(Max(requirement, options.Default), Max(frameworkMinimum, endpointMinimum));
    }

    private static UAuthValidationRequirement Max(UAuthValidationRequirement first, UAuthValidationRequirement second)
    {
        return (int)first >= (int)second
            ? first
            : second;
    }
}
