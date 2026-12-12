using CodeBeam.UltimateAuth.Core.Domain;

namespace CodeBeam.UltimateAuth.Server.Auth;

internal sealed record UAuthRequireAuthenticationMetadata(UAuthValidationRequirement Requirement = UAuthValidationRequirement.Standard);
