using CodeBeam.UltimateAuth.Core;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Server.Abstractions;

namespace CodeBeam.UltimateAuth.Server.Services;

internal sealed class UAuthSessionValidator : ISessionValidator
{
    private readonly ISessionLineageValidator _lineageValidator;
    private readonly IUserClaimsProvider _claimsProvider;

    public UAuthSessionValidator(ISessionLineageValidator lineageValidator, IUserClaimsProvider claimsProvider)
    {
        _lineageValidator = lineageValidator;
        _claimsProvider = claimsProvider;
    }

    public async Task<SessionValidationResult> ValidateSessionAsync(SessionValidationContext context, CancellationToken ct = default)
    {
        var result = await _lineageValidator.ValidateAsync(context, SessionCredentialPurpose.Opaque, ct);

        if (!result.IsValid ||
            result.UserKey is not UserKey userKey ||
            result.SessionId is not AuthSessionId sessionId ||
            result.ChainId is not SessionChainId chainId ||
            result.RootId is not SessionRootId rootId ||
            result.AuthenticatedAt is not DateTimeOffset authenticatedAt)
        {
            return result.IsValid
                ? SessionValidationResult.Invalid(SessionState.Invalid)
                : result;
        }

        var claims = await _claimsProvider.GetClaimsAsync(context.Tenant, userKey, ct);

        return SessionValidationResult.Active(context.Tenant, userKey, sessionId, chainId, rootId, claims, authenticatedAt, result.BoundDeviceId, result.UserStatus);
    }
}
