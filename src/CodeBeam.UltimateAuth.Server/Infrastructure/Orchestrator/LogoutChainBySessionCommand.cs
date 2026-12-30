using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;

namespace CodeBeam.UltimateAuth.Server.Infrastructure;

internal sealed record LogoutChainBySessionCommand(AuthSessionId SessionId, UserKey? AuthenticatedUserKey) : ISessionCommand<UserKey?>
{
    public async Task<UserKey?> ExecuteAsync(AuthContext context, ISessionIssuer issuer, CancellationToken ct)
    {
        // Authority evaluates the flow session. Bind the requested resource to that same proof.
        if (context.Session is not { State: SessionState.Active, UserKey: UserKey subject, ChainId: SessionChainId expectedChain } session ||
            session.SessionId != SessionId || expectedChain.IsUnassigned ||
            (AuthenticatedUserKey is UserKey flowUser && flowUser != subject))
            return null;

        var chainId = await issuer.GetChainIdBySessionAsync(context.Tenant, SessionId, ct);
        if (chainId != expectedChain)
            return null;

        return await issuer.LogoutChainAsync(context.Tenant, expectedChain, context.At, ct) ? subject : null;
    }
}
