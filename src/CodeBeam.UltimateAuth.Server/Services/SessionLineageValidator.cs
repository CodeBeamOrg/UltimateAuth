using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Server.Abstractions;

namespace CodeBeam.UltimateAuth.Server.Services;

internal sealed class SessionLineageValidator : ISessionLineageValidator
{
    private readonly ISessionStoreFactory _storeFactory;
    private readonly IUserRuntimeStateProvider _users;

    public SessionLineageValidator(ISessionStoreFactory storeFactory, IUserRuntimeStateProvider users)
    {
        _storeFactory = storeFactory;
        _users = users;
    }

    public async Task<SessionValidationResult> ValidateAsync(SessionValidationContext context, SessionIdPurpose expectedPurpose, CancellationToken ct = default)
    {
        var options = context.SessionOptions
            ?? throw new InvalidOperationException("Session options are required for lineage validation.");

        var store = _storeFactory.Create(context.Tenant);

        var session = await store.GetSessionAsync(context.SessionId, ct);

        if (session is null || session.CredentialPurpose != expectedPurpose)
        {
            return SessionValidationResult.Invalid(SessionState.NotFound, sessionId: context.SessionId);
        }

        if (session.Tenant != context.Tenant || session.SessionId != context.SessionId)
        {
            return SessionValidationResult.Invalid(SessionState.SecurityMismatch);
        }

        var state = session.GetState(context.Now);

        if (state != SessionState.Active)
        {
            return SessionValidationResult.Invalid(state, session.UserKey, session.SessionId, session.ChainId);
        }

        var chain = await store.GetChainAsync(session.ChainId, ct);

        if (chain is null || chain.IsRevoked)
        {
            return SessionValidationResult.Invalid(SessionState.Revoked, session.UserKey, session.SessionId, session.ChainId);
        }

        var chainState = chain.GetState(context.Now, options.IdleTimeout);

        if (chainState != SessionState.Active)
        {
            return SessionValidationResult.Invalid(chainState, session.UserKey, session.SessionId, session.ChainId);
        }

        if (chain.ChainId != session.ChainId || chain.Tenant != context.Tenant || chain.UserKey != session.UserKey)
        {
            return SessionValidationResult.Invalid(SessionState.SecurityMismatch);
        }

        if (chain.ActiveSessionId != session.SessionId)
        {
            return SessionValidationResult.Invalid(SessionState.Revoked, session.UserKey, session.SessionId, session.ChainId);
        }

        var root = await store.GetActiveRootByUserAsync(session.UserKey, ct);

        if (root is null)
        {
            return SessionValidationResult.Invalid(SessionState.Revoked);
        }

        if (root.IsRevoked)
        {
            return SessionValidationResult.Invalid(SessionState.Revoked, session.UserKey, session.SessionId, session.ChainId, root.RootId);
        }

        if (root.RootId != chain.RootId ||
            root.Tenant != context.Tenant ||
            root.UserKey != session.UserKey ||
            root.SecurityVersion != session.SecurityVersionAtCreation)
        {
            return SessionValidationResult.Invalid(SessionState.SecurityMismatch, session.UserKey, session.SessionId, session.ChainId, root.RootId);
        }

        var owner = await _users.GetAsync(context.Tenant, session.UserKey, ct);

        if (owner is null || !owner.Exists || owner.IsDeleted)
        {
            return SessionValidationResult.Invalid(SessionState.Revoked, session.UserKey, session.SessionId, session.ChainId, root.RootId);
        }

        if (owner.SecurityVersion != root.OwnerSecurityVersion)
        {
            return SessionValidationResult.Invalid(SessionState.SecurityMismatch, session.UserKey, session.SessionId, session.ChainId, root.RootId);
        }

        var deviceMismatch =
            !chain.Device.HasDeviceId ||
            !context.Device.HasDeviceId ||
            !Equals(chain.Device.DeviceId, context.Device.DeviceId);

        var requireDeviceMatch = options.DeviceMismatchBehavior == DeviceMismatchBehavior.Reject;

        // TODO: Implement device mismatch behavior based on options, e.g., allow, reject or rebind.
        if (deviceMismatch && requireDeviceMatch)
        {
            return SessionValidationResult.Invalid(SessionState.DeviceMismatch, session.UserKey, session.SessionId, chain.ChainId, root.RootId);
        }

        return SessionValidationResult.Active(context.Tenant, session.UserKey, session.SessionId, chain.ChainId, root.RootId,
                                              ClaimsSnapshot.Empty, session.CreatedAt, chain.Device.DeviceId);
    }
}
