using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Errors;
using CodeBeam.UltimateAuth.Core.Events;
using CodeBeam.UltimateAuth.Server.Events;
using CodeBeam.UltimateAuth.Core.Security;
using CodeBeam.UltimateAuth.Server.Authentication;
using CodeBeam.UltimateAuth.Server.Infrastructure;

namespace CodeBeam.UltimateAuth.Server.Security;

internal sealed class AuthenticationLockoutService(
    IAuthenticationSecurityManager securityManager,
    IUserRuntimeStateProvider users,
    IAccessOrchestrator accessOrchestrator,
    UAuthEventDispatcher events,
    IClock clock)
    : IAuthenticationLockoutService
{
    public Task<AuthenticationLockoutInfo> GetAsync(AccessContext context, LockoutQueryRequest request, CancellationToken ct = default)
    {
        ValidateScope(request.Scope, request.CredentialType);

        var command = new AccessCommand<AuthenticationLockoutInfo>(
            async innerCt =>
            {
                var userKey = await RequireUserAsync(context, innerCt);

                var state = await GetStateAsync(context, userKey, request.Scope, request.CredentialType, innerCt);

                return ToInfo(state);
            });

        return accessOrchestrator.ExecuteAsync(context, command, ct);
    }

    public async Task<AuthenticationUnlockResult> UnlockAsync(AccessContext context, UnlockAuthenticationRequest request, CancellationToken ct = default)
    {
        ValidateScope(request.Scope, request.CredentialType);
        var observe = events.HasObservers<AccountUnlockedContext>();

        var command = new AccessCommand<UnlockExecution>(
            async innerCt =>
            {
                var userKey = await RequireUserAsync(context, innerCt);
                var accountScope = request.Scope == AuthenticationSecurityScope.Account;
                AuthenticationSecurityState after;
                AuthenticationSecurityState? transition = null;

                if (observe && securityManager is AuthenticationSecurityManager manager)
                {
                    var update = accountScope
                        ? await manager.MutateAccountWithOutcomeAsync(context.ResourceTenant, userKey, state => state.Unlock(), innerCt)
                        : await manager.MutateFactorWithOutcomeAsync(context.ResourceTenant, userKey, request.CredentialType!.Value, state => state.Unlock(), innerCt);
                    after = update.After;

                    if (update.Before.LockedUntil is DateTimeOffset previousExpiry &&
                        after.LockedUntil is null && previousExpiry > clock.UtcNow)
                        transition = after;
                }
                else
                {
                    after = accountScope
                        ? await securityManager.MutateAccountAsync(context.ResourceTenant, userKey, state => state.Unlock(), innerCt)
                        : await securityManager.MutateFactorAsync(context.ResourceTenant, userKey, request.CredentialType!.Value, state => state.Unlock(), innerCt);
                }

                return new UnlockExecution(new AuthenticationUnlockResult(request.Scope, request.CredentialType, State: ToInfo(after)), transition);
            });

        var execution = await accessOrchestrator.ExecuteAsync(context, command, ct);
        if (execution.Transition is { } unlocked &&
            unlocked.Tenant == context.ResourceTenant && unlocked.UserKey == context.GetTargetUserKey() &&
            AuthEventArguments.IsResourceTenant(unlocked.Tenant) && AuthEventArguments.IsSubject(unlocked.UserKey) &&
            AuthEventArguments.IsScope(unlocked.Scope, unlocked.CredentialType))
        {
            var metadata = new AuthEventMetadata(Guid.NewGuid(), clock.UtcNow);
            await events.DispatchAsync(new AccountUnlockedContext(metadata, unlocked.Tenant, unlocked.UserKey,
                unlocked.Scope, unlocked.CredentialType));
        }

        return execution.Result;
    }

    internal sealed record UnlockExecution(AuthenticationUnlockResult Result, AuthenticationSecurityState? Transition);

    private async Task<UserKey> RequireUserAsync(AccessContext context, CancellationToken ct)
    {
        var userKey = context.GetTargetUserKey();

        var user = await users.GetAsync(context.ResourceTenant, userKey, ct);

        if (user is null || !user.Exists || user.IsDeleted)
            throw new UAuthNotFoundException("user_not_found");

        return userKey;
    }

    private async Task<AuthenticationSecurityState> GetStateAsync(
        AccessContext context,
        UserKey userKey,
        AuthenticationSecurityScope scope,
        CredentialType? credentialType,
        CancellationToken ct)
    {
        if (scope == AuthenticationSecurityScope.Account)
        {
            return await securityManager.GetOrCreateAccountAsync(context.ResourceTenant, userKey, ct);
        }

        return await securityManager.GetOrCreateFactorAsync(context.ResourceTenant, userKey, credentialType!.Value, ct);
    }

    private static AuthenticationLockoutInfo ToInfo(AuthenticationSecurityState state)
    {
        return new AuthenticationLockoutInfo(
            state.Scope,
            state.CredentialType,
            state.IsLocked(DateTimeOffset.UtcNow),
            state.FailedAttempts,
            state.LastFailedAt,
            state.LockedUntil,
            state.RequiresReauthentication,
            state.SecurityVersion);
    }

    private static void ValidateScope(AuthenticationSecurityScope scope, CredentialType? credentialType)
    {
        if (scope == AuthenticationSecurityScope.Account && credentialType is null)
            return;

        if (scope == AuthenticationSecurityScope.Factor && credentialType is CredentialType type && Enum.IsDefined(type))
            return;

        throw new UAuthValidationException("invalid_authentication_lockout_scope");
    }
}
