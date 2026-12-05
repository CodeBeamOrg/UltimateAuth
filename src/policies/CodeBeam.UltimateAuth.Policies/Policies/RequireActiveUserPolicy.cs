using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Defaults;

namespace CodeBeam.UltimateAuth.Policies;

internal sealed class RequireActiveUserPolicy : IAccessPolicy
{
    private readonly IUserRuntimeStateProvider _runtime;

    public RequireActiveUserPolicy(IUserRuntimeStateProvider runtime)
    {
        _runtime = runtime;
    }

    public async ValueTask<AccessDecision> DecideAsync(AccessContext context, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        if (context.ActorUserKey is null)
            return AccessDecision.Deny("missing_actor");

        var state = await _runtime.GetAsync(context.ActorTenant, context.ActorUserKey.Value, ct);

        if (state is null || !state.Exists || state.IsDeleted)
        {
            return AccessDecision.Deny("user_not_found");
        }

        if (AllowedForInactive.Contains(context.Action))
            return AccessDecision.Allow();

        return state.IsActive
            ? AccessDecision.Allow()
            : AccessDecision.Deny("user_not_active");
    }

    public bool AppliesTo(AccessContext context)
    {
        if (!context.IsAuthenticated || context.IsSystemActor)
            return false;

        if (context.Action.EndsWith(".anonymous"))
            return false;

        return true;
    }

    private static readonly string[] AllowedForInactive =
    {
        UAuthActions.Users.ChangeStatusSelf,
    };
}
