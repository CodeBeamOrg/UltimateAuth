using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Events;
using CodeBeam.UltimateAuth.Server.Auth;

namespace CodeBeam.UltimateAuth.Server.Events;

internal static class LogoutEventPublication
{
    public static Task PublishAsync(UAuthEventDispatcher? events, IClock clock, AuthFlowContext flow, UserKey subject)
    {
        if (events is null || !events.HasObservers<UserLoggedOutContext>() ||
            !AuthEventArguments.IsResourceTenant(flow.Tenant) ||
            !AuthEventArguments.IsSubject(subject) || !Enum.IsDefined(flow.EffectiveMode))
            return Task.CompletedTask;

        var metadata = new AuthEventMetadata(Guid.NewGuid(), clock.UtcNow);
        return events.DispatchAsync(new UserLoggedOutContext(metadata, flow.Tenant, subject, flow.EffectiveMode));
    }
}
