using CodeBeam.UltimateAuth.Client.Options;
using CodeBeam.UltimateAuth.Server.Domain;
using CodeBeam.UltimateAuth.Server.Options;
using Microsoft.Extensions.Options;

namespace CodeBeam.UltimateAuth.IdentityLab.Services;

public sealed record LabSessionDiagnosticsPolicy(
    TimeSpan SessionLifetime,
    TimeSpan? TouchInterval,
    TimeSpan? IdleTimeout,
    TimeSpan? MaxLifetime,
    bool SlidingExpiration,
    bool BackgroundRefreshEnabled,
    bool ProactiveRefreshEnabled,
    bool ReactiveRefreshEnabled,
    TimeSpan? AutoRefreshInterval,
    TimeSpan RefreshBeforeExpiration,
    int? MaxDevices,
    IReadOnlyDictionary<string, int> DeviceTypeLimits,
    DeviceLimitBehavior DeviceLimitBehavior);

public sealed class LabSessionDiagnosticsPolicyService(IOptions<UAuthServerOptions> serverOptions, IOptions<UAuthClientOptions> clientOptions)
{
    public LabSessionDiagnosticsPolicy Get()
    {
        var session = serverOptions.Value.Session;
        var token = serverOptions.Value.Token;
        var autoRefresh = clientOptions.Value.AutoRefresh;

        return new LabSessionDiagnosticsPolicy(
            token.SessionIdLifetime,
            session.TouchInterval,
            session.IdleTimeout,
            session.MaxLifetime,
            session.SlidingExpiration,
            autoRefresh.Background,
            autoRefresh.Proactive,
            autoRefresh.Reactive,
            autoRefresh.Interval,
            autoRefresh.RefreshBeforeExpiration,
            serverOptions.Value.DeviceLimits.MaxDevices,
            new Dictionary<string, int>(
                serverOptions.Value.DeviceLimits.TypeLimits,
                StringComparer.OrdinalIgnoreCase),
            serverOptions.Value.DeviceLimits.Behavior);
    }
}
