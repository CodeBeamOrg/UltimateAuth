using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Defaults;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.Core.Options;
using CodeBeam.UltimateAuth.Server.Abstractions;
using Microsoft.AspNetCore.Http;
using System.Security.Claims;

namespace CodeBeam.UltimateAuth.Server.Auth;

internal sealed class SemiHybridAuthorityValidator
{
    private static readonly object CacheKey = new();

    private readonly ISessionLineageValidator _lineageValidator;
    private readonly IClock _clock;

    public SemiHybridAuthorityValidator(ISessionLineageValidator lineageValidator, IClock clock)
    {
        _lineageValidator = lineageValidator;
        _clock = clock;
    }

    public Task<SessionValidationResult> ValidateAsync(
        HttpContext http,
        ClaimsPrincipal principal,
        TenantKey tenant,
        DeviceContext device,
        UAuthSessionOptions sessionOptions,
        CancellationToken ct = default)
    {
        if (http.Items.TryGetValue(CacheKey, out var cached) && cached is Task<SessionValidationResult> existing)
        {
            return existing;
        }

        var task = ValidateCoreAsync(principal, tenant, device, sessionOptions, ct);

        http.Items[CacheKey] = task;
        return task;
    }

    private async Task<SessionValidationResult> ValidateCoreAsync(
        ClaimsPrincipal principal,
        TenantKey tenant,
        DeviceContext device,
        UAuthSessionOptions sessionOptions,
        CancellationToken ct)
    {
        var identities = principal.Identities
            .Where(x => x.IsAuthenticated && x.AuthenticationType == UAuthConstants.SchemeDefaults.GlobalScheme)
            .ToArray();

        if (identities.Length != 1)
            return Invalid();

        var subjects = principal.FindAll(ClaimTypes.NameIdentifier).ToArray();
        var sessions = principal.FindAll("sid").ToArray();
        var devices = principal.FindAll("device_id").ToArray();

        if (subjects.Length != 1 ||
            sessions.Length != 1 ||
            devices.Length != 1 ||
            !UserKey.TryParse(subjects[0].Value, null, out var userKey) ||
            !AuthSessionId.TryCreate(sessions[0].Value, out var sessionId) ||
            !DeviceId.TryCreate(devices[0].Value, out var tokenDeviceId))
        {
            return Invalid();
        }

        if (sessionOptions.DeviceMismatchBehavior == DeviceMismatchBehavior.Reject && (!device.HasDeviceId || device.DeviceId != tokenDeviceId))
        {
            return SessionValidationResult.Invalid(SessionState.DeviceMismatch);
        }

        var result = await _lineageValidator.ValidateAsync(
            new SessionValidationContext
            {
                Tenant = tenant,
                SessionId = sessionId,
                Device = device,
                SessionOptions = sessionOptions,
                Now = _clock.UtcNow
            },
            SessionCredentialPurpose.MetadataOnly,
            ct);

        if (!result.IsValid)
            return result;

        if (result.Tenant != tenant ||
            result.UserKey != userKey ||
            result.SessionId != sessionId ||
            result.BoundDeviceId != tokenDeviceId)
        {
            return SessionValidationResult.Invalid(SessionState.SecurityMismatch);
        }

        return result;
    }

    private static SessionValidationResult Invalid()
        => SessionValidationResult.Invalid(SessionState.Invalid);
}
