using System.Security.Claims;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Server.Contracts;

namespace CodeBeam.UltimateAuth.Server.Authentication;

internal static class UAuthJwtPrincipalFactory
{
    public static bool TryCreate(
        ValidatedJwtIdentity validated,
        UAuthMode mode,
        DeviceMismatchBehavior mismatchBehavior,
        DeviceId? requestDeviceId,
        string scheme,
        out ClaimsPrincipal? principal)
    {
        principal = null;

        if (mode is not (UAuthMode.PureJwt or UAuthMode.SemiHybrid))
            return false;

        if (mismatchBehavior is not (DeviceMismatchBehavior.Reject or DeviceMismatchBehavior.Allow))
        {
            return false;
        }

        if (!UserKey.TryParse(validated.Subject, null, out _))
        {
            return false;
        }

        var sessionClaims = validated.Claims.Where(x => x.Type == "sid").ToArray();

        if (mode == UAuthMode.PureJwt)
        {
            if (sessionClaims.Length != 0)
                return false;
        }
        else
        {
            if (sessionClaims.Length != 1 || !AuthSessionId.TryCreate(sessionClaims[0].Value, out _))
            {
                return false;
            }
        }

        var deviceClaims = validated.Claims.Where(x => x.Type == "device_id").ToArray();

        if (deviceClaims.Length != 1 || !DeviceId.TryCreate(deviceClaims[0].Value, out var tokenDeviceId))
        {
            return false;
        }

        if (!PureJwtDevicePolicy.IsAllowed(mismatchBehavior, tokenDeviceId, requestDeviceId))
        {
            return false;
        }

        // Framework identity cannot be overridden by application-supplied NameIdentifier claims.
        var claims = validated.Claims.Where(x => x.Type != ClaimTypes.NameIdentifier).ToList();

        claims.Add(new Claim(ClaimTypes.NameIdentifier, validated.Subject));

        var identity = new ClaimsIdentity(claims, scheme, ClaimTypes.NameIdentifier, ClaimTypes.Role);

        principal = new ClaimsPrincipal(identity);
        return true;
    }
}
