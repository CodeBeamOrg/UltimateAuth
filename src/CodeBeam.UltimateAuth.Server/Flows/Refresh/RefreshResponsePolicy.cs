using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Server.Auth;

namespace CodeBeam.UltimateAuth.Server.Flows;

internal class RefreshResponsePolicy : IRefreshResponsePolicy
{
    public SurrogateKind SelectPrimary(AuthFlowContext flow, RefreshFlowRequest request, RefreshFlowResult result)
    {
        if (flow.EffectiveMode == UAuthMode.PureOpaque)
            return SurrogateKind.SessionId;

        if (flow.EffectiveMode is UAuthMode.PureJwt or UAuthMode.SemiHybrid)
            return SurrogateKind.AccessToken;

        if (!string.IsNullOrWhiteSpace(request.RefreshToken) && request.SessionId == null)
            return SurrogateKind.AccessToken;

        if (request.SessionId != null)
            return SurrogateKind.SessionId;

        if (flow.ApplicationProfile == UAuthApplicationProfile.Api)
            return SurrogateKind.AccessToken;

        return SurrogateKind.SessionId;
    }


    public bool WriteRefreshToken(AuthFlowContext flow)
    {
        if (flow.EffectiveMode != UAuthMode.PureOpaque)
            return true;

        return false;
    }
}
