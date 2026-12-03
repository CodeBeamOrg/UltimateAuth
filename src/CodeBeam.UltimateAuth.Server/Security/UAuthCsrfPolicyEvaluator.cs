using CodeBeam.UltimateAuth.Server.Auth;

namespace CodeBeam.UltimateAuth.Server.Security;

internal sealed class UAuthCsrfPolicyEvaluator
{
    public bool RequiresProtection(AuthFlowContext auth, UAuthCsrfOperation operation)
    {
        return RequiresProtection(operation, UAuthCsrfSurrogateInspector.UsesAuthenticationCookie(auth.Response));
    }

    internal static bool RequiresProtection(UAuthCsrfOperation operation, bool usesAuthenticationCookie)
    {
        return operation switch
        {
            UAuthCsrfOperation.Login
                or UAuthCsrfOperation.PkceCompletion
                or UAuthCsrfOperation.AuthenticatedMutation
                => usesAuthenticationCookie,

            _ => true
        };
    }
}
