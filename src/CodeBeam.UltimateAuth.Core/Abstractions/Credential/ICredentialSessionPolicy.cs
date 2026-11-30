using CodeBeam.UltimateAuth.Core.Domain;

namespace CodeBeam.UltimateAuth.Core.Abstractions;

public interface ICredentialSessionPolicy
{
    CredentialSessionBehavior Resolve(CredentialChangeReason reason);
}
