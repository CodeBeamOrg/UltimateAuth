using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;

namespace CodeBeam.UltimateAuth.Server.Abstractions;

public interface ISessionLineageValidator
{
    Task<SessionValidationResult> ValidateAsync(SessionValidationContext context, SessionIdPurpose expectedPurpose, CancellationToken ct = default);
}
