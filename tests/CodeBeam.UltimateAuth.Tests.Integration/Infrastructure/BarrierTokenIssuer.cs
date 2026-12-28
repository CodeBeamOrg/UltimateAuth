using CodeBeam.UltimateAuth.Tests.Infrastructure.Concurrency;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Server.Abstractions;
using CodeBeam.UltimateAuth.Server.Auth;

namespace CodeBeam.UltimateAuth.Tests.Integration.Infrastructure;

internal sealed class BarrierTokenIssuer : ITokenIssuer
{
    private readonly ITokenIssuer _inner;
    private readonly AsyncOperationGate _barrier;

    public BarrierTokenIssuer(ITokenIssuer inner, AsyncOperationGate barrier)
    {
        _inner = inner;
        _barrier = barrier;
    }

    public Task<AccessToken> IssueAccessTokenAsync(AuthFlowContext flow, TokenIssuanceContext context, CancellationToken cancellationToken = default)
    {
        return _inner.IssueAccessTokenAsync(flow, context, cancellationToken);
    }

    public async Task<RefreshTokenIssuanceResult?> IssueRefreshTokenAsync(
        AuthFlowContext flow,
        TokenIssuanceContext context,
        RefreshTokenPersistence persistence,
        CancellationToken cancellationToken = default)
    {
        if (persistence == RefreshTokenPersistence.DoNotPersist)
        {
            await _barrier.ReachAsync(cancellationToken);
        }

        return await _inner.IssueRefreshTokenAsync(flow, context, persistence, cancellationToken);
    }
}
