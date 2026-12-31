using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Server.Extensions;
using CodeBeam.UltimateAuth.Server.Infrastructure;
using CodeBeam.UltimateAuth.Tests.Infrastructure.Data;
using CodeBeam.UltimateAuth.Tests.Unit.Helpers;
using Moq;

namespace CodeBeam.UltimateAuth.Tests.Unit;

public sealed class LogoutChainBySessionCommandTests
{
    [Theory]
    [InlineData("missing user")]
    [InlineData("expired proof")]
    [InlineData("unbound request")]
    [InlineData("different authenticated user")]
    public async Task Unverified_session_proof_cannot_reach_the_issuer(string scenario)
    {
        var data = new TestData();
        var session = data.Ids.NewSession();
        var proof = new SessionSecurityContext
        {
            SessionId = session,
            ChainId = data.Ids.NewChain(),
            UserKey = scenario == "missing user" ? null : data.Ids.DefaultUser,
            State = scenario == "expired proof" ? SessionState.Expired : SessionState.Active
        };
        var request = scenario == "unbound request" ? data.Ids.NewSession() : session;
        var issuer = new Mock<ISessionIssuer>(MockBehavior.Strict);

        var actor = scenario == "different authenticated user" ? data.Ids.NewUser() : proof.UserKey;

        var subject = await new LogoutChainBySessionCommand(request, actor)
            .ExecuteAsync(Context(data, proof), issuer.Object, TestContext.Current.CancellationToken);

        Assert.Null(subject);
        issuer.VerifyNoOtherCalls();
    }

    [Theory]
    [InlineData("unresolved")]
    [InlineData("different lineage")]
    [InlineData("no command completion")]
    [InlineData("completed")]
    public async Task Subject_requires_a_tenant_scoped_match_and_completed_command(string outcome)
    {
        var data = new TestData();
        var ct = TestContext.Current.CancellationToken;
        var proof = new SessionSecurityContext
        {
            SessionId = data.Ids.NewSession(),
            ChainId = data.Ids.NewChain(),
            UserKey = data.Ids.DefaultUser,
            State = SessionState.Active
        };
        var context = Context(data, proof);
        var issuer = new Mock<ISessionIssuer>(MockBehavior.Strict);
        var storedChain = outcome switch
        {
            "unresolved" => null,
            "different lineage" => data.Ids.NewChain(),
            _ => proof.ChainId
        };
        issuer.Setup(service => service.GetChainIdBySessionAsync(context.Tenant, proof.SessionId, ct))
            .ReturnsAsync(storedChain);

        if (storedChain == proof.ChainId)
        {
            issuer.Setup(service => service.LogoutChainAsync(context.Tenant, proof.ChainId!.Value, context.At, ct))
                .ReturnsAsync(outcome == "completed");
        }

        var subject = await new LogoutChainBySessionCommand(proof.SessionId, proof.UserKey).ExecuteAsync(context, issuer.Object, ct);

        Assert.Equal(outcome == "completed" ? proof.UserKey : null, subject);
        issuer.VerifyAll();
        issuer.VerifyNoOtherCalls();
    }

    private static AuthContext Context(TestData data, SessionSecurityContext session)
        => AuthFlowTestFactory.CreateLogin(isAuthenticated: true, tenant: data.Ids.NewTenant(), session: session)
            .ToAuthContext(data.Clock.UtcNow) with { Operation = AuthOperation.Logout };
}
