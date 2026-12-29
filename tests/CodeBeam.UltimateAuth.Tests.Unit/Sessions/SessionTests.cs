using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.Server.Flows;
using CodeBeam.UltimateAuth.Server.Services;
using CodeBeam.UltimateAuth.Tests.Unit.Helpers;
using AwesomeAssertions;
using Microsoft.Extensions.DependencyInjection;

namespace CodeBeam.UltimateAuth.Tests.Unit;

public class SessionTests
{
    [Fact]
    public async Task Login_should_cleanup_old_sessions_when_limit_exceeded()
    {
        await using var runtime = await TestAuthRuntime.CreateAsync(configureServer: o =>
        {
            o.Session.MaxSessionsPerChain = 3;
        });

        var flow = await runtime.CreateLoginFlowAsync();
        for (int i = 0; i < 5; i++)
        {
            await runtime.LoginSeededUserAsync(flow, TestContext.Current.CancellationToken);
        }

        await using var scope = runtime.CreateAsyncScope();
        var store = scope.ServiceProvider.GetRequiredService<ISessionStoreFactory>().Create(TenantKey.Single);
        var chains = await store.GetChainsByUserAsync(TestUsers.User, ct: TestContext.Current.CancellationToken);
        var chain = chains.First();
        var sessions = await store.GetSessionsByChainAsync(chain.ChainId, ct: TestContext.Current.CancellationToken);

        sessions.Count.Should().BeLessThanOrEqualTo(3);
    }

    [Fact]
    public async Task Logout_device_should_revoke_sessions_but_keep_chain()
    {
        await using var runtime = await TestAuthRuntime.CreateAsync();
        await using var scope = runtime.CreateAsyncScope();
        var orchestrator = scope.ServiceProvider.GetRequiredService<ILoginOrchestrator>();
        var flow = await runtime.CreateLoginFlowAsync();

        var result = await orchestrator.LoginAsync(flow, new LoginRequest
        {
            Identifier = "user",
            Secret = "user"
        }, ct: TestContext.Current.CancellationToken);

        var store = scope.ServiceProvider.GetRequiredService<ISessionStoreFactory>().Create(TenantKey.Single);
        var chainId = await store.GetChainIdBySessionAsync(result.SessionId!.Value, ct: TestContext.Current.CancellationToken);
        await store.LogoutChainAsync(chainId!.Value, runtime.Clock.UtcNow, ct: TestContext.Current.CancellationToken);
        var chain = await store.GetChainAsync(chainId.Value, ct: TestContext.Current.CancellationToken);

        chain.Should().NotBeNull();
        chain!.ActiveSessionId.Should().BeNull();

        var sessions = await store.GetSessionsByChainAsync(chainId.Value, ct: TestContext.Current.CancellationToken);

        sessions.All(x => x.IsRevoked).Should().BeTrue();
    }

    [Fact]
    public async Task Logout_other_devices_should_keep_current_chain()
    {
        await using var runtime = await TestAuthRuntime.CreateAsync();

        var flow1 = await runtime.CreateLoginFlowAsync();
        var flow2 = await runtime.CreateLoginFlowAsync();

        await runtime.LoginSeededUserAsync(flow1, TestContext.Current.CancellationToken);

        await runtime.LoginSeededUserAsync(flow2, TestContext.Current.CancellationToken);

        await using var scope = runtime.CreateAsyncScope();
        var store = scope.ServiceProvider.GetRequiredService<ISessionStoreFactory>()
            .Create(TenantKey.Single);

        var chains = await store.GetChainsByUserAsync(TestUsers.User, ct: TestContext.Current.CancellationToken);

        var current = chains.First();

        await store.RevokeOtherSessionsAsync(current.UserKey, current.ChainId, runtime.Clock.UtcNow, ct: TestContext.Current.CancellationToken);

        var updatedChains = await store.GetChainsByUserAsync(current.UserKey, ct: TestContext.Current.CancellationToken);

        updatedChains.Count(x => x.State == SessionChainState.Active).Should().Be(1);
    }

    [Fact]
    public async Task Get_chain_detail_should_return_sessions()
    {
        await using var runtime = await TestAuthRuntime.CreateAsync();

        await using var scope = runtime.CreateAsyncScope();
        var orchestrator = scope.ServiceProvider.GetRequiredService<ILoginOrchestrator>();
        var flow = await runtime.CreateLoginFlowAsync();

        await orchestrator.LoginAsync(flow, new LoginRequest
        {
            Identifier = "user",
            Secret = "user"
        }, ct: TestContext.Current.CancellationToken);

        var service = scope.ServiceProvider.GetRequiredService<ISessionApplicationService>();
        var context = TestAccessContext.ForUser(TestUsers.User, "session.query");
        var store = scope.ServiceProvider.GetRequiredService<ISessionStoreFactory>().Create(TenantKey.Single);
        var chains = await store.GetChainsByUserAsync(TestUsers.User, ct: TestContext.Current.CancellationToken);
        var result = await service.GetUserChainDetailAsync(context, chains.First().UserKey, chains.First().ChainId, ct: TestContext.Current.CancellationToken);

        result.Should().NotBeNull();
        result.Sessions.Should().NotBeEmpty();
    }

    [Fact]
    public async Task Revoke_chain_should_revoke_all_sessions()
    {
        await using var runtime = await TestAuthRuntime.CreateAsync();

        await using var scope = runtime.CreateAsyncScope();
        var orchestrator = scope.ServiceProvider.GetRequiredService<ILoginOrchestrator>();
        var flow = await runtime.CreateLoginFlowAsync();

        await orchestrator.LoginAsync(flow, new LoginRequest
        {
            Identifier = "user",
            Secret = "user"
        }, ct: TestContext.Current.CancellationToken);

        var store = scope.ServiceProvider.GetRequiredService<ISessionStoreFactory>().Create(TenantKey.Single);
        var chains = await store.GetChainsByUserAsync(TestUsers.User, ct: TestContext.Current.CancellationToken);
        await store.RevokeChainCascadeAsync(chains.First().ChainId, runtime.Clock.UtcNow, ct: TestContext.Current.CancellationToken);
        var sessions = await store.GetSessionsByChainAsync(chains.First().ChainId, ct: TestContext.Current.CancellationToken);

        sessions.All(x => x.IsRevoked).Should().BeTrue();
    }
}
