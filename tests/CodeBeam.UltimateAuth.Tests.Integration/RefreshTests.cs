using CodeBeam.UltimateAuth.Tests.Infrastructure.Concurrency;
using AwesomeAssertions;
using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Defaults;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Events;
using CodeBeam.UltimateAuth.Server.Extensions;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.Server.Abstractions;
using CodeBeam.UltimateAuth.Server.Domain;
using CodeBeam.UltimateAuth.Tests.Integration.Infrastructure;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using System.Net;

namespace CodeBeam.UltimateAuth.Tests.Integration;

public class RefreshTests : IClassFixture<AuthServerFactory>, IDisposable
{
    private readonly AuthServerFactory _factory;
    private readonly HttpClient _client;

    public RefreshTests(AuthServerFactory factory)
    {
        _factory = factory;

        _client = factory.CreateManualCookieClient(
            deviceId: "test-device-1234567890123456",
            origin: AuthServerFactory.SampleClientOrigin);
    }

    public void Dispose() => _client.Dispose();

    [Fact]
    public async Task Refresh_PureOpaque_BeforeTouchInterval_ShouldNotMutateChain()
    {
        _factory.Clock.Reset();

        var user = await _factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        await LoginAsync(user, "BlazorServer");

        var before =
            await GetCurrentChainAsync(_client);

        var response =
            await RefreshAsync();

        response.StatusCode.Should()
            .Be(HttpStatusCode.NoContent);

        var after =
            await GetCurrentChainAsync(_client);

        after.ChainId.Should()
            .Be(before.ChainId);

        after.TouchCount.Should()
            .Be(before.TouchCount);

        after.LastSeenAt.Should()
            .Be(before.LastSeenAt);

        after.IsRevoked.Should()
            .BeFalse();
    }

    [Fact]
    public async Task Refresh_PureOpaque_AfterTouchInterval_ShouldTouchChain()
    {
        await using var factory = new AuthServerFactory();

        using var client = CreateClient(factory, "test-device-1234567890123456");
        var user = await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        await LoginAsync(client, user, "BlazorServer");

        var before =
            await GetCurrentChainAsync(client);

        factory.Clock.Advance(
            TimeSpan.FromHours(1));

        using var response =
            await CsrfTestClient.PostAsync(client, "/auth/refresh", null);

        response.StatusCode.Should()
            .Be(HttpStatusCode.NoContent);

        var after =
            await GetCurrentChainAsync(client);

        after.ChainId.Should()
            .Be(before.ChainId);

        after.TouchCount.Should()
            .Be(before.TouchCount + 1);

        after.LastSeenAt.Should()
            .NotBeNull();

        after.LastSeenAt.Should()
            .BeAfter(before.LastSeenAt!.Value);

        after.IsRevoked.Should()
            .BeFalse();
    }

    [Fact]
    public async Task Refresh_PureOpaque_AfterTouch_ShouldNotTouchAgainBeforeNextInterval()
    {
        await using var factory = new AuthServerFactory();

        using var client = CreateClient(factory, "test-device-1234567890123456");
        var user = await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        await LoginAsync(client, user, "BlazorServer");

        var initial =
            await GetCurrentChainAsync(client);

        factory.Clock.Advance(TimeSpan.FromMinutes(6));

        using var first =
            await CsrfTestClient.PostAsync(client, "/auth/refresh", null);

        first.StatusCode.Should()
            .Be(HttpStatusCode.NoContent);

        var afterFirst =
            await GetCurrentChainAsync(client);

        afterFirst.TouchCount.Should()
            .Be(initial.TouchCount + 1);

        using var second =
            await CsrfTestClient.PostAsync(client, "/auth/refresh", null);

        second.StatusCode.Should()
            .Be(HttpStatusCode.NoContent);

        var afterSecond =
            await GetCurrentChainAsync(client);

        afterSecond.ChainId.Should()
            .Be(afterFirst.ChainId);

        afterSecond.TouchCount.Should()
            .Be(afterFirst.TouchCount);

        afterSecond.LastSeenAt.Should()
            .Be(afterFirst.LastSeenAt);
    }

    [Fact]
    public async Task Refresh_PureOpaque_ShouldPreserveSessionAndChainIdentity()
    {
        _factory.Clock.Reset();

        var user = await _factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        await LoginAsync(user, "BlazorServer");

        var before =
            await GetCurrentChainAsync(_client);

        before.ActiveSessionId.Should()
            .NotBeNull();

        var sessionIdBefore =
            before.ActiveSessionId;

        var response =
            await RefreshAsync();

        response.StatusCode.Should()
            .Be(HttpStatusCode.NoContent);

        var after =
            await GetCurrentChainAsync(_client);

        after.ChainId.Should()
            .Be(before.ChainId);

        after.ActiveSessionId.Should()
            .Be(sessionIdBefore);
    }

    [Fact]
    public async Task Refresh_PureOpaque_WithoutSession_ShouldReturnUnauthorized()
    {
        _factory.Clock.Reset();

        SetApplicationProfile("BlazorServer");

        var response =
            await RefreshAsync();

        response.StatusCode.Should()
            .Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task Refresh_PureOpaque_WithRevokedSession_ShouldReturnUnauthorized()
    {
        _factory.Clock.Reset();

        var user =
            await _factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        await LoginAsync(
            user,
            "BlazorServer");

        var current =
            await GetCurrentChainAsync(_client);

        current.ActiveSessionId.Should()
            .NotBeNull();

        var sessionId =
            current.ActiveSessionId!.Value;

        var store =
            GetSessionStore();

        await store.ExecuteAsync(
            ct => store.RevokeSessionAsync(
                sessionId,
                _factory.Clock.UtcNow,
                ct), TestContext.Current.CancellationToken);

        var persisted =
            await store.GetSessionAsync(sessionId, TestContext.Current.CancellationToken);

        persisted.Should().NotBeNull();
        persisted!.IsRevoked.Should().BeTrue();

        var response =
            await RefreshAsync();

        response.StatusCode.Should()
            .Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task Refresh_PureOpaque_WithRevokedChain_ShouldReturnUnauthorized()
    {
        _factory.Clock.Reset();

        var user =
            await _factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        await LoginAsync(
            user,
            "BlazorServer");

        var current =
            await GetCurrentChainAsync(_client);

        var store =
            GetSessionStore();

        await store.ExecuteAsync(
            ct => store.RevokeChainCascadeAsync(
                current.ChainId,
                _factory.Clock.UtcNow,
                ct), TestContext.Current.CancellationToken);

        var persistedChain =
            await store.GetChainAsync(
                current.ChainId, TestContext.Current.CancellationToken);

        persistedChain.Should().NotBeNull();
        persistedChain!.IsRevoked.Should().BeTrue();

        var response =
            await RefreshAsync();

        response.StatusCode.Should()
            .Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task Refresh_PureOpaque_WithRevokedRoot_ShouldReturnUnauthorized()
    {
        _factory.Clock.Reset();

        var user =
            await _factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        await LoginAsync(
            user,
            "BlazorServer");

        var current =
            await GetCurrentChainAsync(_client);

        var store =
            GetSessionStore();

        var rootBefore =
            await store.GetActiveRootByUserAsync(
                user.UserKey, TestContext.Current.CancellationToken);

        rootBefore.Should().NotBeNull();
        rootBefore!.IsRevoked.Should().BeFalse();

        await store.ExecuteAsync(
            ct => store.RevokeRootCascadeAsync(
                user.UserKey,
                _factory.Clock.UtcNow,
                ct), TestContext.Current.CancellationToken);

        //
        // Active lookup must no longer return the revoked root.
        //
        var activeRootAfter =
            await store.GetActiveRootByUserAsync(
                user.UserKey, TestContext.Current.CancellationToken);

        activeRootAfter.Should().BeNull();

        //
        // Historical root must still exist for audit/history.
        //
        var historicalRoot =
            await store.GetRootByIdAsync(
                rootBefore.RootId, TestContext.Current.CancellationToken);

        historicalRoot.Should().NotBeNull();
        historicalRoot!.IsRevoked.Should().BeTrue();

        //
        // Cascade must also invalidate the authentication graph.
        //
        var chainAfter =
            await store.GetChainAsync(
                current.ChainId, TestContext.Current.CancellationToken);

        chainAfter.Should().NotBeNull();
        chainAfter!.IsRevoked.Should().BeTrue();

        var response =
            await RefreshAsync();

        response.StatusCode.Should()
            .Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task Refresh_PureOpaque_FromDifferentDevice_ShouldReturnUnauthorized()
    {
        _factory.Clock.Reset();

        var user =
            await _factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        var cookie =
            await LoginAsync(
                user,
                "BlazorServer");

        var originalChain =
            await GetCurrentChainAsync(_client);

        originalChain.IsRevoked.Should()
            .BeFalse();

        using var otherClient = _factory.CreateManualCookieClient(
            deviceId: $"different-device-{Guid.NewGuid():N}",
            origin: AuthServerFactory.SampleClientOrigin,
            applicationProfile: "BlazorServer");

        otherClient.DefaultRequestHeaders.Add(
            "Cookie",
            cookie);

        var response =
            await CsrfTestClient.PostAsync(otherClient,
                "/auth/refresh",
                null);

        response.StatusCode.Should()
            .Be(HttpStatusCode.Unauthorized);

        //
        // A failed device-binding attempt must not damage
        // the legitimate session.
        //
        var legitimateVerification =
            await RefreshAsync();

        legitimateVerification.StatusCode.Should()
            .Be(HttpStatusCode.NoContent);

        var chainAfter =
            await GetCurrentChainAsync(_client);

        chainAfter.ChainId.Should()
            .Be(originalChain.ChainId);

        chainAfter.IsRevoked.Should()
            .BeFalse();
    }

    [Fact]
    public async Task Refresh_Hybrid_ShouldRotateCredentials()
    {
        _factory.Clock.Reset();

        var user =
            await _factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        var beforeCookie =
            await LoginAsync(
                user,
                "BlazorWasm");

        var before =
            await GetCurrentChainAsync(_client);

        before.ActiveSessionId.Should()
            .NotBeNull();

        var response =
            await RefreshAsync();

        response.StatusCode.Should()
            .Be(HttpStatusCode.NoContent);

        response.Headers.TryGetValues(
                "Set-Cookie",
                out var setCookies)
            .Should()
            .BeTrue();

        setCookies.Should()
            .NotBeNull();

        setCookies!.Should()
            .NotBeEmpty();

        var rotatedCookie =
            BuildCookieHeader(response);

        rotatedCookie.Should()
            .NotBeNullOrWhiteSpace();

        rotatedCookie.Should()
            .NotBe(beforeCookie);
    }

    [Fact]
    public async Task Refresh_Hybrid_ShouldPreserveChainIdentity()
    {
        _factory.Clock.Reset();

        var user =
            await _factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        await LoginAsync(
            user,
            "BlazorWasm");

        var before =
            await GetCurrentChainAsync(_client);

        var response =
            await RefreshAsync();

        response.StatusCode.Should()
            .Be(HttpStatusCode.NoContent);

        ApplyResponseCookies(response);

        var after =
            await GetCurrentChainAsync(_client);

        after.ChainId.Should()
            .Be(before.ChainId);

        after.IsRevoked.Should()
            .BeFalse();
    }

    [Fact]
    public async Task Refresh_Hybrid_RotatedCredential_ShouldBeUsableForNextRefresh()
    {
        _factory.Clock.Reset();

        var user =
            await _factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        await LoginAsync(
            user,
            "BlazorWasm");

        var before =
            await GetCurrentChainAsync(_client);

        var first =
            await RefreshAsync();

        first.StatusCode.Should()
            .Be(HttpStatusCode.NoContent);

        ApplyResponseCookies(first);

        var second =
            await RefreshAsync();

        second.StatusCode.Should()
            .Be(HttpStatusCode.NoContent);

        ApplyResponseCookies(second);

        var after =
            await GetCurrentChainAsync(_client);

        after.ChainId.Should()
            .Be(before.ChainId);

        after.IsRevoked.Should()
            .BeFalse();
    }

    [Fact]
    public async Task Refresh_Hybrid_ReusingPreviousCredential_ShouldReturnUnauthorized()
    {
        _factory.Clock.Reset();

        var user =
            await _factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        var originalCookie =
            await LoginAsync(
                user,
                "BlazorWasm");

        var first =
            await RefreshAsync();

        first.StatusCode.Should()
            .Be(HttpStatusCode.NoContent);

        var rotatedCookie =
            BuildCookieHeader(first);

        rotatedCookie.Should()
            .NotBeNullOrWhiteSpace();

        rotatedCookie.Should()
            .NotBe(originalCookie);

        //
        // Replay the credentials that were valid before rotation.
        //
        _client.DefaultRequestHeaders.Remove(
            "Cookie");

        _client.DefaultRequestHeaders.Add(
            "Cookie",
            originalCookie);

        var replay =
            await RefreshAsync();

        replay.StatusCode.Should()
            .Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task Refresh_Hybrid_WithoutRefreshToken_ShouldReturnUnauthorized()
    {
        _factory.Clock.Reset();

        var user =
            await _factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        var cookie =
            await LoginAsync(
                user,
                "BlazorWasm");

        var sessionCookie = cookie
            .Split("; ", StringSplitOptions.RemoveEmptyEntries)
            .Single(x => x.StartsWith($"{UAuthConstants.Cookies.SessionId}=", StringComparison.Ordinal));

        _client.DefaultRequestHeaders.Remove("Cookie");
        _client.DefaultRequestHeaders.Add(
            "Cookie",
            sessionCookie);

        var response =
            await RefreshAsync();

        response.StatusCode.Should()
            .Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task Refresh_Hybrid_WithRefreshTokenFromDifferentSession_ShouldReturnUnauthorized()
    {
        _factory.Clock.Reset();

        var user =
            await _factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        using var clientA =
            CreateClient(
                $"hybrid-session-a-{Guid.NewGuid():N}");

        using var clientB =
            CreateClient(
                $"hybrid-session-b-{Guid.NewGuid():N}");

        var cookieA =
            await LoginAsync(
                clientA,
                user,
                "BlazorWasm");

        var cookieB =
            await LoginAsync(
                clientB,
                user,
                "BlazorWasm");

        var sessionB =
            GetCookie(cookieB, UAuthConstants.Cookies.SessionId);

        var refreshA =
            GetCookie(cookieA, UAuthConstants.Cookies.RefreshToken);

        sessionB.Should().NotBeNullOrWhiteSpace();
        refreshA.Should().NotBeNullOrWhiteSpace();

        clientB.DefaultRequestHeaders.Remove("Cookie");

        clientB.DefaultRequestHeaders.Add(
            "Cookie",
            $"{sessionB}; {refreshA}");

        var response =
            await CsrfTestClient.PostAsync(clientB,
                "/auth/refresh",
                null);

        response.StatusCode.Should()
            .Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task Refresh_Hybrid_FromDifferentDevice_ShouldReturnUnauthorized()
    {
        _factory.Clock.Reset();

        var user =
            await _factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        using var originalClient =
            CreateClient(
                $"hybrid-original-{Guid.NewGuid():N}");

        using var foreignClient =
            CreateClient(
                $"hybrid-foreign-{Guid.NewGuid():N}");

        var cookie =
            await LoginAsync(
                originalClient,
                user,
                "BlazorWasm");

        foreignClient.DefaultRequestHeaders.Remove("Cookie");

        foreignClient.DefaultRequestHeaders.Add(
            "Cookie",
            cookie);

        var response =
            await CsrfTestClient.PostAsync(foreignClient,
                "/auth/refresh",
                null);

        response.StatusCode.Should()
            .Be(HttpStatusCode.Unauthorized);

        //
        // Failed attack must not invalidate
        // the legitimate credential set.
        //
        var legitimateRefresh =
            await CsrfTestClient.PostAsync(originalClient,
                "/auth/refresh",
                null);

        legitimateRefresh.StatusCode.Should()
            .Be(HttpStatusCode.NoContent);
    }

    [Fact]
    public async Task Refresh_Hybrid_WithRevokedSession_ShouldReturnUnauthorized()
    {
        _factory.Clock.Reset();

        var user =
            await _factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        await LoginAsync(
            user,
            "BlazorWasm");

        var chain =
            await GetCurrentChainAsync(_client);

        chain.ActiveSessionId.Should()
            .NotBeNull();

        await RevokeSessionDirectlyAsync(
            chain.ActiveSessionId!.Value);

        var response =
            await RefreshAsync();

        response.StatusCode.Should()
            .Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task Refresh_Hybrid_WithRevokedChain_ShouldReturnUnauthorized()
    {
        _factory.Clock.Reset();

        var user =
            await _factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        await LoginAsync(
            user,
            "BlazorWasm");

        var chain =
            await GetCurrentChainAsync(_client);

        await RevokeChainDirectlyAsync(
            chain.ChainId);

        var response =
            await RefreshAsync();

        response.StatusCode.Should()
            .Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task Refresh_Hybrid_WithRevokedRoot_ShouldReturnUnauthorized()
    {
        _factory.Clock.Reset();

        var user =
            await _factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        await LoginAsync(
            user,
            "BlazorWasm");

        await RevokeRootDirectlyAsync(
            user.UserKey);

        var response =
            await RefreshAsync();

        response.StatusCode.Should()
            .Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task Refresh_Hybrid_ConcurrentReuseOfSameRefreshToken_ShouldAllowExactlyOneRequest()
    {
        _factory.Clock.Reset();

        var user =
            await _factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        var deviceId =
            $"hybrid-race-{Guid.NewGuid():N}";

        using var loginClient =
            CreateClient(deviceId);

        var originalCookies =
            await LoginAsync(
                loginClient,
                user,
                "BlazorWasm");

        using var clientA =
            CreateClient(deviceId);

        using var clientB =
            CreateClient(deviceId);

        SetApplicationProfile(clientA, "BlazorWasm");
        SetApplicationProfile(clientB, "BlazorWasm");

        clientA.DefaultRequestHeaders.Add(
            "Cookie",
            originalCookies);

        clientB.DefaultRequestHeaders.Add(
            "Cookie",
            originalCookies);

        var responses =
            await Task.WhenAll(
                CsrfTestClient.PostAsync(clientA, "/auth/refresh", null),
                CsrfTestClient.PostAsync(clientB, "/auth/refresh", null));

        responses.Count(x =>
                x.StatusCode == HttpStatusCode.NoContent)
            .Should()
            .Be(1);

        responses.Count(x =>
                x.StatusCode == HttpStatusCode.Unauthorized)
            .Should()
            .Be(1);
    }

    [Fact]
    public async Task Refresh_Hybrid_ConcurrentDuplicate_ShouldLeaveWinningCredentialUsable()
    {
        await using var factory = AuthServerFactory.Create(options =>
        {
            options.Token.RefreshTokenConcurrentRequestWindow =
                TimeSpan.FromSeconds(5);
        });

        factory.Clock.Reset();

        var user = await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        var deviceId =
            $"hybrid-concurrent-{Guid.NewGuid():N}";

        using var loginClient =
            CreateClient(factory, deviceId);

        var originalCookies =
            await LoginAsync(
                loginClient,
                user,
                "BlazorWasm");

        using var clientA =
            CreateClient(factory, deviceId);

        using var clientB =
            CreateClient(factory, deviceId);

        SetApplicationProfile(clientA, "BlazorWasm");
        SetApplicationProfile(clientB, "BlazorWasm");

        clientA.DefaultRequestHeaders.Add(
            "Cookie",
            originalCookies);

        clientB.DefaultRequestHeaders.Add(
            "Cookie",
            originalCookies);

        var responses =
            await Task.WhenAll(
                CsrfTestClient.PostAsync(clientA, "/auth/refresh", null),
                CsrfTestClient.PostAsync(clientB, "/auth/refresh", null));

        var winner =
            responses.Single(x =>
                x.StatusCode == HttpStatusCode.NoContent);

        responses.Single(x =>
            x.StatusCode == HttpStatusCode.Unauthorized);

        var winningCredentials =
            BuildHybridCredentialAfterRefresh(
                originalCookies,
                winner);

        //
        // Losing concurrent request must NOT have
        // revoked the chain.
        //
        using var continuation =
            CreateClient(factory, deviceId);

        SetApplicationProfile(
            continuation,
            "BlazorWasm");

        continuation.DefaultRequestHeaders.Add(
            "Cookie",
            winningCredentials);

        var result =
            await CsrfTestClient.PostAsync(continuation,
                "/auth/refresh",
                null);

        result.StatusCode.Should()
            .Be(HttpStatusCode.NoContent);
    }

    [Fact]
    public async Task Refresh_Hybrid_AfterConcurrentRotation_OriginalRefreshToken_ShouldRemainInvalid()
    {
        _factory.Clock.Reset();

        var user =
            await _factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        var deviceId =
            $"hybrid-race-replay-{Guid.NewGuid():N}";

        using var loginClient =
            CreateClient(deviceId);

        var originalCookies =
            await LoginAsync(
                loginClient,
                user,
                "BlazorWasm");

        using var clientA =
            CreateClient(deviceId);

        using var clientB =
            CreateClient(deviceId);

        SetApplicationProfile(clientA, "BlazorWasm");
        SetApplicationProfile(clientB, "BlazorWasm");

        clientA.DefaultRequestHeaders.Add(
            "Cookie",
            originalCookies);

        clientB.DefaultRequestHeaders.Add(
            "Cookie",
            originalCookies);

        var responses =
            await Task.WhenAll(
                CsrfTestClient.PostAsync(clientA, "/auth/refresh", null),
                CsrfTestClient.PostAsync(clientB, "/auth/refresh", null));

        responses.Count(x =>
                x.StatusCode == HttpStatusCode.NoContent)
            .Should()
            .Be(1);

        //
        // Try the original credential yet again.
        //
        using var replayClient =
            CreateClient(deviceId);

        SetApplicationProfile(
            replayClient,
            "BlazorWasm");

        replayClient.DefaultRequestHeaders.Add(
            "Cookie",
            originalCookies);

        var replay =
            await CsrfTestClient.PostAsync(replayClient,
                "/auth/refresh",
                null);

        replay.StatusCode.Should()
            .Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task Refresh_Hybrid_ConcurrentRotation_ShouldNotCreateAnotherChain()
    {
        _factory.Clock.Reset();

        var user =
            await _factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        var deviceId =
            $"hybrid-race-chain-{Guid.NewGuid():N}";

        using var loginClient =
            CreateClient(deviceId);

        var originalCookies =
            await LoginAsync(
                loginClient,
                user,
                "BlazorWasm");

        var before =
            await GetCurrentChainAsync(loginClient);

        using var clientA =
            CreateClient(deviceId);

        using var clientB =
            CreateClient(deviceId);

        SetApplicationProfile(clientA, "BlazorWasm");
        SetApplicationProfile(clientB, "BlazorWasm");

        clientA.DefaultRequestHeaders.Add(
            "Cookie",
            originalCookies);

        clientB.DefaultRequestHeaders.Add(
            "Cookie",
            originalCookies);

        var responses =
            await Task.WhenAll(
                CsrfTestClient.PostAsync(clientA, "/auth/refresh", null),
                CsrfTestClient.PostAsync(clientB, "/auth/refresh", null));

        var success =
            responses.Single(x =>
                x.StatusCode == HttpStatusCode.NoContent);

        var winningCookies =
            BuildHybridCredentialAfterRefresh(
                originalCookies,
                success);

        using var verificationClient =
            CreateClient(deviceId);

        SetApplicationProfile(
            verificationClient,
            "BlazorWasm");

        verificationClient.DefaultRequestHeaders.Add(
            "Cookie",
            winningCookies);

        var after =
            await GetCurrentChainAsync(
                verificationClient);

        after.ChainId.Should()
            .Be(before.ChainId);

        after.IsRevoked.Should()
            .BeFalse();
    }

    // ============================================================
    // HYBRID - REVOCATION / REPLAY SECURITY
    // ============================================================

    [Fact]
    public async Task Refresh_Hybrid_AfterSessionRevoked_ShouldReturnUnauthorized()
    {
        _factory.Clock.Reset();

        var user = await _factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);
        var deviceId = $"refresh-revoke-session-{Guid.NewGuid():N}";

        using var client = CreateClient(deviceId);

        var cookies = await LoginAsync(
            client,
            user,
            "BlazorWasm");

        var before = await GetCurrentChainAsync(client);

        before.ActiveSessionId.Should().NotBeNull();

        //
        // Revoke the active session directly through the session store.
        // This test is about refresh behaviour after revocation,
        // not about testing the revoke endpoint again.
        //
        using (var scope = _factory.Services.CreateScope())
        {
            var storeFactory =
                scope.ServiceProvider.GetRequiredService<ISessionStoreFactory>();

            var store =
                storeFactory.Create(TenantKeys.Single);

            await store.ExecuteAsync(
                ct => store.RevokeSessionAsync(
                    before.ActiveSessionId!.Value,
                    _factory.Clock.UtcNow,
                    ct), TestContext.Current.CancellationToken);
        }

        client.DefaultRequestHeaders.Remove("Cookie");
        client.DefaultRequestHeaders.Add("Cookie", cookies);

        var response =
            await CsrfTestClient.PostAsync(client, "/auth/refresh", null);

        response.StatusCode.Should()
            .Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task Refresh_Hybrid_AfterChainRevoked_ShouldReturnUnauthorized()
    {
        _factory.Clock.Reset();

        var user = await _factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);
        var deviceId = $"refresh-revoke-chain-{Guid.NewGuid():N}";

        using var client = CreateClient(deviceId);

        var cookies = await LoginAsync(
            client,
            user,
            "BlazorWasm");

        var before =
            await GetCurrentChainAsync(client);

        using (var scope = _factory.Services.CreateScope())
        {
            var storeFactory =
                scope.ServiceProvider.GetRequiredService<ISessionStoreFactory>();

            var store =
                storeFactory.Create(TenantKeys.Single);

            await store.ExecuteAsync(
                ct => store.RevokeChainCascadeAsync(
                    before.ChainId,
                    _factory.Clock.UtcNow,
                    ct), TestContext.Current.CancellationToken);
        }

        client.DefaultRequestHeaders.Remove("Cookie");
        client.DefaultRequestHeaders.Add("Cookie", cookies);

        var response = await CsrfTestClient.PostAsync(client, "/auth/refresh", null);

        response.StatusCode.Should()
            .Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task Refresh_Hybrid_AfterRootRevoked_ShouldReturnUnauthorized()
    {
        _factory.Clock.Reset();

        var user = await _factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);
        var deviceId = $"refresh-revoke-root-{Guid.NewGuid():N}";

        using var client = CreateClient(deviceId);

        var cookies = await LoginAsync(
            client,
            user,
            "BlazorWasm");

        // Sanity check: credential is valid before root revocation.
        var before = await GetCurrentChainAsync(client);

        before.IsRevoked.Should().BeFalse();

        using (var scope = _factory.Services.CreateScope())
        {
            var storeFactory =
                scope.ServiceProvider.GetRequiredService<ISessionStoreFactory>();

            var store =
                storeFactory.Create(TenantKeys.Single);

            await store.ExecuteAsync(
                ct => store.RevokeRootCascadeAsync(
                    user.UserKey,
                    _factory.Clock.UtcNow,
                    ct), TestContext.Current.CancellationToken);
        }

        client.DefaultRequestHeaders.Remove("Cookie");
        client.DefaultRequestHeaders.Add("Cookie", cookies);

        var response = await CsrfTestClient.PostAsync(client, "/auth/refresh", null);

        response.StatusCode.Should()
            .Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task Refresh_Hybrid_ReusingRotatedToken_ShouldReturnUnauthorized()
    {
        _factory.Clock.Reset();

        var user = await _factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);
        var deviceId = $"refresh-replay-{Guid.NewGuid():N}";

        using var loginClient = CreateClient(deviceId);

        var originalCookies =
            await LoginAsync(
                loginClient,
                user,
                "BlazorWasm");

        // R0 -> R1
        var first =
            await CsrfTestClient.PostAsync(loginClient,
                "/auth/refresh",
                null);

        first.StatusCode.Should()
            .Be(HttpStatusCode.NoContent);

        // Deliberately replay R0.
        using var replayClient =
            CreateClient(deviceId);

        SetApplicationProfile(
            replayClient,
            "BlazorWasm");

        replayClient.DefaultRequestHeaders.Add(
            "Cookie",
            originalCookies);

        var replay =
            await CsrfTestClient.PostAsync(replayClient,
                "/auth/refresh",
                null);

        replay.StatusCode.Should()
            .Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task Refresh_Hybrid_ReplayAfterConcurrencyWindow_ShouldInvalidateReplacementCredential()
    {
        var observed = new ReuseEventCapture();
        await using var factory = AuthServerFactory.Create(options =>
        {
            options.Token.RefreshTokenConcurrentRequestWindow =
                TimeSpan.FromSeconds(2);
            options.Events.OnAnyEvent = context =>
            {
                if (context is not RefreshTokenReuseDetectedContext reuse)
                    return Task.CompletedTask;

                observed.Add("any", reuse);
                return Task.FromException(new InvalidOperationException("Observer failed."));
            };
            options.Events.On<RefreshTokenReuseDetectedContext>(context => observed.Add("generic", context));
        }, services =>
        {
            services.AddSingleton(observed);
            services.AddUAuthEventHandler<RefreshTokenReuseDetectedContext, BrokenReuseObserver>();
            services.AddUAuthEventHandler<RefreshTokenReuseDetectedContext, TypedReuseObserver>();
            services.AddUAuthEventHandler<CatchAllReuseObserver>();
        });

        factory.Clock.Reset();

        var user =
            await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        var deviceId =
            $"refresh-replay-family-{Guid.NewGuid():N}";

        using var client =
            CreateClient(factory, deviceId);

        var originalCookies =
            await LoginAsync(
                client,
                user,
                "BlazorWasm");

        // R0 -> R1
        var rotation =
            await CsrfTestClient.PostAsync(client,
                "/auth/refresh",
                null);

        rotation.StatusCode.Should()
            .Be(HttpStatusCode.NoContent);

        Assert.Empty(observed.Deliveries);

        var replacementCookies =
            BuildHybridCredentialAfterRefresh(
                originalCookies,
                rotation);

        // Move OUTSIDE the concurrency tolerance window.
        factory.Clock.Advance(
            TimeSpan.FromSeconds(3));

        // Replay R0.
        using var attacker =
            CreateClient(factory, deviceId);

        SetApplicationProfile(
            attacker,
            "BlazorWasm");

        attacker.DefaultRequestHeaders.Add(
            "Cookie",
            originalCookies);

        var replay =
            await CsrfTestClient.PostAsync(attacker,
                "/auth/refresh",
                null);

        replay.StatusCode.Should()
            .Be(HttpStatusCode.Unauthorized);

        Assert.Equal(new[] { "any", "generic", "typed", "all" }, observed.Deliveries.Select(item => item.Stage));
        var publication = observed.Deliveries[0].Context;
        Assert.All(observed.Deliveries, item => Assert.Same(publication, item.Context));
        Assert.Equal(TenantKeys.Single, publication.Tenant);
        Assert.Equal(user.UserKey, publication.SubjectUserKey);
        Assert.Equal(UAuthMode.Hybrid, publication.EffectiveMode);
        Assert.Equal(RefreshTokenReplayMitigation.SessionLineageCommandCompleted, publication.Mitigation);
        var body = await replay.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.DoesNotContain(nameof(RefreshTokenReuseDetectedContext), body);
        Assert.DoesNotContain(publication.Metadata.EventId.ToString(), body);

        //
        // Confirmed replay must invalidate the chain.
        // Therefore R1 must also be dead.
        //
        using var legitimateClient =
            CreateClient(factory, deviceId);

        SetApplicationProfile(
            legitimateClient,
            "BlazorWasm");

        legitimateClient.DefaultRequestHeaders.Add(
            "Cookie",
            replacementCookies);

        var legitimateRefresh =
            await CsrfTestClient.PostAsync(legitimateClient,
                "/auth/refresh",
                null);

        legitimateRefresh.StatusCode.Should()
            .Be(HttpStatusCode.Unauthorized);
    }

    private sealed class ReuseEventCapture
    {
        public List<(string Stage, RefreshTokenReuseDetectedContext Context)> Deliveries { get; } = [];

        public Task Add(string stage, RefreshTokenReuseDetectedContext context)
        {
            Deliveries.Add((stage, context));
            return Task.CompletedTask;
        }
    }

    private sealed class BrokenReuseObserver : IUAuthEventHandler<RefreshTokenReuseDetectedContext>
    {
        public BrokenReuseObserver() => throw new InvalidOperationException("Observer activation failed.");

        public Task HandleAsync(RefreshTokenReuseDetectedContext context, CancellationToken cancellationToken)
            => Task.CompletedTask;
    }

    private sealed class TypedReuseObserver : IUAuthEventHandler<RefreshTokenReuseDetectedContext>
    {
        private readonly ReuseEventCapture _observed;

        public TypedReuseObserver(ReuseEventCapture observed) => _observed = observed;

        public Task HandleAsync(RefreshTokenReuseDetectedContext context, CancellationToken cancellationToken)
            => _observed.Add("typed", context);
    }

    private sealed class CatchAllReuseObserver : IUAuthEventHandler
    {
        private readonly ReuseEventCapture _observed;

        public CatchAllReuseObserver(ReuseEventCapture observed) => _observed = observed;

        public Task HandleAsync(IAuthEventContext context, CancellationToken cancellationToken)
            => context is RefreshTokenReuseDetectedContext reuse ? _observed.Add("all", reuse) : Task.CompletedTask;
    }

    [Fact]
    public async Task Refresh_Hybrid_DuplicateWithinConcurrencyWindow_ShouldNotInvalidateReplacement()
    {
        await using var factory = AuthServerFactory.Create(options =>
        {
            options.Token.RefreshTokenConcurrentRequestWindow = TimeSpan.FromSeconds(2);
        });

        factory.Clock.Reset();

        var user = await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        var deviceId = $"refresh-duplicate-window-{Guid.NewGuid():N}";

        using var client = CreateClient(factory, deviceId);

        var originalCookies = await LoginAsync(client, user, "BlazorWasm");

        // R0 -> R1
        var rotation = await CsrfTestClient.PostAsync(client, "/auth/refresh", null);

        rotation.StatusCode.Should().Be(HttpStatusCode.NoContent);

        var replacementCookies = BuildHybridCredentialAfterRefresh(originalCookies, rotation);

        // Replay R0 immediately.
        // Still inside duplicate tolerance window.
        using var duplicate = CreateClient(factory, deviceId);

        SetApplicationProfile(duplicate, "BlazorWasm");

        duplicate.DefaultRequestHeaders.Add("Cookie", originalCookies);

        var duplicateResponse = await CsrfTestClient.PostAsync(duplicate, "/auth/refresh", null);

        duplicateResponse.StatusCode.Should().Be(HttpStatusCode.Unauthorized);

        // Important:
        // duplicate was rejected but must NOT have destroyed R1.
        using var legitimate = CreateClient(factory, deviceId);

        SetApplicationProfile(legitimate, "BlazorWasm");

        legitimate.DefaultRequestHeaders.Add("Cookie", replacementCookies);

        var continuation = await CsrfTestClient.PostAsync(legitimate, "/auth/refresh", null);

        continuation.StatusCode.Should().Be(HttpStatusCode.NoContent);
    }

    [Fact]
    public async Task Refresh_Hybrid_ReplayOnOneChain_ShouldNotAffectOtherDeviceChain()
    {
        _factory.Clock.Reset();

        var user =
            await _factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        var deviceA =
            $"refresh-compromised-{Guid.NewGuid():N}";

        var deviceB =
            $"refresh-safe-{Guid.NewGuid():N}";

        using var clientA =
            CreateClient(deviceA);

        using var clientB =
            CreateClient(deviceB);

        var originalCookiesA =
            await LoginAsync(
                clientA,
                user,
                "BlazorWasm");

        var originalCookiesB =
            await LoginAsync(
                clientB,
                user,
                "BlazorWasm");

        var chainA =
            await GetCurrentChainAsync(clientA);

        var chainB =
            await GetCurrentChainAsync(clientB);

        chainA.ChainId.Should()
            .NotBe(chainB.ChainId);

        // Rotate device A:
        // A:R0 -> A:R1
        var rotationA =
            await CsrfTestClient.PostAsync(clientA,
                "/auth/refresh",
                null);

        rotationA.StatusCode.Should()
            .Be(HttpStatusCode.NoContent);

        // Replay A:R0.
        using var attacker =
            CreateClient(deviceA);

        SetApplicationProfile(
            attacker,
            "BlazorWasm");

        attacker.DefaultRequestHeaders.Add(
            "Cookie",
            originalCookiesA);

        var replay =
            await CsrfTestClient.PostAsync(attacker,
                "/auth/refresh",
                null);

        replay.StatusCode.Should()
            .Be(HttpStatusCode.Unauthorized);

        // Device B belongs to another chain.
        // Compromise of A must not kill B.
        using var safeClient =
            CreateClient(deviceB);

        SetApplicationProfile(
            safeClient,
            "BlazorWasm");

        safeClient.DefaultRequestHeaders.Add(
            "Cookie",
            originalCookiesB);

        var safeRefresh =
            await CsrfTestClient.PostAsync(safeClient,
                "/auth/refresh",
                null);

        safeRefresh.StatusCode.Should()
            .Be(HttpStatusCode.NoContent);
    }

    [Fact]
    public async Task Refresh_Hybrid_JustBeforeRefreshTokenExpiry_ShouldSucceed()
    {
        await using var factory = new AuthServerFactory();

        var user = await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);
        var deviceId = $"hybrid-expiry-before-{Guid.NewGuid():N}";

        using var client = CreateClient(factory, deviceId);

        var cookies = await LoginAsync(
            client,
            user,
            "BlazorWasm");

        factory.Clock.Advance(
            TimeSpan.FromDays(7) - TimeSpan.FromSeconds(1));

        client.DefaultRequestHeaders.Remove("Cookie");
        client.DefaultRequestHeaders.Add("Cookie", cookies);

        using var response = await CsrfTestClient.PostAsync(client,
            "/auth/refresh",
            null);

        response.StatusCode.Should()
            .Be(HttpStatusCode.NoContent);
    }

    [Fact]
    public async Task Refresh_Hybrid_AtRefreshTokenExpiry_ShouldReturnUnauthorized()
    {
        await using var factory = new AuthServerFactory();

        var user = await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);
        var deviceId = $"hybrid-expiry-exact-{Guid.NewGuid():N}";

        using var client = CreateClient(factory, deviceId);

        var cookies = await LoginAsync(
            client,
            user,
            "BlazorWasm");

        factory.Clock.Advance(
            TimeSpan.FromDays(7));

        client.DefaultRequestHeaders.Remove("Cookie");
        client.DefaultRequestHeaders.Add("Cookie", cookies);

        using var response = await CsrfTestClient.PostAsync(client,
            "/auth/refresh",
            null);

        response.StatusCode.Should()
            .Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task Refresh_Hybrid_AfterRefreshTokenExpiry_ShouldReturnUnauthorized()
    {
        await using var factory = new AuthServerFactory();

        var user = await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);
        var deviceId = $"hybrid-expiry-after-{Guid.NewGuid():N}";

        using var client = CreateClient(factory, deviceId);

        var cookies = await LoginAsync(
            client,
            user,
            "BlazorWasm");

        factory.Clock.Advance(
            TimeSpan.FromDays(7) + TimeSpan.FromSeconds(1));

        client.DefaultRequestHeaders.Remove("Cookie");
        client.DefaultRequestHeaders.Add("Cookie", cookies);

        using var response = await CsrfTestClient.PostAsync(client,
            "/auth/refresh",
            null);

        response.StatusCode.Should()
            .Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task Refresh_Hybrid_WhenSessionExpired_ShouldReturnUnauthorized()
    {
        await using var factory = AuthServerFactory.Create(options =>
        {
            options.Token.SessionIdLifetime = TimeSpan.FromMinutes(30);
            options.Session.MaxLifetime = TimeSpan.FromDays(7);
            options.Token.RefreshTokenLifetime = TimeSpan.FromDays(7);
        });

        factory.Clock.Reset();

        var user =
            await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        var deviceId =
            $"hybrid-session-expiry-{Guid.NewGuid():N}";

        using var client =
            CreateClient(factory, deviceId);

        var cookies =
            await LoginAsync(
                client,
                user,
                "BlazorWasm");

        // Session expired, refresh token is still valid.
        factory.Clock.Advance(
            TimeSpan.FromMinutes(31));

        client.DefaultRequestHeaders.Remove("Cookie");
        client.DefaultRequestHeaders.Add(
            "Cookie",
            cookies);

        var response =
            await CsrfTestClient.PostAsync(client,
                "/auth/refresh",
                null);

        response.StatusCode.Should()
            .Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task Refresh_Hybrid_WhenChainIdleTimeoutExceeded_ShouldReturnUnauthorized()
    {
        await using var factory = AuthServerFactory.Create(options =>
        {
            options.Token.SessionIdLifetime = TimeSpan.FromDays(7);
            options.Session.MaxLifetime = TimeSpan.FromDays(7);
            options.Session.IdleTimeout = TimeSpan.FromMinutes(30);
            options.Token.RefreshTokenLifetime = TimeSpan.FromDays(7);
        });

        factory.Clock.Reset();

        var user =
            await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        var deviceId =
            $"hybrid-idle-expiry-{Guid.NewGuid():N}";

        using var client =
            CreateClient(factory, deviceId);

        var cookies =
            await LoginAsync(
                client,
                user,
                "BlazorWasm");

        factory.Clock.Advance(
            TimeSpan.FromMinutes(31));

        client.DefaultRequestHeaders.Remove("Cookie");
        client.DefaultRequestHeaders.Add(
            "Cookie",
            cookies);

        var response =
            await CsrfTestClient.PostAsync(client,
                "/auth/refresh",
                null);

        response.StatusCode.Should()
            .Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task Refresh_Hybrid_JustBeforeChainIdleTimeout_ShouldSucceed()
    {
        await using var factory = AuthServerFactory.Create(options =>
        {
            options.Token.SessionIdLifetime = TimeSpan.FromDays(7);
            options.Session.MaxLifetime = TimeSpan.FromDays(7);
            options.Session.IdleTimeout = TimeSpan.FromMinutes(30);
            options.Token.RefreshTokenLifetime = TimeSpan.FromDays(7);
        });

        factory.Clock.Reset();

        var user =
            await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        var deviceId =
            $"hybrid-idle-before-{Guid.NewGuid():N}";

        using var client =
            CreateClient(factory, deviceId);

        var cookies =
            await LoginAsync(
                client,
                user,
                "BlazorWasm");

        factory.Clock.Advance(
            TimeSpan.FromMinutes(30) -
            TimeSpan.FromSeconds(1));

        client.DefaultRequestHeaders.Remove("Cookie");
        client.DefaultRequestHeaders.Add(
            "Cookie",
            cookies);

        var response =
            await CsrfTestClient.PostAsync(client,
                "/auth/refresh",
                null);

        response.StatusCode.Should()
            .Be(HttpStatusCode.NoContent);
    }

    [Fact]
    public async Task Refresh_Hybrid_AtChainIdleTimeout_ShouldReturnUnauthorized()
    {
        await using var factory = AuthServerFactory.Create(options =>
        {
            options.Token.SessionIdLifetime = TimeSpan.FromDays(7);
            options.Session.MaxLifetime = TimeSpan.FromDays(7);
            options.Session.IdleTimeout = TimeSpan.FromMinutes(30);
            options.Token.RefreshTokenLifetime = TimeSpan.FromDays(7);
        });

        factory.Clock.Reset();

        var user =
            await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        var deviceId =
            $"hybrid-idle-exact-{Guid.NewGuid():N}";

        using var client =
            CreateClient(factory, deviceId);

        var cookies =
            await LoginAsync(
                client,
                user,
                "BlazorWasm");

        factory.Clock.Advance(
            TimeSpan.FromMinutes(30));

        client.DefaultRequestHeaders.Remove("Cookie");
        client.DefaultRequestHeaders.Add(
            "Cookie",
            cookies);

        var response =
            await CsrfTestClient.PostAsync(client,
                "/auth/refresh",
                null);

        response.StatusCode.Should()
            .Be(HttpStatusCode.Unauthorized);
    }

    // ============================================================
    // HYBRID - RESPONSE / COOKIE CONTRACT
    // ============================================================

    [Fact]
    public async Task Refresh_Hybrid_OnSuccess_ShouldRotateRefreshCookie()
    {
        _factory.Clock.Reset();

        var user =
            await _factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        var deviceId =
            $"hybrid-cookie-rotate-{Guid.NewGuid():N}";

        using var client =
            CreateClient(deviceId);

        var originalCookies =
            await LoginAsync(
                client,
                user,
                "BlazorWasm");

        var originalRefresh =
            GetCookie(originalCookies, UAuthConstants.Cookies.RefreshToken);

        var response =
            await CsrfTestClient.PostAsync(client,
                "/auth/refresh",
                null);

        response.StatusCode.Should()
            .Be(HttpStatusCode.NoContent);

        var responseCookies =
            BuildCookieHeader(response);

        var rotatedRefresh =
            GetCookie(responseCookies, UAuthConstants.Cookies.RefreshToken);

        rotatedRefresh.Should()
            .NotBeNullOrWhiteSpace();

        rotatedRefresh.Should()
            .NotBe(originalRefresh);
    }

    [Fact]
    public async Task Refresh_Hybrid_OnSuccess_ShouldNotRotateSessionCookie()
    {
        _factory.Clock.Reset();

        var user =
            await _factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        var deviceId =
            $"hybrid-cookie-session-{Guid.NewGuid():N}";

        using var client =
            CreateClient(deviceId);

        var originalCookies =
            await LoginAsync(
                client,
                user,
                "BlazorWasm");

        var originalSession =
            GetCookie(originalCookies, UAuthConstants.Cookies.SessionId);

        var response =
            await CsrfTestClient.PostAsync(client,
                "/auth/refresh",
                null);

        response.StatusCode.Should()
            .Be(HttpStatusCode.NoContent);

        // Hybrid refresh rotates the refresh credential.
        // Session identity itself must remain stable.
        var rotatedCredentials =
            BuildHybridCredentialAfterRefresh(
                originalCookies,
                response);

        var sessionAfter =
            GetCookie(rotatedCredentials, UAuthConstants.Cookies.SessionId);

        sessionAfter.Should()
            .Be(originalSession);
    }

    [Fact]
    public async Task Refresh_Hybrid_OnUnauthorized_ShouldNotIssueReplacementRefreshCookie()
    {
        _factory.Clock.Reset();

        var user =
            await _factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        var deviceId =
            $"hybrid-cookie-failure-{Guid.NewGuid():N}";

        using var client =
            CreateClient(deviceId);

        var originalCookies =
            await LoginAsync(
                client,
                user,
                "BlazorWasm");

        // Remove refresh credential while preserving session.
        var session =
            GetCookie(originalCookies, UAuthConstants.Cookies.SessionId);

        client.DefaultRequestHeaders.Remove("Cookie");

        client.DefaultRequestHeaders.Add(
            "Cookie",
            session);

        var response =
            await CsrfTestClient.PostAsync(client,
                "/auth/refresh",
                null);

        response.StatusCode.Should()
            .Be(HttpStatusCode.Unauthorized);

        var issuedRefreshCookie =
            response.Headers.TryGetValues(
                "Set-Cookie",
                out var setCookies)
            &&
            setCookies.Any(x =>
                x.StartsWith(
                    "uar=",
                    StringComparison.OrdinalIgnoreCase));

        issuedRefreshCookie.Should()
            .BeFalse();
    }

    [Fact]
    public async Task Refresh_Hybrid_OnReplayDetection_ShouldNotIssueReplacementRefreshCookie()
    {
        _factory.Clock.Reset();

        var user =
            await _factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        var deviceId =
            $"hybrid-cookie-replay-{Guid.NewGuid():N}";

        using var client =
            CreateClient(deviceId);

        var originalCookies =
            await LoginAsync(
                client,
                user,
                "BlazorWasm");

        // R0 -> R1
        var rotation =
            await CsrfTestClient.PostAsync(client,
                "/auth/refresh",
                null);

        rotation.StatusCode.Should()
            .Be(HttpStatusCode.NoContent);

        // Replay R0.
        using var replayClient =
            CreateClient(deviceId);

        SetApplicationProfile(
            replayClient,
            "BlazorWasm");

        replayClient.DefaultRequestHeaders.Add(
            "Cookie",
            originalCookies);

        var replay =
            await CsrfTestClient.PostAsync(replayClient,
                "/auth/refresh",
                null);

        replay.StatusCode.Should()
            .Be(HttpStatusCode.Unauthorized);

        var issuedRefreshCookie =
            replay.Headers.TryGetValues(
                "Set-Cookie",
                out var setCookies)
            &&
            setCookies.Any(x =>
                x.StartsWith(
                    "uar=",
                    StringComparison.OrdinalIgnoreCase));

        issuedRefreshCookie.Should()
            .BeFalse();
    }

    [Fact]
    public async Task Refresh_Hybrid_ConcurrentLoser_ShouldNotReceiveReplacementRefreshCookie()
    {
        _factory.Clock.Reset();

        var user =
            await _factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        var deviceId =
            $"hybrid-cookie-race-{Guid.NewGuid():N}";

        using var loginClient =
            CreateClient(deviceId);

        var originalCookies =
            await LoginAsync(
                loginClient,
                user,
                "BlazorWasm");

        using var clientA =
            CreateClient(deviceId);

        using var clientB =
            CreateClient(deviceId);

        SetApplicationProfile(
            clientA,
            "BlazorWasm");

        SetApplicationProfile(
            clientB,
            "BlazorWasm");

        clientA.DefaultRequestHeaders.Add(
            "Cookie",
            originalCookies);

        clientB.DefaultRequestHeaders.Add(
            "Cookie",
            originalCookies);

        var responses =
            await Task.WhenAll(
                CsrfTestClient.PostAsync(clientA,
                    "/auth/refresh",
                    null),
                CsrfTestClient.PostAsync(clientB,
                    "/auth/refresh",
                    null));

        var winner =
            responses.Single(x =>
                x.StatusCode ==
                HttpStatusCode.NoContent);

        var loser =
            responses.Single(x =>
                x.StatusCode ==
                HttpStatusCode.Unauthorized);

        winner.Headers.TryGetValues(
                "Set-Cookie",
                out var winnerCookies)
            .Should()
            .BeTrue();

        winnerCookies.Should()
            .Contain(x =>
                x.StartsWith(
                    $"{UAuthConstants.Cookies.RefreshToken}=",
                    StringComparison.OrdinalIgnoreCase));

        var loserReceivedRefresh =
            loser.Headers.TryGetValues(
                "Set-Cookie",
                out var loserCookies)
            &&
            loserCookies.Any(x =>
                x.StartsWith(
                    $"{UAuthConstants.Cookies.RefreshToken}=",
                    StringComparison.OrdinalIgnoreCase));

        loserReceivedRefresh.Should()
            .BeFalse();
    }

    // ============================================================
    // PURE OPAQUE - RESPONSE / COOKIE CONTRACT
    // ============================================================

    [Fact]
    public async Task Refresh_PureOpaque_OnSuccess_ShouldNotIssueRefreshCookie()
    {
        _factory.Clock.Reset();

        var user =
            await _factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        await LoginAsync(
            user,
            "BlazorServer");

        var response =
            await RefreshAsync();

        response.StatusCode.Should()
            .Be(HttpStatusCode.NoContent);

        var issuedRefreshCookie =
            response.Headers.TryGetValues(
                "Set-Cookie",
                out var setCookies)
            &&
            setCookies.Any(x =>
                x.StartsWith(
                    "uar=",
                    StringComparison.OrdinalIgnoreCase));

        issuedRefreshCookie.Should()
            .BeFalse();
    }

    [Fact]
    public async Task Refresh_PureOpaque_OnSuccess_ShouldPreserveSessionCookie()
    {
        _factory.Clock.Reset();

        var user =
            await _factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

        var originalCookies =
            await LoginAsync(
                user,
                "BlazorServer");

        var originalSession =
            GetCookie(
                originalCookies,
                UAuthConstants.Cookies.SessionId);

        var response =
            await RefreshAsync();

        response.StatusCode.Should()
            .Be(HttpStatusCode.NoContent);

        // PureOpaque refresh is a validation/touch operation.
        // It must not establish a different session identity.
        var currentCookie =
            _client.DefaultRequestHeaders
                .GetValues("Cookie")
                .Single();

        GetCookie(
                currentCookie,
                UAuthConstants.Cookies.SessionId)
            .Should()
            .Be(originalSession);
    }

    [Fact]
    public async Task Refresh_Hybrid_CredentialFromTenantA_ShouldNotBeUsableInTenantB()
    {
        using var factory =
            AuthServerFactory.Create(options =>
            {
                options.MultiTenant.Enabled = true;
                options.MultiTenant.EnableHeader = true;
                options.MultiTenant.HeaderName = "X-Tenant";
            });

        factory.Clock.Reset();

        var tenantA =
            TenantKey.FromExternal("tenant-a");

        var tenantB =
            TenantKey.FromExternal("tenant-b");

        var userA =
            await factory.CreateLoginUserAsync(
                tenant: tenantA, ct: TestContext.Current.CancellationToken);

        using var loginClient =
            CreateClient(
                factory,
                $"tenant-a-device-{Guid.NewGuid():N}");

        SetTenant(
            loginClient,
            "tenant-a");

        var cookiesA =
            await LoginAsync(
                loginClient,
                userA,
                "BlazorWasm");

        // Same credential is now presented under Tenant B.
        using var tenantBClient =
            CreateClient(
                factory,
                $"tenant-a-device-{Guid.NewGuid():N}");

        SetApplicationProfile(
            tenantBClient,
            "BlazorWasm");

        SetTenant(
            tenantBClient,
            "tenant-b");

        tenantBClient.DefaultRequestHeaders.Add(
            "Cookie",
            cookiesA);

        var response =
            await CsrfTestClient.PostAsync(tenantBClient,
                "/auth/refresh",
                null);

        response.StatusCode.Should()
            .Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task Refresh_Hybrid_CrossTenantAttempt_ShouldNotInvalidateSourceTenantCredential()
    {
        using var factory =
            AuthServerFactory.Create(options =>
            {
                options.MultiTenant.Enabled = true;
                options.MultiTenant.EnableHeader = true;
                options.MultiTenant.HeaderName = "X-Tenant";
            });

        factory.Clock.Reset();

        var tenantA =
            TenantKey.FromExternal("tenant-a");

        var userA =
            await factory.CreateLoginUserAsync(
                tenant: tenantA, ct: TestContext.Current.CancellationToken);

        var deviceId =
            $"tenant-isolation-{Guid.NewGuid():N}";

        using var loginClient =
            CreateClient(
                factory,
                deviceId);

        SetTenant(
            loginClient,
            "tenant-a");

        var cookiesA =
            await LoginAsync(
                loginClient,
                userA,
                "BlazorWasm");

        // Attack / accidental cross-tenant presentation.
        using var tenantBClient =
            CreateClient(
                factory,
                deviceId);

        SetApplicationProfile(
            tenantBClient,
            "BlazorWasm");

        SetTenant(
            tenantBClient,
            "tenant-b");

        tenantBClient.DefaultRequestHeaders.Add(
            "Cookie",
            cookiesA);

        var crossTenant =
            await CsrfTestClient.PostAsync(tenantBClient,
                "/auth/refresh",
                null);

        crossTenant.StatusCode.Should()
            .Be(HttpStatusCode.Unauthorized);

        //
        // Original credential must still work in its real tenant.
        //
        using var tenantAClient =
            CreateClient(
                factory,
                deviceId);

        SetApplicationProfile(
            tenantAClient,
            "BlazorWasm");

        SetTenant(
            tenantAClient,
            "tenant-a");

        tenantAClient.DefaultRequestHeaders.Add(
            "Cookie",
            cookiesA);

        var legitimate =
            await CsrfTestClient.PostAsync(tenantAClient,
                "/auth/refresh",
                null);

        legitimate.StatusCode.Should()
            .Be(HttpStatusCode.NoContent);
    }

    [Fact]
    public async Task Refresh_Hybrid_DifferentTenants_ShouldRotateIndependently()
    {
        using var factory =
            AuthServerFactory.Create(options =>
            {
                options.MultiTenant.Enabled = true;
                options.MultiTenant.EnableHeader = true;
                options.MultiTenant.HeaderName = "X-Tenant";
            });

        factory.Clock.Reset();

        var tenantA =
            TenantKey.FromExternal("tenant-a");

        var tenantB =
            TenantKey.FromExternal("tenant-b");

        var userA =
            await factory.CreateLoginUserAsync(
                tenant: tenantA, ct: TestContext.Current.CancellationToken);

        var userB =
            await factory.CreateLoginUserAsync(
                tenant: tenantB, ct: TestContext.Current.CancellationToken);

        using var clientA =
            CreateClient(
                factory,
                $"tenant-a-{Guid.NewGuid():N}");

        using var clientB =
            CreateClient(
                factory,
                $"tenant-b-{Guid.NewGuid():N}");

        SetTenant(
            clientA,
            "tenant-a");

        SetTenant(
            clientB,
            "tenant-b");

        await LoginAsync(
            clientA,
            userA,
            "BlazorWasm");

        await LoginAsync(
            clientB,
            userB,
            "BlazorWasm");

        var responses =
            await Task.WhenAll(
                CsrfTestClient.PostAsync(clientA,
                    "/auth/refresh",
                    null),
                CsrfTestClient.PostAsync(clientB,
                    "/auth/refresh",
                    null));

        responses.Should()
            .OnlyContain(x =>
                x.StatusCode ==
                HttpStatusCode.NoContent);
    }

    [Fact]
    public async Task Refresh_Hybrid_SessionFromTenantAAndRefreshFromTenantB_ShouldBeRejected()
    {
        using var factory =
            AuthServerFactory.Create(options =>
            {
                options.MultiTenant.Enabled = true;
                options.MultiTenant.EnableHeader = true;
                options.MultiTenant.HeaderName = "X-Tenant";
            });

        factory.Clock.Reset();

        var tenantA =
            TenantKey.FromExternal("tenant-a");

        var tenantB =
            TenantKey.FromExternal("tenant-b");

        var deviceId =
            $"tenant-mixed-{Guid.NewGuid():N}";

        var userA =
            await factory.CreateLoginUserAsync(
                tenant: tenantA, ct: TestContext.Current.CancellationToken);

        var userB =
            await factory.CreateLoginUserAsync(
                tenant: tenantB, ct: TestContext.Current.CancellationToken);

        using var clientA =
            CreateClient(factory, deviceId);

        using var clientB =
            CreateClient(factory, deviceId);

        SetTenant(clientA, "tenant-a");
        SetTenant(clientB, "tenant-b");

        var cookiesA =
            await LoginAsync(
                clientA,
                userA,
                "BlazorWasm");

        var cookiesB =
            await LoginAsync(
                clientB,
                userB,
                "BlazorWasm");

        var sessionA =
            GetCookie(cookiesA, UAuthConstants.Cookies.SessionId);

        var refreshB =
            GetCookie(cookiesB, UAuthConstants.Cookies.RefreshToken);

        var mixedCredential =
            $"{sessionA}; {refreshB}";

        using var attacker =
            CreateClient(factory, deviceId);

        SetApplicationProfile(
            attacker,
            "BlazorWasm");

        SetTenant(
            attacker,
            "tenant-a");

        attacker.DefaultRequestHeaders.Add(
            "Cookie",
            mixedCredential);

        var response =
            await CsrfTestClient.PostAsync(attacker,
                "/auth/refresh",
                null);

        response.StatusCode.Should()
            .Be(HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task Refresh_Hybrid_Maui_HeaderCredentials_ShouldSupportConsecutiveRefreshes()
    {
        using var factory = AuthServerFactory.CreateForMode(UAuthMode.Hybrid, configureServer: options =>
        {
            options.Transport.Default = SurrogateTransport.Header;
        });

        factory.Clock.Reset();

        var ct = TestContext.Current.CancellationToken;

        var user = await factory.CreateLoginUserAsync(ct: ct);

        using var client = CreateClient(
            factory,
            $"maui-refresh-{Guid.NewGuid():N}");

        SetApplicationProfile(client, "Maui");

        using var login = await CsrfTestClient.PostAsync(
            client,
            "/auth/login",
            new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["Identifier"] = user.Identifier,
                ["Secret"] = user.Secret,
                ["__uauth_response_mode"] = "fetch"
            }));

        login.StatusCode.Should().Be(HttpStatusCode.OK);

        var sessionId = ReadCredential(login, UAuthConstants.Headers.SessionId);
        var refreshToken = ReadCredential(login, UAuthConstants.Headers.RefreshToken);

        sessionId.Should().NotBeNullOrWhiteSpace();
        refreshToken.Should().NotBeNullOrWhiteSpace();

        // First refresh using configured header credentials.
        using var firstRequest = new HttpRequestMessage(
            HttpMethod.Post,
            "/auth/refresh");

        firstRequest.Headers.TryAddWithoutValidation(
            UAuthConstants.Headers.SessionId,
            $"Bearer {sessionId}");

        firstRequest.Headers.TryAddWithoutValidation(
            UAuthConstants.Headers.RefreshToken,
            $"Bearer {refreshToken}");

        using var first = await CsrfTestClient.SendAsync(
            client,
            firstRequest);

        first.StatusCode.Should().Be(
            HttpStatusCode.NoContent,
            $"first refresh failed: {await first.Content.ReadAsStringAsync(ct)}");

        var rotatedRefreshToken = ReadCredential(first, "uar");

        rotatedRefreshToken.Should().NotBeNullOrWhiteSpace();
        rotatedRefreshToken.Should().NotBe(refreshToken);

        var nextSessionId =
            TryReadCredential(first, UAuthConstants.Cookies.SessionId) ?? sessionId;

        // Second refresh using rotated credentials.
        using var secondRequest = new HttpRequestMessage(
            HttpMethod.Post,
            "/auth/refresh");

        secondRequest.Headers.TryAddWithoutValidation(
            UAuthConstants.Headers.SessionId,
            $"Bearer {nextSessionId}");

        secondRequest.Headers.TryAddWithoutValidation(
            UAuthConstants.Headers.RefreshToken,
            $"Bearer {rotatedRefreshToken}");

        using var second = await CsrfTestClient.SendAsync(
            client,
            secondRequest);

        second.StatusCode.Should().Be(
            HttpStatusCode.NoContent,
            $"second refresh failed: {await second.Content.ReadAsStringAsync(ct)}");

        var secondRotatedRefreshToken = ReadCredential(second, "uar");

        secondRotatedRefreshToken.Should().NotBeNullOrWhiteSpace();
        secondRotatedRefreshToken.Should().NotBe(rotatedRefreshToken);
        secondRotatedRefreshToken.Should().NotBe(refreshToken);
    }

    [Theory]
    [InlineData(UAuthMode.Hybrid, "Session")]
    [InlineData(UAuthMode.Hybrid, "Chain")]
    [InlineData(UAuthMode.Hybrid, "Root")]
    [InlineData(UAuthMode.SemiHybrid, "Session")]
    [InlineData(UAuthMode.SemiHybrid, "Chain")]
    [InlineData(UAuthMode.SemiHybrid, "Root")]
    public async Task Refresh_WhenLineageRevokedDuringRotation_ShouldReject(UAuthMode mode, string revocationTarget)
    {
        var ct = TestContext.Current.CancellationToken;

        var boundaryTimeout = TimeSpan.FromSeconds(10);
        var barrier = new AsyncOperationGate("refresh validated before atomic rotation", boundaryTimeout);

        using var factory = AuthServerFactory.CreateForMode(
        mode,
        configureServices: services =>
        {
            var original = services.Last(x => x.ServiceType == typeof(ITokenIssuer));

            services.RemoveAll<ITokenIssuer>();

            services.Add(new ServiceDescriptor(
                typeof(ITokenIssuer),
                sp =>
                {
                    var inner = original.ImplementationInstance
                        ?? original.ImplementationFactory?.Invoke(sp)
                        ?? ActivatorUtilities.CreateInstance(sp, original.ImplementationType!);

                    return new BarrierTokenIssuer((ITokenIssuer)inner, barrier);
                },
                original.Lifetime));
        });

        factory.Clock.Reset();

        var user = await factory.CreateLoginUserAsync(ct: ct);

        using var client = CreateClient(
            factory,
            $"refresh-race-{Guid.NewGuid():N}");

        await LoginAsync(
            client,
            user,
            "BlazorWasm");

        SessionChainId chainId;
        AuthSessionId sessionId;

        using (var scope = factory.Services.CreateScope())
        {
            var storeFactory = scope.ServiceProvider
                .GetRequiredService<ISessionStoreFactory>();

            var store = storeFactory.Create(TenantKeys.Single);

            var chains = await store.GetChainsByUserAsync(
                user.UserKey,
                ct: ct);

            var chain = chains.Single(x => !x.IsRevoked);

            chain.ActiveSessionId.Should().NotBeNull();

            chainId = chain.ChainId;
            sessionId = chain.ActiveSessionId!.Value;
        }

        sessionId.Should().NotBeNull();

        using var requestDeadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        requestDeadline.CancelAfter(TimeSpan.FromSeconds(30));
        var refreshTask = CsrfTestClient.PostAsync(client, "/auth/refresh", ct: requestDeadline.Token);
        Exception? failure = null;

        try
        {
            // Refresh has validated its credentials and lineage.
            // Rotation has not entered its atomic execution yet.
            await barrier.WaitUntilReachedAsync(ct);

            using var scope = factory.Services.CreateScope();

            var storeFactory = scope.ServiceProvider
                .GetRequiredService<ISessionStoreFactory>();

            var store = storeFactory.Create(TenantKeys.Single);

            var now = factory.Clock.UtcNow;

            switch (revocationTarget)
            {
                case "Session":
                    await store.ExecuteAsync(
                        innerCt => store.RevokeSessionAsync(
                            sessionId,
                            now,
                            innerCt),
                        ct);
                    break;

                case "Chain":
                    await store.ExecuteAsync(
                        innerCt => store.RevokeChainCascadeAsync(
                            chainId,
                            now,
                            innerCt),
                        ct);
                    break;

                case "Root":
                    await store.ExecuteAsync(
                        innerCt => store.RevokeRootCascadeAsync(
                            user.UserKey,
                            now,
                            innerCt),
                        ct);
                    break;

                default:
                    throw new ArgumentOutOfRangeException(
                        nameof(revocationTarget));
            }

            // Confirm that revocation actually reached persistence.
            var revokedSession = await store.GetSessionAsync(
                sessionId,
                ct);

            revokedSession.Should().NotBeNull();
            revokedSession!.IsRevoked.Should().BeTrue();
        }
        catch (Exception ex)
        {
            failure = ex;
            throw;
        }
        finally
        {
            barrier.Release();
            if (failure is not null)
                requestDeadline.CancelAfter(boundaryTimeout);

            try
            {
                await TestOperation.DrainAsync(refreshTask, "lineage refresh request", TimeSpan.FromSeconds(35), failure);
            }
            finally
            {
                // Cancel any outstanding request if its cleanup budget expired.
                if (!refreshTask.IsCompleted)
                    requestDeadline.Cancel();
                else if (failure is not null && refreshTask.IsCompletedSuccessfully)
                    (await refreshTask).Dispose();
            }
        }

        using var response = await refreshTask;

        response.StatusCode.Should().Be(
            HttpStatusCode.Unauthorized,
            "refresh must not issue new credentials after " +
            "its session lineage has been revoked");
    }


    // ============================================================
    // HELPERS
    // ============================================================
    private async Task<string> LoginAsync(IntegrationTestUser user, string profile = "BlazorServer")
    {
        SetApplicationProfile(profile);

        var response = await CsrfTestClient.PostJsonAsync(_client,
            "/auth/login",
            new
            {
                identifier = user.Identifier,
                secret = user.Secret
            });

        response.StatusCode.Should()
            .Be(HttpStatusCode.Found);

        var cookieHeader =
            BuildCookieHeader(response);

        cookieHeader.Should()
            .NotBeNullOrWhiteSpace();

        _client.DefaultRequestHeaders.Remove("Cookie");

        _client.DefaultRequestHeaders.Add(
            "Cookie",
            cookieHeader);

        return cookieHeader;
    }

    private static async Task<string> LoginAsync(HttpClient client, IntegrationTestUser user, string profile)
    {
        client.DefaultRequestHeaders.Remove(
            "X-UAuth-ApplicationProfile");

        client.DefaultRequestHeaders.Add(
            "X-UAuth-ApplicationProfile",
            profile);

        var response =
            await CsrfTestClient.PostJsonAsync(client,
                "/auth/login",
                new
                {
                    identifier = user.Identifier,
                    secret = user.Secret
                });

        response.StatusCode.Should().Be(HttpStatusCode.Found);

        var cookieHeader = BuildCookieHeader(response);
        cookieHeader.Should().NotBeNullOrWhiteSpace();

        client.DefaultRequestHeaders.Remove("Cookie");
        client.DefaultRequestHeaders.Add("Cookie", cookieHeader);

        return cookieHeader;
    }

    private Task<HttpResponseMessage> RefreshAsync()
    {
        return CsrfTestClient.PostAsync(_client, "/auth/refresh", null);
    }

    private ISessionStore GetSessionStore()
    {
        var factory = _factory.Services.GetRequiredService<ISessionStoreFactory>();

        return factory.Create(TenantKeys.Single);
    }

    private void SetApplicationProfile(string profile)
    {
        _client.DefaultRequestHeaders.Remove("X-UAuth-ApplicationProfile");
        _client.DefaultRequestHeaders.Add("X-UAuth-ApplicationProfile", profile);
    }

    private static void SetApplicationProfile(HttpClient client, string profile)
    {
        client.DefaultRequestHeaders.Remove("X-UAuth-ApplicationProfile");
        client.DefaultRequestHeaders.Add("X-UAuth-ApplicationProfile", profile);
    }

    private static string BuildCookieHeader(HttpResponseMessage response)
    {
        if (!response.Headers.TryGetValues("Set-Cookie", out var values))
            return string.Empty;

        return string.Join(
            "; ",
            values.Select(x => x.Split(';')[0]));
    }

    private static async Task<SessionChainSummary> GetCurrentChainAsync(HttpClient client)
    {
        var response = await GetChainsAsync(client);
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        var result = await response.Content.ReadFromJsonAsync<PagedResult<SessionChainSummary>>();
        result.Should().NotBeNull();

        return result!.Items.Single(x => x.IsCurrentDevice);
    }

    private static async Task<HttpResponseMessage> GetChainsAsync(HttpClient client)
    {
        return await CsrfTestClient.PostJsonAsync(client,
            "/auth/me/sessions/chains",
            new PageRequest
            {
                PageNumber = 1,
                PageSize = 50
            });
    }

    private HttpClient CreateClient(string deviceId)
        => _factory.CreateManualCookieClient(
            deviceId: deviceId,
            origin: AuthServerFactory.SampleClientOrigin);

    private static HttpClient CreateClient(AuthServerFactory factory, string deviceId)
        => factory.CreateManualCookieClient(
            deviceId: deviceId,
            origin: AuthServerFactory.SampleClientOrigin);

    private static string GetCookie(string cookieHeader, string name)
    {
        return cookieHeader
            .Split(
                "; ",
                StringSplitOptions.RemoveEmptyEntries)
            .Single(x =>
                x.StartsWith(
                    $"{name}=",
                    StringComparison.Ordinal));
    }

    private void ApplyResponseCookies(HttpResponseMessage response)
    {
        var cookieHeader = BuildCookieHeader(response);
        cookieHeader.Should().NotBeNullOrWhiteSpace();

        _client.DefaultRequestHeaders.Remove("Cookie");
        _client.DefaultRequestHeaders.Add("Cookie", cookieHeader);
    }

    private async Task RevokeSessionDirectlyAsync(AuthSessionId sessionId)
    {
        using var scope = _factory.Services.CreateScope();

        var factory = scope.ServiceProvider.GetRequiredService<ISessionStoreFactory>();

        var store = factory.Create(TenantKeys.Single);

        await store.ExecuteAsync(ct => store.RevokeSessionAsync(sessionId, _factory.Clock.UtcNow, ct));
    }

    private async Task RevokeChainDirectlyAsync(SessionChainId chainId)
    {
        using var scope = _factory.Services.CreateScope();

        var factory = scope.ServiceProvider.GetRequiredService<ISessionStoreFactory>();

        var store = factory.Create(TenantKeys.Single);

        await store.ExecuteAsync(ct => store.RevokeChainCascadeAsync(chainId, _factory.Clock.UtcNow,ct));
    }

    private async Task RevokeRootDirectlyAsync(UserKey userKey)
    {
        using var scope = _factory.Services.CreateScope();

        var factory = scope.ServiceProvider.GetRequiredService<ISessionStoreFactory>();

        var store = factory.Create(TenantKeys.Single);

        await store.ExecuteAsync(ct => store.RevokeRootCascadeAsync(userKey, _factory.Clock.UtcNow, ct));
    }

    private static string BuildHybridCredentialAfterRefresh(string originalCookies, HttpResponseMessage refreshResponse)
    {
        var session = GetCookie(originalCookies, UAuthConstants.Cookies.SessionId);
        var refreshed = BuildCookieHeader(refreshResponse);
        var refresh = GetCookie(refreshed, UAuthConstants.Cookies.RefreshToken);

        return $"{session}; {refresh}";
    }

    private static void SetTenant(HttpClient client, string tenant)
    {
        client.DefaultRequestHeaders.Remove(
            "X-Tenant");

        client.DefaultRequestHeaders.Add(
            "X-Tenant",
            tenant);
    }

    private static string ReadCredential(HttpResponseMessage response, string headerName)
    {
        var value = TryReadCredential(response, headerName);
        value.Should().NotBeNullOrWhiteSpace($"response must deliver the {headerName} credential");

        return value!;
    }

    private static string? TryReadCredential(HttpResponseMessage response, string headerName)
    {
        if (!response.Headers.TryGetValues(headerName, out var values))
            return null;

        var raw = values.Single().Trim();

        if (raw.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
            raw = raw["Bearer ".Length..].Trim();

        return string.IsNullOrWhiteSpace(raw) ? null : raw;
    }
}
