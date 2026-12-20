using AwesomeAssertions;
using Bunit;
using CodeBeam.UltimateAuth.Client;
using CodeBeam.UltimateAuth.Client.Blazor.Infrastructure;
using CodeBeam.UltimateAuth.Client.Errors;
using CodeBeam.UltimateAuth.Client.Infrastructure;
using CodeBeam.UltimateAuth.Client.Options;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using Microsoft.AspNetCore.Components;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Moq;

namespace CodeBeam.UltimateAuth.Tests.Unit.Client.Blazor;

public sealed class UAuthRefreshTransportTests : BunitContext
{
    private readonly Mock<IUAuthClientBootstrapper> _bootstrapper = new();

    private readonly InMemoryUAuthTokenStore _tokenStore = new();

    public UAuthRefreshTransportTests()
    {
        JSInterop.Mode = JSRuntimeMode.Strict;

        _bootstrapper
            .Setup(x => x.EnsureStartedAsync())
            .Returns(Task.CompletedTask);
    }

    [Fact]
    public async Task SendAsync_WithJwtSnapshot_ForwardsAccessToken()
    {
        var response = SetupResponse();

        var sut = CreateSut();

        var snapshot = new UAuthTokenSnapshot(
            Token: CreateToken("expected-jwt"),
            Generation: 1,
            Epoch: 1);

        var result = await sut.SendAsync(
            snapshot,
            Xunit.TestContext.Current.CancellationToken);

        result.Should().BeSameAs(response);

        AssertInvocation(
            "/auth/refresh",
            "expected-jwt");
    }

    [Fact]
    public async Task SendAsync_WithExpiredJwt_ForwardsContinuityProof()
    {
        SetupResponse();

        var sut = CreateSut();

        var snapshot = new UAuthTokenSnapshot(
            Token: CreateToken(
                "expired-jwt",
                expiresAt: DateTimeOffset.UtcNow.AddMinutes(-10)),
            Generation: 1,
            Epoch: 1);

        await sut.SendAsync(
            snapshot,
            Xunit.TestContext.Current.CancellationToken);

        AssertInvocation(
            "/auth/refresh",
            "expired-jwt");
    }

    [Fact]
    public async Task SendAsync_WithOpaqueSnapshot_DoesNotForwardAccessToken()
    {
        SetupResponse();

        var sut = CreateSut();

        var snapshot = new UAuthTokenSnapshot(
            Token: CreateToken(
                "opaque-token",
                TokenFormat.Opaque),
            Generation: 1,
            Epoch: 1);

        await sut.SendAsync(
            snapshot,
            Xunit.TestContext.Current.CancellationToken);

        AssertInvocation(
            "/auth/refresh",
            expectedAccessToken: null);
    }

    [Fact]
    public async Task SendAsync_WithoutToken_PreservesCookieRecovery()
    {
        SetupResponse();

        var sut = CreateSut();

        var snapshot = new UAuthTokenSnapshot(
            Token: null,
            Generation: 0,
            Epoch: 0);

        await sut.SendAsync(
            snapshot,
            Xunit.TestContext.Current.CancellationToken);

        AssertInvocation(
            "/auth/refresh",
            expectedAccessToken: null);
    }

    [Fact]
    public async Task SendAsync_LegacyOverload_DoesNotForwardAccessToken()
    {
        SetupResponse();

        var sut = CreateSut();

        await sut.SendAsync(
            Xunit.TestContext.Current.CancellationToken);

        AssertInvocation(
            "/auth/refresh",
            expectedAccessToken: null);
    }

    [Fact]
    public async Task SendAsync_UsesExpectedSnapshotInsteadOfCurrentStoredToken()
    {
        SetupResponse();

        var sut = CreateSut();

        _tokenStore.Replace(
            CreateToken("current-jwt"));

        var expected = new UAuthTokenSnapshot(
            Token: CreateToken("original-jwt"),
            Generation: 1,
            Epoch: 1);

        await sut.SendAsync(
            expected,
            Xunit.TestContext.Current.CancellationToken);

        AssertInvocation(
            "/auth/refresh",
            "original-jwt");
    }

    [Theory]
    [InlineData("/auth", "/auth/refresh")]
    [InlineData("/custom-auth", "/custom-auth/refresh")]
    [InlineData("/custom-auth/", "/custom-auth/refresh")]
    [InlineData(
        "https://auth.example.com/auth",
        "https://auth.example.com/auth/refresh")]
    public async Task SendAsync_UsesConfiguredBasePath(
        string basePath,
        string expectedUrl)
    {
        SetupResponse();

        var sut = CreateSut(options =>
        {
            options.Endpoints.BasePath = basePath;
        });

        await sut.SendAsync(
            Xunit.TestContext.Current.CancellationToken);

        AssertInvocation(
            expectedUrl,
            expectedAccessToken: null);
    }

    [Fact]
    public async Task SendAsync_UsesConfiguredRefreshEndpoint()
    {
        SetupResponse();

        var sut = CreateSut(options =>
        {
            options.Endpoints.Refresh = "/renew";
        });

        await sut.SendAsync(
            Xunit.TestContext.Current.CancellationToken);

        AssertInvocation(
            "/auth/renew",
            expectedAccessToken: null);
    }

    [Theory]
    [InlineData(
        "/auth",
        "/tenant-a/auth/refresh")]
    [InlineData(
        "https://auth.example.com/auth",
        "https://auth.example.com/tenant-a/auth/refresh")]
    public async Task SendAsync_WithRouteTenant_UsesTenantAwareUrl(
        string basePath,
        string expectedUrl)
    {
        SetupResponse();

        var sut = CreateSut(options =>
        {
            options.Endpoints.BasePath = basePath;
            options.MultiTenant.Enabled = true;
            options.MultiTenant.Transport = TenantTransport.Route;
            options.MultiTenant.Tenant = "tenant-a";
        });

        var snapshot = new UAuthTokenSnapshot(
            Token: CreateToken("tenant-jwt"),
            Generation: 1,
            Epoch: 1);

        await sut.SendAsync(
            snapshot,
            Xunit.TestContext.Current.CancellationToken);

        AssertInvocation(
            expectedUrl,
            "tenant-jwt");
    }

    [Theory]
    [InlineData(204, true)]
    [InlineData(401, false)]
    [InlineData(429, false)]
    [InlineData(500, false)]
    public async Task SendAsync_PreservesTransportResponse(
        int status,
        bool success)
    {
        var expected = SetupResponse(status, success);

        var sut = CreateSut();

        var snapshot = new UAuthTokenSnapshot(
            Token: CreateToken("expected-jwt"),
            Generation: 1,
            Epoch: 1);

        var result = await sut.SendAsync(
            snapshot,
            Xunit.TestContext.Current.CancellationToken);

        result.Should().BeSameAs(expected);
        result.Status.Should().Be(status);
        result.Ok.Should().Be(success);

        AssertInvocation(
            "/auth/refresh",
            "expected-jwt");
    }

    [Fact]
    public async Task SendAsync_WhenCancelled_DoesNotInvokeJavascript()
    {
        var sut = CreateSut();

        using var cts = new CancellationTokenSource();
        cts.Cancel();

        var snapshot = new UAuthTokenSnapshot(
            Token: CreateToken("expected-jwt"),
            Generation: 1,
            Epoch: 1);

        var act = () => sut.SendAsync(
            snapshot,
            cts.Token);

        await act.Should()
            .ThrowAsync<OperationCanceledException>();

        JSInterop.Invocations.Should().BeEmpty();

        _bootstrapper.Verify(
            x => x.EnsureStartedAsync(),
            Times.Never);
    }

    [Fact]
    public async Task SendAsync_WhenJavascriptReturnsNull_PropagatesProtocolFailure()
    {
        JSInterop
            .Setup<UAuthTransportResult>(
                "uauth.post",
                _ => true)
            .SetResult(null!);

        var sut = CreateSut();

        var snapshot = new UAuthTokenSnapshot(
            Token: CreateToken("expected-jwt"),
            Generation: 1,
            Epoch: 1);

        var act = () => sut.SendAsync(
            snapshot,
            Xunit.TestContext.Current.CancellationToken);

        await act.Should()
            .ThrowAsync<UAuthProtocolException>();

        AssertInvocation(
            "/auth/refresh",
            "expected-jwt");
    }

    private UAuthRefreshTransport CreateSut(
        Action<UAuthClientOptions>? configure = null)
    {
        var options = new UAuthClientOptions
        {
            ApplicationProfile =
                UAuthApplicationProfile.BlazorWasm
        };

        options.Endpoints.BasePath = "/auth";
        options.Endpoints.Refresh = "/refresh";

        configure?.Invoke(options);

        var wrappedOptions = Options.Create(options);

        var navigation =
            Services.GetRequiredService<NavigationManager>();

        var requestClient = new UAuthRequestClient(
            JSInterop.JSRuntime,
            _bootstrapper.Object,
            wrappedOptions,
            _tokenStore,
            navigation);

        return new UAuthRefreshTransport(
            requestClient,
            wrappedOptions);
    }

    private UAuthTransportResult SetupResponse(
        int status = 204,
        bool success = true)
    {
        var response = new UAuthTransportResult
        {
            Ok = success,
            Status = status
        };

        JSInterop
            .Setup<UAuthTransportResult>(
                "uauth.post",
                _ => true)
            .SetResult(response);

        return response;
    }

    private void AssertInvocation(
        string expectedUrl,
        string? expectedAccessToken)
    {
        var invocation = JSInterop.Invocations
            .Single(x => x.Identifier == "uauth.post");

        var argument = invocation.Arguments.Single()!;

        GetProperty<string>(argument, "url")
            .Should().Be(expectedUrl);

        GetProperty<string>(argument, "mode")
            .Should().Be("fetch");

        GetProperty<string?>(argument, "accessToken")
            .Should().Be(expectedAccessToken);

        JSInterop.VerifyInvoke("uauth.post", 1);
    }

    private static AccessToken CreateToken(
        string value,
        TokenFormat format = TokenFormat.Jwt,
        DateTimeOffset? expiresAt = null)
    {
        return new AccessToken
        {
            Token = value,
            Format = format,
            ExpiresAt = expiresAt ??
                DateTimeOffset.UtcNow.AddMinutes(10)
        };
    }

    private static T GetProperty<T>(
        object instance,
        string propertyName)
    {
        var property = instance
            .GetType()
            .GetProperty(propertyName);

        property.Should().NotBeNull(
            $"JS request should contain property '{propertyName}'");

        return (T)property!.GetValue(instance)!;
    }
}
