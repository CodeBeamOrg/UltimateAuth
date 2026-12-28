using CodeBeam.UltimateAuth.Server.Flows;
using CodeBeam.UltimateAuth.Server.Services;
using CodeBeam.UltimateAuth.Server.Stores;
using CodeBeam.UltimateAuth.Tests.Unit.Helpers;
using AwesomeAssertions;
using Microsoft.Extensions.DependencyInjection;

namespace CodeBeam.UltimateAuth.Tests.Unit;

public class PkceTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 1, 12, 0, 0, TimeSpan.Zero);
    [Fact]
    public void Pkce_Should_Succeed_With_Valid_Data()
    {
        var validator = new PkceAuthorizationValidator();
        var (artifact, verifier) = TestPkceFactory.Create(Now);
        var result = validator.Validate(artifact, verifier, artifact.Context, Now);

        result.IsSuccess.Should().BeTrue();
    }

    [Fact]
    public void Pkce_Should_Fail_With_Invalid_Verifier()
    {
        var validator = new PkceAuthorizationValidator();
        var (artifact, _) = TestPkceFactory.Create(Now);
        var result = validator.Validate(artifact, "wrong_verifier", artifact.Context, Now);

        result.IsSuccess.Should().BeFalse();
        result.FailureReason.Should().Be(PkceValidationFailureReason.InvalidVerifier);
    }

    //[Fact]
    //public void Pkce_Should_Fail_On_Device_Mismatch()
    //{
    //    var validator = new PkceAuthorizationValidator();
    //    var (artifact, verifier) = TestPkceFactory.Create(Now);

    //    var wrongContext = new PkceContextSnapshot(
    //        artifact.Context.ApplicationProfile,
    //        artifact.Context.Tenant,
    //        artifact.Context.RedirectUri,
    //        device: TestDevice.Alternative()
    //    );

    //    var result = validator.Validate(artifact, verifier, wrongContext, Now);

    //    result.Success.Should().BeFalse();
    //    result.FailureReason.Should().Be(PkceValidationFailureReason.ContextMismatch);
    //}

    [Fact]
    public async Task Refresh_Should_Generate_New_AuthorizationCode()
    {
        await using var runtime = await TestAuthRuntime.CreateAsync();

        await using var scope = runtime.CreateAsyncScope();

        var store = scope.ServiceProvider.GetRequiredService<IAuthStore>();
        var pkceService = scope.ServiceProvider.GetRequiredService<IPkceService>();

        var (artifact, _) = TestPkceFactory.Create(runtime.Clock.UtcNow);

        await store.StoreAsync(artifact.AuthorizationCode, artifact, cancellationToken: TestContext.Current.CancellationToken);

        var hub = TestHubFactory.Create(artifact);

        var refreshed = await pkceService.RefreshAsync(hub, ct: TestContext.Current.CancellationToken);

        refreshed.AuthorizationCode.Should().NotBe(artifact.AuthorizationCode.Value);
    }

    [Fact]
    public async Task Refresh_Should_Store_New_PkceArtifact()
    {
        await using var runtime = await TestAuthRuntime.CreateAsync();

        await using var scope = runtime.CreateAsyncScope();

        var store = scope.ServiceProvider.GetRequiredService<IAuthStore>();
        var pkceService = scope.ServiceProvider.GetRequiredService<IPkceService>();

        var (artifact, _) = TestPkceFactory.Create(runtime.Clock.UtcNow);

        await store.StoreAsync(artifact.AuthorizationCode, artifact, cancellationToken: TestContext.Current.CancellationToken);

        var hub = TestHubFactory.Create(artifact);

        var refreshed = await pkceService.RefreshAsync(hub, ct: TestContext.Current.CancellationToken);

        var stored = await store.GetAsync(new AuthArtifactKey(refreshed.AuthorizationCode), cancellationToken: TestContext.Current.CancellationToken);

        stored.Should().NotBeNull();
    }

    [Fact]
    public async Task Refresh_Should_Invalidate_Old_Code()
    {
        await using var runtime = await TestAuthRuntime.CreateAsync();
        await using var scope = runtime.CreateAsyncScope();
        var store = scope.ServiceProvider.GetRequiredService<IAuthStore>();
        var pkceService = scope.ServiceProvider.GetRequiredService<IPkceService>();

        var (artifact, _) = TestPkceFactory.Create(runtime.Clock.UtcNow);
        await store.StoreAsync(artifact.AuthorizationCode, artifact, cancellationToken: TestContext.Current.CancellationToken);
        var hub = TestHubFactory.Create(artifact);
        var refreshed = await pkceService.RefreshAsync(hub, ct: TestContext.Current.CancellationToken);
        var old = await store.GetAsync(artifact.AuthorizationCode, cancellationToken: TestContext.Current.CancellationToken);

        old.Should().BeNull();
    }

    [Fact]
    public async Task Refresh_Should_Preserve_Context()
    {
        await using var runtime = await TestAuthRuntime.CreateAsync();
        await using var scope = runtime.CreateAsyncScope();
        var pkceService = scope.ServiceProvider.GetRequiredService<IPkceService>();

        var (artifact, _) = TestPkceFactory.Create(runtime.Clock.UtcNow);
        var hub = TestHubFactory.Create(artifact);
        var refreshed = await pkceService.RefreshAsync(hub, ct: TestContext.Current.CancellationToken);

        var store = scope.ServiceProvider.GetRequiredService<IAuthStore>();
        var newArtifact = await store.GetAsync(new AuthArtifactKey(refreshed.AuthorizationCode), cancellationToken: TestContext.Current.CancellationToken) as PkceAuthorizationArtifact;

        newArtifact!.Context.Device.Should().BeEquivalentTo(artifact.Context.Device);
    }
}
