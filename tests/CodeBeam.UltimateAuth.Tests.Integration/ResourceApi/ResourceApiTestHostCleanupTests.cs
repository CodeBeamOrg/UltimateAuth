using CodeBeam.UltimateAuth.Server;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Moq;

namespace CodeBeam.UltimateAuth.Tests.Integration.ResourceApi;

public sealed class ResourceApiTestHostCleanupTests
{
    [Fact]
    public async Task FailedStartupStopsAndDisposesHostAndPreservesStartupFailure()
    {
        var startupFailure = new InvalidOperationException("Injected startup failure");
        var stopFailure = new InvalidOperationException("Injected shutdown failure");
        var service = new HostedProbe(startupFailure, stopFailure);

        var actual = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            ResourceApiTestHost.CreateAsync(Mock.Of<ISessionValidator>(), services =>
                services.AddSingleton<IHostedService>(_ => service)));

        Assert.Same(startupFailure, actual);
        Assert.Same(stopFailure, actual.Data["HttpApplicationStop"]);
        Assert.Equal(new[] { "start", "stop", "dispose" }, service.Events);
    }

    [Fact]
    public async Task FailedShutdownStillDisposesHostAndLeavesCallerOwnedValidatorAlive()
    {
        var stopFailure = new InvalidOperationException("Injected shutdown failure");
        var service = new HostedProbe(null, stopFailure);
        var validator = new Mock<ISessionValidator>();
        var callerOwned = validator.As<IDisposable>();
        var host = await ResourceApiTestHost.CreateAsync(validator.Object, services =>
            services.AddSingleton<IHostedService>(sp =>
            {
                using var scope = sp.CreateScope();
                Assert.Same(validator.Object, scope.ServiceProvider.GetRequiredService<ISessionValidator>());
                return service;
            }));

        var actual = await Assert.ThrowsAsync<InvalidOperationException>(() => host.DisposeAsync().AsTask());

        Assert.Same(stopFailure, actual);
        await host.DisposeAsync();
        Assert.Equal(new[] { "start", "stop", "dispose" }, service.Events);
        callerOwned.Verify(value => value.Dispose(), Times.Never);
    }

    private sealed class HostedProbe(Exception? startupFailure, Exception? stopFailure) : IHostedService, IAsyncDisposable
    {
        public List<string> Events { get; } = [];

        public Task StartAsync(CancellationToken cancellationToken)
        {
            Events.Add("start");
            return startupFailure is null ? Task.CompletedTask : Task.FromException(startupFailure);
        }

        public Task StopAsync(CancellationToken cancellationToken)
        {
            Events.Add("stop");
            return stopFailure is null ? Task.CompletedTask : Task.FromException(stopFailure);
        }

        public ValueTask DisposeAsync()
        {
            Events.Add("dispose");
            return ValueTask.CompletedTask;
        }
    }
}
