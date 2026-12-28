using CodeBeam.UltimateAuth.Tests.Infrastructure.Concurrency;
using CodeBeam.UltimateAuth.Tests.Infrastructure.Time;
using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Server.Extensions;
using CodeBeam.UltimateAuth.Server.Stores;
using CodeBeam.UltimateAuth.Tests.Unit.Helpers;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using System.Diagnostics;
using System.Security.Cryptography;

namespace CodeBeam.UltimateAuth.Tests.Unit.Server;

public sealed class AuthArtifactCleanupServiceTests
{
    [Fact]
    public async Task HostedService_RemovesExpiredArtifactsWithoutAccess()
    {
        var now = new DateTimeOffset(2026, 11, 13, 12, 0, 0, TimeSpan.Zero);

        var clock = new ManualClock();
        clock.Set(now);

        var builder = Host.CreateApplicationBuilder();

        // Must be registered before AddUltimateAuthServer, which uses TryAddSingleton<IClock>.
        builder.Services.AddSingleton<IClock>(clock);

        builder.Services.AddUltimateAuthServer(options =>
        {
            options.AuthArtifacts.MaxEntries = 100;
            options.AuthArtifacts.CleanupInterval = TimeSpan.FromSeconds(1);
            options.Cryptography.JwtSigningKey = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
            options.Cryptography.TokenHashingKey = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
        });

        using var host = builder.Build();

        Exception? failure = null;
        try
        {
            await host.StartAsync(TestContext.Current.CancellationToken);

            var store = Assert.IsType<InMemoryAuthStore>(host.Services.GetRequiredService<IAuthStore>());

            var flow = AuthFlowTestFactory.LoginSuccess();
            var key = new AuthArtifactKey("unread-expired");

            var artifact = new LoginPreviewArtifact(
                flow.Tenant,
                UserKey.New(),
                CredentialType.Password,
                flow.Device.DeviceId!.Value.Value,
                "alice",
                flow.ApplicationProfile,
                "fingerprint",
                now.AddMinutes(1));

            await store.StoreAsync(key, artifact, TestContext.Current.CancellationToken);

            Assert.Equal(1, store.Count);

            // Expire the artifact without accessing its key.
            clock.Advance(TimeSpan.FromMinutes(2));

            var timeout = TimeSpan.FromSeconds(5);
            var stopwatch = Stopwatch.StartNew();

            while (store.Count != 0 && stopwatch.Elapsed < timeout)
            {
                await Task.Delay(50, TestContext.Current.CancellationToken);
            }

            Assert.True(store.Count == 0,
                $"The hosted cleanup left {store.Count} artifact(s) after {stopwatch.Elapsed}.");
        }
        catch (Exception ex)
        {
            failure = ex;
            throw;
        }
        finally
        {
            using var shutdown = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            await TestOperation.DrainAsync(host.StopAsync(shutdown.Token), "artifact cleanup host shutdown",
                TimeSpan.FromSeconds(12), failure);
        }
    }
}
