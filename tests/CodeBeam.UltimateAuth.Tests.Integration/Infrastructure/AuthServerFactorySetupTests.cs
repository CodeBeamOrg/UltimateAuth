using CodeBeam.UltimateAuth.Tests.Infrastructure.Data;
using System.Net;
using System.Net.Http.Json;
using CodeBeam.UltimateAuth.Core.Defaults;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Server.Domain;
using CodeBeam.UltimateAuth.Server.Options;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace CodeBeam.UltimateAuth.Tests.Integration.Infrastructure;

public sealed class AuthServerFactorySetupTests
{
    [Fact]
    public async Task IndependentHostsOwnTheirClocksAndUserStores()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var peer = new AuthServerFactory();
        var initialTime = peer.Clock.UtcNow;
        var data = new TestData(peer.Clock);
        var identifier = $"isolation-{data.Ids.NewUser()}@example.test";

        await using (var first = new AuthServerFactory())
        {
            await first.CreateLoginUserAsync(identifier, ct: ct);
            first.Clock.Advance(TimeSpan.FromDays(1));
            Assert.Equal(initialTime.AddDays(1), first.Clock.UtcNow);
            Assert.Equal(initialTime, peer.Clock.UtcNow);

            // Both live hosts must accept the same identifier in independent stores.
            await peer.CreateLoginUserAsync(identifier, ct: ct);
        }

        await peer.CreateLoginUserAsync($"peer-{Guid.NewGuid():N}@example.test", ct: ct);
        Assert.Equal(initialTime, peer.Clock.UtcNow);
    }

    [Fact]
    public async Task ManualCookieClientsPreserveRedirectsAndKeepRequestStateLocal()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var factory = AuthServerFactory.CreateWithServices(
            services => services.AddSingleton<IStartupFilter, ClientProbe>());
        using var second = factory.CreateManualCookieClient(deviceId: null, origin: null);

        using (var first = factory.CreateManualCookieClient(
            deviceId: "explicit-test-device-0001",
            origin: "https://client.example.test",
            applicationProfile: "Maui",
            baseAddress: new Uri("https://host.example.test")))
        {
            Assert.NotSame(first, second);
            Assert.Equal("host.example.test", first.BaseAddress!.Host);

            using var redirect = await first.GetAsync("/__client-probe/redirect", ct);
            Assert.Equal(HttpStatusCode.Redirect, redirect.StatusCode);
            Assert.Equal("/__client-probe/read", redirect.Headers.Location?.OriginalString);
            Assert.Contains("probe=issued; path=/", redirect.Headers.GetValues("Set-Cookie"), StringComparer.OrdinalIgnoreCase);

            var read = await first.GetFromJsonAsync<ProbeHeaders>("/__client-probe/read", ct);
            Assert.NotNull(read);
            Assert.Equal("explicit-test-device-0001", read.Device);
            Assert.Equal("https://client.example.test", read.Origin);
            Assert.Equal("Maui", read.Profile);
            Assert.Empty(read.Cookie);

            first.DefaultRequestHeaders.Add("Cookie", "probe=manual");
            read = await first.GetFromJsonAsync<ProbeHeaders>("/__client-probe/read", ct);
            Assert.Equal("probe=manual", read!.Cookie);
        }

        var independent = await second.GetFromJsonAsync<ProbeHeaders>("/__client-probe/read", ct);
        Assert.NotNull(independent);
        Assert.Empty(independent.Device);
        Assert.Empty(independent.Origin);
        Assert.Empty(independent.Profile);
        Assert.Empty(independent.Cookie);
    }

    [Fact]
    public async Task ExplicitModeAndTransportConfigurationRespectOverrideOrder()
    {
        await using var hybrid = AuthServerFactory.CreateForMode(
            UAuthMode.Hybrid,
            configureServer: options =>
            {
                options.Transport.Default = SurrogateTransport.Header;
                options.Transport.SessionId.Mode = SurrogateTransport.Header;
                options.Transport.AccessToken.Mode = SurrogateTransport.Header;
                options.Transport.RefreshToken.Mode = SurrogateTransport.Cookie;
                options.RateLimiting.Enabled = true;
                options.DeviceLimits.MaxDevices = 4;
                options.Login.IncludeFailureDetails = true;
            },
            configureServices: services => services.PostConfigure<UAuthServerOptions>(
                options => options.Transport.SessionId.Mode = SurrogateTransport.Cookie));
        await using var opaque = AuthServerFactory.CreateForMode(UAuthMode.PureOpaque);

        var configured = hybrid.Services.GetRequiredService<IOptions<UAuthServerOptions>>().Value;
        Assert.Equal(UAuthMode.Hybrid, configured.AuthMode);
        Assert.Equal(SurrogateTransport.Header, configured.Transport.Default);
        Assert.Equal(SurrogateTransport.Cookie, configured.Transport.SessionId.Mode);
        Assert.Equal(SurrogateTransport.Header, configured.Transport.AccessToken.Mode);
        Assert.Equal(SurrogateTransport.Cookie, configured.Transport.RefreshToken.Mode);
        Assert.True(configured.RateLimiting.Enabled);
        Assert.Equal(4, configured.DeviceLimits.MaxDevices);
        Assert.True(configured.Login.IncludeFailureDetails);

        var defaults = opaque.Services.GetRequiredService<IOptions<UAuthServerOptions>>().Value;
        Assert.NotSame(configured, defaults);
        Assert.Equal(UAuthMode.PureOpaque, defaults.AuthMode);
        Assert.Equal(SurrogateTransport.Cookie, defaults.Transport.Default);
        Assert.False(defaults.RateLimiting.Enabled);
        Assert.Null(defaults.DeviceLimits.MaxDevices);
        Assert.Empty(defaults.DeviceLimits.TypeLimits);
        Assert.False(defaults.Login.IncludeFailureDetails);
    }

    private sealed record ProbeHeaders(string Device, string Origin, string Profile, string Cookie);

    private sealed class ClientProbe : IStartupFilter
    {
        public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
        {
            app.Use(async (context, nextRequest) =>
            {
                if (context.Request.Path == "/__client-probe/redirect")
                {
                    context.Response.Cookies.Append("probe", "issued");
                    context.Response.Redirect("/__client-probe/read");
                    return;
                }

                if (context.Request.Path == "/__client-probe/read")
                {
                    var headers = context.Request.Headers;
                    await context.Response.WriteAsJsonAsync(new ProbeHeaders(
                        headers[UAuthConstants.Headers.DeviceId].ToString(),
                        headers.Origin.ToString(),
                        headers[UAuthConstants.Headers.ApplicationProfile].ToString(),
                        headers.Cookie.ToString()));
                    return;
                }

                await nextRequest(context);
            });

            next(app);
        };
    }
}
