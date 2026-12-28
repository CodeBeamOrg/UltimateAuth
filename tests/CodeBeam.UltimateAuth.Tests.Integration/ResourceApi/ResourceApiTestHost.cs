using CodeBeam.UltimateAuth.Tests.Integration.Infrastructure;
﻿using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.Core.Options;
using CodeBeam.UltimateAuth.Server;
using CodeBeam.UltimateAuth.Server.Abstractions;
using CodeBeam.UltimateAuth.Server.Auth;
using CodeBeam.UltimateAuth.Server.Domain;
using CodeBeam.UltimateAuth.Server.Extensions;
using CodeBeam.UltimateAuth.Server.Options;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Moq;

namespace CodeBeam.UltimateAuth.Tests.Integration.ResourceApi;

internal sealed class ResourceApiTestHost : IAsyncDisposable
{
    private readonly WebApplication _app;
    private int _disposed;

    public HttpClient Client { get; }

    private ResourceApiTestHost(
        WebApplication app,
        HttpClient client)
    {
        _app = app;
        Client = client;
    }

    public static async Task<ResourceApiTestHost> CreateAsync(
        ISessionValidator sessionValidator,
        Action<IServiceCollection>? configureServices = null,
        Action<UAuthResourceApiOptions>? configureResourceApi = null)
    {
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();

        builder.Services.AddControllers()
            .AddApplicationPart(typeof(TestResourceController).Assembly);

        builder.Services.AddUltimateAuthResourceApi(options =>
        {
            options.Hub.BaseUrl = "https://uauth.test";
            options.Auth.Mode = UAuthMode.PureOpaque;
            options.Auth.SessionId.Mode = SurrogateTransport.Header;

            configureResourceApi?.Invoke(options);
        });

        // The caller owns this instance. DI does not dispose instance registrations.
        builder.Services.AddSingleton<ISessionValidator>(sessionValidator);

        var applicationProfile = UAuthApplicationProfile.BlazorServer;

        var profileReader = new Mock<IApplicationProfileReader>();

        profileReader
            .Setup(x => x.ReadAsync(It.IsAny<HttpContext>()))
            .ReturnsAsync(applicationProfile);

        builder.Services.AddSingleton(profileReader.Object);

        var effective = new EffectiveUAuthServerOptions
        {
            Mode = UAuthMode.PureOpaque,
            Options = new UAuthServerOptions()
        };

        var effectiveOptionsProvider =
            new Mock<IEffectiveServerOptionsProvider>();

        effectiveOptionsProvider
            .Setup(x => x.GetEffective(
                It.IsAny<TenantKey>(),
                applicationProfile))
            .Returns(effective);

        builder.Services.AddSingleton(
            effectiveOptionsProvider.Object);

        // Resource API tests authenticate with:
        // Authorization: Bearer <session-id>
        var authenticationResponse = new EffectiveAuthResponse(
            new EffectiveSurrogateTransport(
                SurrogateKind.SessionId,
                TokenFormat.Opaque,
                SurrogateTransport.Header,
                name: "Authorization",
                headerFormat: HeaderValueFormat.Bearer),
            EffectiveSurrogateTransport.Disabled(SurrogateKind.AccessToken),
            EffectiveSurrogateTransport.Disabled(SurrogateKind.RefreshToken),
            EffectiveRedirectResponse.Disabled);

        var authResponseResolver = new Mock<IAuthResponseResolver>();

        authResponseResolver
            .Setup(x => x.ResolveForAuthentication(
                UAuthMode.PureOpaque,
                applicationProfile,
                effective))
            .Returns(authenticationResponse);

        builder.Services.AddSingleton(
            authResponseResolver.Object);

        // Allow individual tests to override registrations.
        configureServices?.Invoke(builder.Services);

        var app = builder.Build();
        var startAttempted = false;
        try
        {
            app.UseUltimateAuthResourceApiWithAspNetCore();

            app.MapControllers();

            startAttempted = true;
            await app.StartAsync();

            return new ResourceApiTestHost(
                app,
                app.GetTestClient());
        }
        catch (Exception failure)
        {
            await TestHttpHostCleanup.DisposeAsync(app, stop: startAttempted, failure: failure);
            throw;
        }
    }

    public ValueTask DisposeAsync()
        => Interlocked.Exchange(ref _disposed, 1) == 0
            ? TestHttpHostCleanup.DisposeAsync(_app, Client)
            : ValueTask.CompletedTask;
}
