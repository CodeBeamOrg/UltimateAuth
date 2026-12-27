using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Defaults;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.InMemory;
using CodeBeam.UltimateAuth.Server;
using CodeBeam.UltimateAuth.Server.Domain;
using CodeBeam.UltimateAuth.Server.Abstractions;
using CodeBeam.UltimateAuth.Server.Extensions;
using CodeBeam.UltimateAuth.Server.ResourceApi;
using CodeBeam.UltimateAuth.Server.Options;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.IdentityModel.Tokens;
using Moq;
using Microsoft.IdentityModel.JsonWebTokens;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Net;
using System.Net.Http.Headers;

namespace CodeBeam.UltimateAuth.Tests.Integration.ResourceApi;

public sealed class RemoteHubCompatibilityTests
{
    private const string SessionValue = "test-resource-session-000000000000000000000001";
    private const string TenantName = "tenant-a";
    private const string HubTenantHeader = "X-Hub-Tenant";
    private const string Issuer = "https://issuer.test";
    private const string Audience = "resource-api";
    private const string KeyId = "uauth-hs256-v1";
    private static readonly TenantKey Tenant = TenantKey.FromExternal(TenantName);
    private static readonly UserKey User = UserKey.New();

    [Theory]
    [InlineData(UAuthMode.PureOpaque, true, false, SurrogateTransport.Header, HeaderValueFormat.Raw)]
    [InlineData(UAuthMode.Hybrid, false, true, SurrogateTransport.Cookie, HeaderValueFormat.Bearer)]
    [InlineData(UAuthMode.Hybrid, true, true, SurrogateTransport.Header, HeaderValueFormat.Bearer)]
    [InlineData(UAuthMode.SemiHybrid, true, true, SurrogateTransport.Cookie, HeaderValueFormat.Bearer)]
    public async Task ResourceApi_ShouldValidateWithConfiguredHub(
        UAuthMode mode, bool route, bool header, SurrogateTransport transport, HeaderValueFormat format)
    {
        var ct = TestContext.Current.CancellationToken;
        var session = AuthSessionId.Parse(SessionValue);
        var device = DeviceId.Create("device-id-0000000001");
        var semiHybrid = mode == UAuthMode.SemiHybrid;
        var key = CreateSigningKey();
        var validator = new Mock<ISessionValidator>();
        validator.Setup(x => x.ValidateSessionAsync(It.IsAny<SessionValidationContext>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync((SessionValidationContext context, CancellationToken _) => ValidateSession(context));

        var lineage = new Mock<ISessionLineageValidator>();
        lineage.Setup(x => x.ValidateAsync(It.IsAny<SessionValidationContext>(), SessionIdPurpose.MetadataOnly, It.IsAny<CancellationToken>()))
            .ReturnsAsync((SessionValidationContext context, SessionIdPurpose _, CancellationToken _) => ValidateSession(context));

        SessionValidationResult ValidateSession(SessionValidationContext context)
            => context.Tenant == Tenant && context.SessionId == session && context.Device.DeviceId == device
                ? SessionValidationResult.Active(Tenant, User, session, SessionChainId.New(), SessionRootId.New(),
                    ClaimsSnapshot.Empty, DateTimeOffset.UtcNow, device, UserStatus.Active)
                : SessionValidationResult.Invalid(SessionState.NotFound);

        var snapshot = new Mock<IAuthStateSnapshotFactory>();
        snapshot.Setup(x => x.CreateAsync(It.IsAny<SessionValidationResult>(), It.IsAny<CancellationToken>()))
            .ReturnsAsync(new AuthStateSnapshot
            {
                Identity = new AuthIdentitySnapshot
                {
                    Tenant = Tenant,
                    UserKey = User,
                    UserStatus = UserStatus.Active,
                    AuthenticatedAt = DateTimeOffset.UtcNow
                },
                Claims = ClaimsSnapshot.Empty
            });

        var hubBuilder = WebApplication.CreateBuilder(new WebApplicationOptions { EnvironmentName = "Development" });
        hubBuilder.WebHost.UseTestServer();
        hubBuilder.Services.AddDataProtection().UseEphemeralDataProtectionProvider();
        hubBuilder.Services.AddUltimateAuthServer(options =>
        {
            options.AuthMode = mode;
            options.Endpoints.BasePath = "/identity";
            options.MultiTenant.Enabled = true;
            options.MultiTenant.EnableRoute = route;
            options.MultiTenant.EnableHeader = header;
            options.MultiTenant.HeaderName = HubTenantHeader;
            if (semiHybrid)
            {
                options.Token.Issuer = Issuer;
                options.Token.Audience = Audience;
                options.Token.KeyId = KeyId;
                options.Cryptography.JwtSigningKey = Convert.ToBase64String(key.Key);
                options.Transport.AccessToken.Mode = transport;
                options.Cookie.AccessToken.Name = "hub-access-token";
            }
            else
            {
                options.Transport.SessionId.Mode = transport;
                options.Transport.SessionId.HeaderName = "X-Hub-Session";
                options.Transport.SessionId.HeaderFormat = format;
                options.Cookie.Session.Name = "hub-session";
            }
        }).AddUltimateAuthInMemory();
        hubBuilder.Services.Replace(ServiceDescriptor.Scoped<ISessionValidator>(_ => validator.Object));
        hubBuilder.Services.Replace(ServiceDescriptor.Scoped<ISessionLineageValidator>(_ => lineage.Object));
        hubBuilder.Services.Replace(ServiceDescriptor.Scoped<IAuthStateSnapshotFactory>(_ => snapshot.Object));

        await using var hub = hubBuilder.Build();
        hub.UsePathBase("/gateway");
        hub.UseRouting();
        hub.UseUltimateAuthWithAspNetCore(useRateLimiting: false);
        hub.MapUltimateAuthEndpoints();
        await hub.StartAsync(ct);

        await using var resource = await ResourceApiTestHost.CreateAsync(validator.Object, services =>
        {
            services.AddHttpClient<RemoteHubValidationService>()
                .ConfigurePrimaryHttpMessageHandler(() => hub.GetTestServer().CreateHandler());
            services.RemoveAll<ISessionValidator>();
            services.AddHttpClient<ISessionValidator, RemoteSessionValidator>()
                .ConfigurePrimaryHttpMessageHandler(() => hub.GetTestServer().CreateHandler());
        }, options =>
        {
            options.Auth.Mode = mode;
            options.MultiTenant.Enabled = true;
            options.MultiTenant.EnableHeader = true;
            options.MultiTenant.HeaderName = "X-Resource-Tenant";
            options.Hub.BaseUrl = "http://localhost/gateway";
            options.Hub.EndpointBasePath = "/identity/";
            options.Hub.EnableTenantRoute = route;
            options.Hub.EnableTenantHeader = header;
            options.Hub.TenantHeaderName = HubTenantHeader;
            if (semiHybrid)
            {
                ConfigureJwtValidation(options, key);
                options.Auth.Validation.Default = UAuthValidationRequirement.HubValidated;
                options.Hub.AccessTokenTransport = transport;
                options.Hub.AccessTokenCookieName = "hub-access-token";
            }
            options.Hub.SessionTransport = transport;
            options.Hub.SessionHeaderName = "X-Hub-Session";
            options.Hub.SessionHeaderFormat = format;
            options.Hub.SessionCookieName = "hub-session";
        });

        var credential = semiHybrid ? CreateAccessToken(key, Tenant, device, session) : SessionValue;
        resource.Client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", credential);
        resource.Client.DefaultRequestHeaders.Add("X-Resource-Tenant", TenantName);
        resource.Client.DefaultRequestHeaders.Add(HubTenantHeader, "unrelated");
        resource.Client.DefaultRequestHeaders.Add(UAuthConstants.Headers.DeviceId, device.Value);

        using var response = await resource.Client.GetAsync("/__tests/resource/authenticated", ct);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task PureJwt_StandardValidation_ShouldAuthenticateWithoutCallingHub()
    {
        var ct = TestContext.Current.CancellationToken;
        var key = CreateSigningKey();
        var device = DeviceId.Create("device-id-0000000001");
        var token = CreateAccessToken(key, TenantKey.Single, device);

        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Services.AddUltimateAuthResourceApi(options =>
        {
            options.Auth.Mode = UAuthMode.PureJwt;
            ConfigureJwtValidation(options, key);
        });
        builder.Services.ConfigureHttpClientDefaults(client =>
            client.ConfigurePrimaryHttpMessageHandler(() => new RejectHubRequestHandler()));

        await using var app = builder.Build();
        app.UseRouting();
        app.UseUltimateAuthResourceApiWithAspNetCore();
        app.MapGet("/protected", () => "authenticated").RequireAuthorization();
        await app.StartAsync(ct);

        using var client = app.GetTestClient();
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        client.DefaultRequestHeaders.Add(UAuthConstants.Headers.DeviceId, device.Value);

        using var response = await client.GetAsync("/protected", ct);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    private static SymmetricSecurityKey CreateSigningKey()
        => new(RandomNumberGenerator.GetBytes(32)) { KeyId = KeyId };

    private static string CreateAccessToken(SymmetricSecurityKey key, TenantKey tenant, DeviceId device, AuthSessionId? session = null)
    {
        var claims = new List<Claim>
        {
            new(JwtRegisteredClaimNames.Sub, User.Value),
            new("tenant", tenant.Value),
            new("device_id", device.Value)
        };
        if (session is { } id)
            claims.Add(new Claim("sid", id.Value));

        return new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = Issuer,
            Audience = Audience,
            TokenType = "uauth-access+jwt",
            Subject = new ClaimsIdentity(claims),
            SigningCredentials = new SigningCredentials(key, SecurityAlgorithms.HmacSha256)
        });
    }

    private static void ConfigureJwtValidation(UAuthResourceApiOptions options, SymmetricSecurityKey key)
    {
        options.Auth.Jwt = new UAuthJwtValidationOptions
        {
            Issuer = Issuer,
            Audience = Audience,
            ValidAlgorithms = [SecurityAlgorithms.HmacSha256]
        };
        options.Cryptography.JwtVerificationKeys.Add(new UAuthJwtVerificationKeyOptions
        {
            KeyId = KeyId,
            Key = Convert.ToBase64String(key.Key)
        });
    }

    private sealed class RejectHubRequestHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            => throw new InvalidOperationException("PureJwt standard validation must not call the Hub.");
    }
}
