using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Defaults;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Errors;
using CodeBeam.UltimateAuth.Core.Options;
using CodeBeam.UltimateAuth.Server.Abstractions;
using CodeBeam.UltimateAuth.Server.Auth;
using CodeBeam.UltimateAuth.Server.Domain;
using CodeBeam.UltimateAuth.Server.Extensions;
using CodeBeam.UltimateAuth.Server.Flows;
using CodeBeam.UltimateAuth.Server.Infrastructure;
using CodeBeam.UltimateAuth.Server.Services;
using CodeBeam.UltimateAuth.Server.Stores;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.WebUtilities;
using System.Text;
using System.Text.Json;

namespace CodeBeam.UltimateAuth.Server.Endpoints;

internal sealed class PkceEndpointHandler : IPkceEndpointHandler
{
    private readonly IAuthFlowContextAccessor _authContext;
    private readonly IUAuthFlowService _flow;
    private readonly IPkceService _pkceService;
    private readonly IUAuthInternalFlowService _internalFlowService;
    private readonly IAuthStore _authStore;
    private readonly IPkceAuthorizationValidator _validator;
    private readonly IClock _clock;
    private readonly ISurrogateResponseWriter _credentialResponseWriter;
    private readonly IAuthRedirectResolver _redirectResolver;

    public PkceEndpointHandler(
        IAuthFlowContextAccessor authContext,
        IUAuthFlowService flow,
        IPkceService pkceService,
        IUAuthInternalFlowService internalFlowService,
        IAuthStore authStore,
        IPkceAuthorizationValidator validator,
        IClock clock,
        ISurrogateResponseWriter credentialResponseWriter,
        IAuthRedirectResolver redirectResolver)
    {
        _authContext = authContext;
        _flow = flow;
        _pkceService = pkceService;
        _internalFlowService = internalFlowService;
        _authStore = authStore;
        _validator = validator;
        _clock = clock;
        _credentialResponseWriter = credentialResponseWriter;
        _redirectResolver = redirectResolver;
    }

    public async Task<IResult> AuthorizeAsync(HttpContext ctx)
    {
        var auth = _authContext.Current;

        var request = await ReadPkceAuthorizeRequestAsync(ctx);
        if (request is null)
            return Results.BadRequest("Invalid content type.");

        var result = await _pkceService.AuthorizeAsync(
            new PkceAuthorizeCommand
            {
                CodeChallenge = request.CodeChallenge,
                ChallengeMethod = request.ChallengeMethod,
                Device = request.Device,
                RedirectUri = request.RedirectUri,
                ApplicationProfile = auth.ApplicationProfile,
                Tenant = auth.Tenant
            },
            ctx.RequestAborted);

        return Results.Ok(new PkceAuthorizeResponse
        {
            AuthorizationCode = result.AuthorizationCode,
            ExpiresIn = result.ExpiresIn
        });
    }

    public async Task<IResult> TryCompleteAsync(HttpContext ctx)
    {
        var authContext = _authContext.Current;

        if (authContext.FlowType != AuthFlowType.Login)
            return Results.BadRequest("PKCE is only supported for login flow.");

        var request = await ReadPkceCompleteRequestAsync(ctx);
        if (request is null)
            return Results.BadRequest("Invalid PKCE payload.");

        if (string.IsNullOrWhiteSpace(request.AuthorizationCode) || string.IsNullOrWhiteSpace(request.CodeVerifier))
            return Results.BadRequest("authorization_code and code_verifier are required.");

        var artifactKey = new AuthArtifactKey(request.AuthorizationCode);
        var artifact = await _authStore.GetAsync(artifactKey, ctx.RequestAborted) as PkceAuthorizationArtifact;

        if (artifact is null)
        {
            return Results.Ok(new TryPkceLoginResult
            {
                IsSuccess = false,
                RetryWithNewPkce = true
            });
        }

        var completionContext = new PkceContextSnapshot(
            applicationProfile: authContext.ApplicationProfile,
            tenant: authContext.Tenant,
            redirectUri: request.ReturnUrl,
            device: authContext.Device);

        var validation = _validator.Validate(artifact, request.CodeVerifier, completionContext, _clock.UtcNow);

        if (!validation.IsSuccess)
        {
            return Results.Ok(new TryPkceLoginResult
            {
                IsSuccess = false,
                RetryWithNewPkce = true
            });
        }

        var loginRequest = new LoginRequest
        {
            Identifier = request.Identifier,
            Secret = request.Secret,
            RequestTokens = authContext.AllowsTokenIssuance
        };

        var execution = new AuthExecutionContext
        {
            EffectiveApplicationProfile = artifact.Context.ApplicationProfile,
            Device = artifact.Context.Device
        };

        var preview = await _internalFlowService.LoginAsync(authContext, execution, loginRequest,
             new LoginExecutionOptions
             {
                 Mode = LoginExecutionMode.Preview,
                 SuppressFailureAttempt = false,
                 SuppressSuccessReset = true
             }, ctx.RequestAborted);

        return Results.Ok(new TryPkceLoginResult
        {
            IsSuccess = preview.IsSuccess,
            Reason = preview.FailureReason,
            RemainingAttempts = preview.RemainingAttempts,
            LockoutUntilUtc = preview.LockoutUntilUtc,
            RequiresMfa = preview.FailureReason == AuthFailureReason.RequiresMfa,
            RetryWithNewPkce = false
        });
    }

    public async Task<IResult> CompleteAsync(HttpContext ctx)
    {
        var auth = _authContext.Current;

        var isFetch = ctx.Request.HasFormContentType && (await ctx.GetCachedFormAsync())?["__uauth_response_mode"].FirstOrDefault() == "fetch";

        if (!isFetch &&
            (auth.Response.AccessTokenTransport.Mode == SurrogateTransport.Header ||
             auth.Response.SessionIdTransport.Mode == SurrogateTransport.Header))
        {
            return Results.BadRequest(new
            {
                error = "fetch_transport_required"
            });
        }

        var request = await ReadPkceCompleteRequestAsync(ctx);
        if (request is null)
            return Results.BadRequest("Invalid PKCE payload.");

        if (string.IsNullOrWhiteSpace(request.AuthorizationCode) || string.IsNullOrWhiteSpace(request.CodeVerifier))
        {
            return Results.BadRequest("authorization_code and code_verifier are required.");
        }

        var result = await _pkceService.CompleteAsync(
            auth,
            new PkceCompleteRequest
            {
                AuthorizationCode = request.AuthorizationCode!,
                CodeVerifier = request.CodeVerifier!,
                Identifier = request.Identifier,
                Secret = request.Secret,
                ReturnUrl = request.ReturnUrl,
                HubSessionId = request.HubSessionId
            },
            ctx.RequestAborted);

        if (result.InvalidPkce)
            return Results.Unauthorized();

        if (!result.IsSuccess)
        {
            return isFetch
                ? Results.Unauthorized()
                : await RedirectToLoginWithErrorAsync(
                    ctx,
                    auth,
                    request.HubSessionId,
                    result.FailureReason);
        }

        var login = result.LoginResult!;

        if (login.SessionId is not null)
            _credentialResponseWriter.Write(ctx, SurrogateKind.SessionId, login.SessionId.Value);

        if (login.AccessToken is not null)
            _credentialResponseWriter.Write(ctx, SurrogateKind.AccessToken, login.AccessToken);

        if (login.RefreshToken is not null)
            _credentialResponseWriter.Write(ctx, SurrogateKind.RefreshToken, login.RefreshToken);

        var decision = _redirectResolver.ResolveSuccess(auth, ctx);

        if (isFetch)
        {
            return Results.Ok(new
            {
                RedirectUrl = decision.Enabled
                    ? decision.TargetUrl
                    : null
            });
        }

        return decision.Enabled
            ? Results.Redirect(decision.TargetUrl!)
            : Results.Ok();
    }

    private static async Task<PkceAuthorizeRequest?> ReadPkceAuthorizeRequestAsync(HttpContext ctx)
    {
        if (ctx.Request.HasJsonContentType())
        {
            return await ctx.Request.ReadFromJsonAsync<PkceAuthorizeRequest>(cancellationToken: ctx.RequestAborted);
        }

        if (ctx.Request.HasFormContentType)
        {
            var form = await ctx.GetCachedFormAsync();

            var codeChallenge = form?["code_challenge"].ToString();
            var challengeMethod = form?["challenge_method"].ToString();
            var redirectUri = form?["redirect_uri"].ToString();

            if (string.IsNullOrWhiteSpace(codeChallenge))
                throw new UAuthValidationException("code_challenge is required");

            if (string.IsNullOrWhiteSpace(challengeMethod))
                throw new UAuthValidationException("challange_method is required");

            var deviceRaw = form?["device"].FirstOrDefault();
            DeviceContext? device = null;

            if (!string.IsNullOrWhiteSpace(deviceRaw))
            {
                try
                {
                    var bytes = WebEncoders.Base64UrlDecode(deviceRaw);
                    var json = Encoding.UTF8.GetString(bytes);
                    device = JsonSerializer.Deserialize<DeviceContext>(json);
                }
                catch
                {
                    device = null;
                }
            }

            if (device == null)
            {
                var info = await ctx.GetDeviceAsync();
                device = DeviceContext.Create(info.DeviceId, info.DeviceType, info.Platform, info.OperatingSystem, info.Browser, info.IpAddress);
            }

            return new PkceAuthorizeRequest
            {
                CodeChallenge = codeChallenge,
                ChallengeMethod = challengeMethod,
                RedirectUri = string.IsNullOrWhiteSpace(redirectUri) ? null : redirectUri,
                Device = device
            };
        }

        return null;
    }

    private static async Task<PkceCompleteRequest?> ReadPkceCompleteRequestAsync(HttpContext ctx)
    {
        if (ctx.Request.HasJsonContentType())
        {
            return await ctx.Request.ReadFromJsonAsync<PkceCompleteRequest>(cancellationToken: ctx.RequestAborted);
        }

        if (ctx.Request.HasFormContentType)
        {
            var form = await ctx.GetCachedFormAsync();

            var authorizationCode = form?["authorization_code"].FirstOrDefault();
            var codeVerifier = form?["code_verifier"].FirstOrDefault();
            var identifier = form?["Identifier"].FirstOrDefault();
            var secret = form?["Secret"].FirstOrDefault();
            var returnUrl = form?[UAuthConstants.Form.ReturnUrl].FirstOrDefault();
            var hubSessionId = form?["hub_session_id"].FirstOrDefault();

            if (string.IsNullOrWhiteSpace(authorizationCode))
                throw new UAuthValidationException("authorization_code is required");

            if (string.IsNullOrWhiteSpace(codeVerifier))
                throw new UAuthValidationException("code_verifier is required");

            return new PkceCompleteRequest
            {
                AuthorizationCode = authorizationCode,
                CodeVerifier = codeVerifier,
                Identifier = identifier ?? string.Empty,
                Secret = secret ?? string.Empty,
                ReturnUrl = returnUrl ?? string.Empty,
                HubSessionId = hubSessionId
            };
        }

        return null;
    }

    private async Task<IResult> RedirectToLoginWithErrorAsync(HttpContext ctx, AuthFlowContext auth, string? hubSessionId, AuthFailureReason? reason)
    {
        var basePath = auth.Options.Hub.LoginPath ?? "/login";

        var hubKey = !string.IsNullOrWhiteSpace(hubSessionId)
            ? hubSessionId
            : await ResolveHubKeyAsync(ctx);

        if (!string.IsNullOrWhiteSpace(hubKey) && HubSessionId.TryParse(hubKey, out var parsedHubId))
        {
            var key = new AuthArtifactKey(parsedHubId.Value);
            var artifact = await _authStore.GetAsync(key, ctx.RequestAborted);

            if (artifact is HubFlowArtifact hub &&
                !hub.IsExpired(_clock.UtcNow) &&
                !hub.IsCompleted &&
                hub.Tenant == auth.Tenant &&
                hub.FlowType == HubFlowType.Login)
            {
                var error = reason switch
                {
                    AuthFailureReason.InvalidCredentials =>
                        HubErrorCode.InvalidCredentials,

                    AuthFailureReason.LockedOut =>
                        HubErrorCode.LockedOut,

                    AuthFailureReason.RequiresMfa =>
                        HubErrorCode.RequiresMfa,

                    AuthFailureReason.DeviceLimitExceeded =>
                        HubErrorCode.DeviceLimitExceeded,

                    _ => HubErrorCode.Unknown
                };

                hub.SetError(error);

                await _authStore.StoreAsync(key, hub, ctx.RequestAborted);

                return Results.Redirect($"{basePath}?{UAuthConstants.Query.Hub}=" + Uri.EscapeDataString(parsedHubId.Value));
            }
        }

        return Results.Redirect(basePath);
    }

    private async Task<string?> ResolveHubKeyAsync(HttpContext ctx)
    {
        if (ctx.Request.Query.TryGetValue(UAuthConstants.Query.Hub, out var q) && !string.IsNullOrWhiteSpace(q))
            return q.ToString();

        if (ctx.Request.HasFormContentType)
        {
            var form = await ctx.GetCachedFormAsync();

            if (form?.TryGetValue("hub_session_id", out var f) == true && !string.IsNullOrWhiteSpace(f))
                return f.ToString();
        }

        return null;
    }
}
