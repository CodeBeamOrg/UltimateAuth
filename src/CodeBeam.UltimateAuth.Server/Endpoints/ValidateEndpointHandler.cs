using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Defaults;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Server.Auth;
using CodeBeam.UltimateAuth.Server.Extensions;
using CodeBeam.UltimateAuth.Server.Infrastructure;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using System.Security.Claims;

namespace CodeBeam.UltimateAuth.Server.Endpoints;

internal sealed class ValidateEndpointHandler : IValidateEndpointHandler
{
    private readonly IAuthFlowContextAccessor _authContext;
    private readonly ITransportCredentialResolver _credentialResolver;
    private readonly ISessionValidator _sessionValidator;
    private readonly SemiHybridAuthorityValidator _authorityValidator;
    private readonly IAuthStateSnapshotFactory _snapshotFactory;
    private readonly IClock _clock;

    public ValidateEndpointHandler(
        IAuthFlowContextAccessor authContext,
        ITransportCredentialResolver credentialResolver,
        ISessionValidator sessionValidator,
        SemiHybridAuthorityValidator authorityValidator,
        IAuthStateSnapshotFactory snapshotFactory,
        IClock clock)
    {
        _authContext = authContext;
        _credentialResolver = credentialResolver;
        _sessionValidator = sessionValidator;
        _authorityValidator = authorityValidator;
        _snapshotFactory = snapshotFactory;
        _clock = clock;
    }

    public async Task<IResult> ValidateAsync(HttpContext context, CancellationToken ct = default)
    {
        var auth = _authContext.Current;

        if (auth.EffectiveMode is UAuthMode.PureJwt or UAuthMode.SemiHybrid)
        {
            return await ValidateJwtAsync(context, auth, ct);
        }

        var credential = await _credentialResolver.ResolveAsync(context, auth.EffectiveMode, auth.Response);

        if (credential is null)
        {
            return Results.Json(
                new AuthValidationResult
                {
                    State = SessionState.NotFound,
                },
                statusCode: StatusCodes.Status401Unauthorized
            );
        }

        if (credential.Kind == TransportCredentialKind.Session)
        {
            if (!AuthSessionId.TryCreate(credential.Value, out var sessionId))
            {
                return Results.Json(
                    new AuthValidationResult
                    {
                        State = SessionState.Invalid,
                    },
                    statusCode: StatusCodes.Status401Unauthorized
                );
            }

            var tenant = context.GetTenant();

            var result = await _sessionValidator.ValidateSessionAsync(
                new SessionValidationContext
                {
                    Tenant = tenant,
                    SessionId = sessionId,
                    Now = _clock.UtcNow,
                    Device = auth.Device,
                    SessionOptions = auth.Options.Session
                },
                ct);

            if (!result.IsValid)
            {
                return Results.Ok(new AuthValidationResult
                {
                    State = result.State,
                    ChainId = result.ChainId,
                    RootId = result.RootId,
                    BoundDeviceId = result.BoundDeviceId
                });
            }

            if (result.UserKey is not UserKey)
            {
                return Results.Json(
                    new AuthValidationResult
                    {
                        State = SessionState.Invalid,
                        ChainId = result.ChainId,
                        RootId = result.RootId,
                        BoundDeviceId = result.BoundDeviceId
                    },
                    statusCode: StatusCodes.Status401Unauthorized
                );
            }

            var snapshot = await _snapshotFactory.CreateAsync(result, ct);

            if (snapshot is null)
            {
                return Results.Json(
                    new AuthValidationResult
                    {
                        State = SessionState.Invalid,
                        ChainId = result.ChainId,
                        RootId = result.RootId,
                        BoundDeviceId = result.BoundDeviceId
                    },
                    statusCode: StatusCodes.Status401Unauthorized);
            }

            return Results.Ok(new AuthValidationResult
            {
                State = SessionState.Active,
                ChainId = result.ChainId,
                RootId = result.RootId,
                BoundDeviceId = result.BoundDeviceId,

                Snapshot = snapshot
            });
        }

        return Results.Json(
            new AuthValidationResult
            {
                State = SessionState.Unsupported
            },
            statusCode: StatusCodes.Status401Unauthorized
        );
    }

    private async Task<IResult> ValidateJwtAsync(HttpContext context, AuthFlowContext auth, CancellationToken ct)
    {
        var authentication = await context.AuthenticateAsync(UAuthConstants.SchemeDefaults.GlobalScheme);

        if (!authentication.Succeeded || authentication.Principal?.Identity?.IsAuthenticated != true)
        {
            return Results.Json(
                new AuthValidationResult
                {
                    State = authentication.None
                        ? SessionState.NotFound
                        : SessionState.Invalid
                },
                statusCode: StatusCodes.Status401Unauthorized);
        }

        var principal = authentication.Principal;

        var subject = principal.FindFirst(ClaimTypes.NameIdentifier)?.Value;

        if (!UserKey.TryParse(subject, null, out var userKey))
        {
            return Results.Json(
                new AuthValidationResult
                {
                    State = SessionState.Invalid
                },
                statusCode: StatusCodes.Status401Unauthorized);
        }

        var requested = UAuthValidationRequirement.Standard;

        var header = context.Request.Headers[UAuthConstants.Headers.Validation];

        if (header.Count > 1)
            return Results.BadRequest();

        if (header.Count == 1 &&
            (!Enum.TryParse<UAuthValidationRequirement>(header[0], true, out requested) ||
             !Enum.IsDefined(requested)))
        {
            return Results.BadRequest();
        }

        var configured = UAuthValidationRequirementResolver.Resolve(context, auth.EffectiveMode, auth.Options.Validation, includeValidateEndpoint: true);

        var requirement = UAuthValidationRequirementResolver.Max(configured, requested);

        if (requirement == UAuthValidationRequirement.HubValidated)
        {
            if (auth.EffectiveMode != UAuthMode.SemiHybrid)
            {
                // PureJwt has no authoritative lineage.
                return Results.BadRequest();
            }

            var validation = await _authorityValidator.ValidateAsync(context, principal, auth.Tenant, auth.Device, auth.Options.Session, ct);

            if (!validation.IsValid)
            {
                return Results.Ok(new AuthValidationResult
                {
                    State = validation.State
                });
            }

            var snapshot = await _snapshotFactory.CreateAsync(validation, ct);

            if (snapshot is null ||
                snapshot.Identity is null ||
                snapshot.Identity.UserStatus == UserStatus.Unknown)
            {
                return Results.Json(
                    new AuthValidationResult
                    {
                        State = SessionState.Invalid
                    },
                    statusCode: StatusCodes.Status401Unauthorized);
            }

            return Results.Ok(new AuthValidationResult
            {
                State = SessionState.Active,
                Validation = UAuthValidationRequirement.HubValidated,
                ChainId = validation.ChainId,
                RootId = validation.RootId,
                BoundDeviceId = validation.BoundDeviceId,
                Snapshot = snapshot
            });
        }

        return Results.Ok(new AuthValidationResult
        {
            State = SessionState.Active,
            Validation = UAuthValidationRequirement.Standard,
            Snapshot = PureJwtSnapshotFactory.Create(principal, userKey, context.GetTenant())
        });
    }
}
