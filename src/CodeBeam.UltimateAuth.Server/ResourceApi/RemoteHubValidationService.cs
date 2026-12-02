using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Defaults;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Infrastructure;
using CodeBeam.UltimateAuth.Server.Auth;
using CodeBeam.UltimateAuth.Server.Extensions;
using CodeBeam.UltimateAuth.Server.Infrastructure;
using CodeBeam.UltimateAuth.Server.Options;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;
using System.Net.Http.Headers;
using System.Security.Claims;
using System.Text.Json;

namespace CodeBeam.UltimateAuth.Server.ResourceApi;

internal sealed class RemoteHubValidationService
{
    private static readonly object CacheKey = new();

    private readonly HttpClient _http;
    private readonly ITransportCredentialResolver _credentials;
    private readonly UAuthResourceApiOptions _options;

    public RemoteHubValidationService(HttpClient http, ITransportCredentialResolver credentials, IOptions<UAuthResourceApiOptions> options)
    {
        _http = http;
        _credentials = credentials;
        _options = options.Value;
    }

    public async Task<SessionValidationResult> ValidateAsync(HttpContext context, CancellationToken ct = default)
    {
        if (context.Items.TryGetValue(CacheKey, out var cached) && cached is SessionValidationResult previous)
        {
            return previous;
        }

        var result = await ValidateCoreAsync(context, ct);

        context.Items[CacheKey] = result;

        if (result.IsValid)
        {
            context.Items[UAuthConstants.HttpItems.SessionValidationResult] = result;
        }

        return result;
    }

    private async Task<SessionValidationResult> ValidateCoreAsync(HttpContext context, CancellationToken ct)
    {
        SessionValidationResult Invalid()
            => SessionValidationResult.Invalid(SessionState.Invalid);

        var principal = context.User;

        var subjects = principal.FindAll(ClaimTypes.NameIdentifier).ToArray();

        var sessions = principal.FindAll("sid").ToArray();
        var devices = principal.FindAll("device_id").ToArray();

        if (principal.Identity?.IsAuthenticated != true ||
            subjects.Length != 1 ||
            sessions.Length != 1 ||
            devices.Length != 1 ||
            !UserKey.TryParse(subjects[0].Value, null, out var userKey) ||
            !AuthSessionId.TryCreate(sessions[0].Value, out var sessionId) ||
            !DeviceId.TryCreate(devices[0].Value, out var tokenDeviceId))
        {
            return Invalid();
        }

        var access = _options.Auth.AccessToken;

        var delivery = new EffectiveGrantDelivery(
            GrantKind.AccessToken,
            TokenFormat.Jwt,
            access.DeliveryMode,
            name: access.HeaderName,
            headerFormat: access.HeaderFormat,
            cookie: new UAuthCookieOptions
            {
                Name = access.CookieName
            });

        var response = new EffectiveAuthResponse(
            EffectiveGrantDelivery.Disabled(GrantKind.Session),
            delivery,
            EffectiveGrantDelivery.Disabled(GrantKind.RefreshToken),
            EffectiveRedirectResponse.Disabled);

        var credential = await _credentials.ResolveAsync(context, UAuthMode.SemiHybrid, response);

        if (credential is null || credential.Kind != TransportCredentialKind.AccessToken)
        {
            return Invalid();
        }

        var requestDevice = await context.GetDeviceAsync();

        var hasRequestDeviceId = DeviceId.TryCreate(requestDevice.DeviceId.Value, out var requestDeviceId);

        if (_options.Auth.Device.MismatchBehavior == DeviceMismatchBehavior.Reject && (!hasRequestDeviceId || requestDeviceId != tokenDeviceId))
        {
            return SessionValidationResult.Invalid(SessionState.DeviceMismatch);
        }

        using var request = new HttpRequestMessage(HttpMethod.Post, "/auth/validate");

        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", credential.Value);

        request.Headers.TryAddWithoutValidation(UAuthConstants.Headers.Validation, nameof(UAuthValidationRequirement.HubValidated));

        if (hasRequestDeviceId)
        {
            request.Headers.TryAddWithoutValidation(UAuthConstants.Headers.DeviceId, requestDeviceId.Value);
        }

        try
        {
            using var responseMessage = await _http.SendAsync(request, ct);

            if (!responseMessage.IsSuccessStatusCode)
                return Invalid();

            await using var stream = await responseMessage.Content.ReadAsStreamAsync(ct);

            var dto = await JsonSerializer.DeserializeAsync<AuthValidationResult>(stream, new JsonSerializerOptions(JsonSerializerDefaults.Web), ct);

            // Fail closed if an older Hub ignores the requirement.
            if (dto is null ||
                !dto.IsValid ||
                dto.Validation != UAuthValidationRequirement.HubValidated ||
                dto.Snapshot?.Identity is null ||
                dto.Snapshot.Identity.UserKey != userKey ||
                dto.Snapshot.Identity.Tenant != context.GetTenant() ||
                dto.BoundDeviceId != tokenDeviceId)
            {
                return Invalid();
            }

            var validation = SessionValidationMapper.ToDomain(dto, sessionId);

            if (!validation.IsValid ||
                validation.UserKey != userKey ||
                validation.Tenant != context.GetTenant() ||
                validation.SessionId != sessionId)
            {
                return Invalid();
            }

            return validation;
        }
        catch (HttpRequestException)
        {
            return Invalid();
        }
        catch (JsonException)
        {
            return Invalid();
        }
        catch (OperationCanceledException)
            when (!ct.IsCancellationRequested)
        {
            return Invalid();
        }
    }
}
