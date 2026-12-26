using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Defaults;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Infrastructure;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.Server.Extensions;
using CodeBeam.UltimateAuth.Server.Infrastructure;
using CodeBeam.UltimateAuth.Server.Options;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;
using System.Security.Claims;
using System.Text.Json;

namespace CodeBeam.UltimateAuth.Server.ResourceApi;

internal sealed class RemoteHubValidationService
{
    private static readonly object CacheKey = new();

    private readonly HttpClient _http;
    private readonly ISurrogateResolver _surrogateResolver;
    private readonly UAuthResourceApiOptions _options;

    public RemoteHubValidationService(HttpClient http, ISurrogateResolver surrogateResolver, IOptions<UAuthResourceApiOptions> options)
    {
        _http = http;
        _surrogateResolver = surrogateResolver;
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

        if (!context.Items.TryGetValue(UAuthConstants.HttpItems.TenantContextKey, out var value) ||
            value is not UAuthTenantContext tenantContext)
        {
            return Invalid();
        }

        var tenant = tenantContext.Tenant;

        var transport = ResourceSurrogateTransportFactory.CreateAccessToken(UAuthMode.SemiHybrid, _options.Auth);

        var surrogate = await _surrogateResolver.ResolveAsync(context, transport);

        if (surrogate is null || surrogate.Kind != SurrogateKind.AccessToken)
        {
            return Invalid();
        }

        var requestDevice = await context.GetDeviceAsync();

        var hasRequestDeviceId = DeviceId.TryCreate(requestDevice.DeviceId.Value, out var requestDeviceId);

        if (_options.Auth.Device.MismatchBehavior == DeviceMismatchBehavior.Reject && (!hasRequestDeviceId || requestDeviceId != tokenDeviceId))
        {
            return SessionValidationResult.Invalid(SessionState.DeviceMismatch);
        }

        using var request = RemoteHubValidationRequest.Create(
            _http.BaseAddress,
            _options.Hub,
            tenant,
            hasRequestDeviceId ? requestDeviceId : null,
            surrogate.Value,
            UAuthValidationRequirement.HubValidated);

        if (request is null)
            return Invalid();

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
                dto.Snapshot.Identity.Tenant != tenant ||
                dto.BoundDeviceId != tokenDeviceId)
            {
                return Invalid();
            }

            var validation = SessionValidationMapper.ToDomain(dto, sessionId);

            if (!validation.IsValid ||
                validation.UserKey != userKey ||
                validation.Tenant != tenant ||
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
