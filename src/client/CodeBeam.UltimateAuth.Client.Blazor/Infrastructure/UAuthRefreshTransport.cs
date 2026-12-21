using CodeBeam.UltimateAuth.Client.Abstractions;
using CodeBeam.UltimateAuth.Client.Infrastructure;
using CodeBeam.UltimateAuth.Client.Options;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using Microsoft.Extensions.Options;

namespace CodeBeam.UltimateAuth.Client.Blazor.Infrastructure;

internal sealed class UAuthRefreshTransport : IUAuthRefreshTransport
{
    private readonly UAuthRequestClient _raw;
    private readonly UAuthClientOptions _options;

    public UAuthRefreshTransport(UAuthRequestClient raw, IOptions<UAuthClientOptions> options)
    {
        _raw = raw;
        _options = options.Value;
    }

    public Task<UAuthTransportResult> SendAsync(CancellationToken ct = default)
    {
        return SendCoreAsync(null, ct);
    }

    public Task<UAuthTransportResult> SendAsync(UAuthTokenSnapshot expected, CancellationToken ct = default)
    {
        var accessToken =
            expected.Token?.Format == TokenFormat.Jwt
                ? expected.Token.Token
                : null;

        return SendCoreAsync(accessToken, ct);
    }

    private Task<UAuthTransportResult> SendCoreAsync(string? accessToken, CancellationToken ct)
    {
        var url = UAuthUrlBuilder.Build(_options.Endpoints.BasePath, _options.Endpoints.Refresh, _options.MultiTenant);
        return _raw.SendFormAsync(url, form: null, accessToken: accessToken, ct: ct);
    }
}
