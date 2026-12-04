using CodeBeam.UltimateAuth.Server.Auth;
using CodeBeam.UltimateAuth.Server.Domain;

namespace CodeBeam.UltimateAuth.Server.Infrastructure;

internal sealed class UAuthHeaderPolicyBuilder : IUAuthHeaderPolicyBuilder
{
    public string BuildHeaderValue(string rawValue, EffectiveSurrogateTransport delivery, AuthFlowContext context)
    {
        if (delivery.Mode != SurrogateTransport.Header)
        {
            throw new InvalidOperationException($"Header policy requested for non-header grant '{delivery.Kind}'.");
        }

        if (string.IsNullOrWhiteSpace(rawValue))
        {
            throw new ArgumentException("Header value cannot be empty.", nameof(rawValue));
        }

        return delivery.HeaderFormat switch
        {
            HeaderValueFormat.Bearer => $"Bearer {rawValue}",
            HeaderValueFormat.Raw => rawValue,
            _ => throw new InvalidOperationException($"Unsupported header token format: {delivery.HeaderFormat}")
        };
    }
}
