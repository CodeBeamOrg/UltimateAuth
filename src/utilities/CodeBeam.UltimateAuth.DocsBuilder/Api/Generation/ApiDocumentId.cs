using System.Security.Cryptography;
using System.Text;

namespace CodeBeam.UltimateAuth.DocsBuilder.Api;

internal static class ApiDocumentId
{
    public static string Create(
        string assemblyName,
        string uid)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(assemblyName);
        ArgumentException.ThrowIfNullOrWhiteSpace(uid);

        var identity = $"{assemblyName}\n{uid}";

        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(identity));

        return Convert.ToHexString(hash).ToLowerInvariant();
    }
}
