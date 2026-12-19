namespace CodeBeam.UltimateAuth.Docs.Wasm.Client.Documentation;

public static class ApiDisplayNameFormatter
{
    private const string ProductPrefix = "CodeBeam.UltimateAuth";

    public static string FormatPackage(string packageId, string groupTitle)
    {
        var name = RemovePrefix(packageId, ProductPrefix);

        if (name.Equals(groupTitle, StringComparison.OrdinalIgnoreCase))
        {
            return "Base";
        }

        return RemovePrefix(name, groupTitle);
    }

    public static string FormatNamespace(string namespaceName, string packageId)
    {
        if (string.IsNullOrWhiteSpace(namespaceName))
            return "(Global namespace)";

        if (namespaceName.Equals(packageId, StringComparison.Ordinal))
        {
            return "Root";
        }

        if (namespaceName.StartsWith(packageId + ".", StringComparison.Ordinal))
        {
            return namespaceName[(packageId.Length + 1)..];
        }

        return RemovePrefix(namespaceName, ProductPrefix);
    }

    public static string FormatMember(string name, string kind, bool includeParameters = false)
    {
        var parameterStart = name.IndexOf('(');

        if (parameterStart >= 0)
        {
            if (includeParameters)
                return name;

            return name[..parameterStart] + "()";
        }

        return kind.ToLowerInvariant() switch
        {
            "method" or "constructor" => name + "()",
            _ => name
        };
    }

    private static string RemovePrefix(string value, string prefix)
    {
        if (value.StartsWith(prefix + ".", StringComparison.OrdinalIgnoreCase))
        {
            return value[(prefix.Length + 1)..];
        }

        return value;
    }
}
