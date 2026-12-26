namespace CodeBeam.UltimateAuth.Client.Errors;

using CodeBeam.UltimateAuth.Core.Errors;

/// <summary>Represents a failure reported by the UltimateAuth client.</summary>
public abstract class UAuthClientException : UAuthException
{
    /// <summary>Initializes a client exception with an error code and message.</summary>
    /// <param name="code">The machine-readable error code.</param>
    /// <param name="message">The description of the failure.</param>
    protected UAuthClientException(string code, string message) : base(code, message)
    {
    }

    /// <summary>Initializes a client exception with an underlying cause.</summary>
    /// <param name="code">The machine-readable error code.</param>
    /// <param name="message">The description of the failure.</param>
    /// <param name="inner">The underlying exception, if available.</param>
    protected UAuthClientException(string code, string message, Exception? inner) : base(code, message, inner)
    {
    }
}
