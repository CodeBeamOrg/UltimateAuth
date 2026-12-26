namespace CodeBeam.UltimateAuth.Client.Errors;

/// <summary>Represents a response or redirect that violates the client protocol contract.</summary>
public sealed class UAuthProtocolException : UAuthClientException
{
    /// <summary>Creates a protocol exception with the specified message.</summary>
    /// <param name="message">The description of the protocol failure.</param>
    public UAuthProtocolException(string message) : base("protocol_error", message)
    {
    }

    /// <summary>Creates a protocol exception with an underlying cause.</summary>
    /// <param name="message">The description of the protocol failure.</param>
    /// <param name="inner">The underlying exception, if available.</param>
    public UAuthProtocolException(string message, Exception? inner) : base("protocol_error", message, inner)
    {
    }
}
