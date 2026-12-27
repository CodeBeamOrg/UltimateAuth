using System.Net;

namespace CodeBeam.UltimateAuth.Client.Errors;

/// <summary>Represents a client transport failure or an HTTP response surfaced as a transport error.</summary>
public sealed class UAuthTransportException : UAuthClientException
{
    /// <summary>Gets the HTTP response status code, when available.</summary>
    public HttpStatusCode? StatusCode { get; }
    /// <summary>Gets the suggested delay before retrying, when available.</summary>
    public TimeSpan? RetryAfter { get; init; }

    /// <summary>Creates a transport exception with the specified message.</summary>
    /// <param name="message">The description of the transport failure.</param>
    public UAuthTransportException(string message) : base("transport_error", message)
    {
    }

    /// <summary>Creates a transport exception with an underlying cause.</summary>
    /// <param name="message">The description of the transport failure.</param>
    /// <param name="inner">The underlying exception, if available.</param>
    public UAuthTransportException(string message, Exception? inner) : base("transport_error", message, inner)
    {
    }

    /// <summary>Creates a transport exception associated with an HTTP response.</summary>
    /// <param name="message">The description of the transport failure.</param>
    /// <param name="statusCode">The HTTP status returned by the endpoint.</param>
    public UAuthTransportException(string message, HttpStatusCode statusCode) : base(statusCode == HttpStatusCode.TooManyRequests ? "rate_limited" : "transport_error", message)
    {
        StatusCode = statusCode;
    }

    /// <summary>Creates a transport exception associated with an HTTP response and an underlying cause.</summary>
    /// <param name="message">The description of the transport failure.</param>
    /// <param name="statusCode">The HTTP status returned by the endpoint.</param>
    /// <param name="inner">The underlying exception, if available.</param>
    public UAuthTransportException(string message, HttpStatusCode statusCode, Exception? inner) : base(statusCode == HttpStatusCode.TooManyRequests ? "rate_limited" : "transport_error", message, inner)
    {
        StatusCode = statusCode;
    }
}
