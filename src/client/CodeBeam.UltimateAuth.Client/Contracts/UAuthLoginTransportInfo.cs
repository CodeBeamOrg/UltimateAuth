namespace CodeBeam.UltimateAuth.Client;

/// <summary>Describes the login transports and access token delivery advertised by an endpoint.</summary>
public sealed class UAuthLoginTransportInfo
{
    /// <summary>Gets whether the endpoint supplied supported login transport metadata.</summary>
    public bool Supported { get; init; }
    /// <summary>Gets whether login can be submitted through browser navigation.</summary>
    public bool NavigationSupported { get; init; }
    /// <summary>Gets whether the endpoint delivers the access token in a response header.</summary>
    public bool AccessTokenInHeader { get; init; }
}
