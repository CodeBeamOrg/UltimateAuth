namespace CodeBeam.UltimateAuth.Client;

/// <summary>Specifies how a login form is submitted.</summary>
public enum UAuthLoginTransport
{
    /// <summary>Selects the transport using the server's advertised capabilities and the client configuration.</summary>
    Auto = 0,
    /// <summary>Submits the form through the browser fetch transport.</summary>
    Fetch = 10,
    /// <summary>Submits the form through browser navigation.</summary>
    Navigation = 20
}
