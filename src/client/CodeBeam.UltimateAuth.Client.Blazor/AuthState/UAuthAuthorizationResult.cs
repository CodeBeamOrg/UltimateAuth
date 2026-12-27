namespace CodeBeam.UltimateAuth.Client.Blazor;

/// <summary>Specifies the outcome of evaluating a Blazor authorization requirement.</summary>
public enum UAuthAuthorizationStatus
{
    /// <summary>The authentication state satisfies the applicable requirements.</summary>
    Authorized = 0,
    /// <summary>The user is unauthenticated or fails the applicable requirements.</summary>
    Denied = 10,
    /// <summary>An active session is required and the current session is inactive.</summary>
    Inactive = 20
}

/// <summary>Represents the outcome of evaluating a Blazor authorization requirement.</summary>
/// <param name="Status">The status produced by the evaluation.</param>
public readonly record struct UAuthAuthorizationResult(UAuthAuthorizationStatus Status)
{
    /// <summary>Gets whether the evaluation granted access.</summary>
    public bool IsAuthorized => Status == UAuthAuthorizationStatus.Authorized;

    /// <summary>Gets whether the evaluation found an inactive session where an active one was required.</summary>
    public bool IsInactive => Status == UAuthAuthorizationStatus.Inactive;

    /// <summary>Gets the result for a successful evaluation.</summary>
    public static UAuthAuthorizationResult Authorized => new(UAuthAuthorizationStatus.Authorized);

    /// <summary>Gets the result for a denied evaluation.</summary>
    public static UAuthAuthorizationResult Denied => new(UAuthAuthorizationStatus.Denied);

    /// <summary>Gets the result for an evaluation that requires an active session.</summary>
    public static UAuthAuthorizationResult Inactive => new(UAuthAuthorizationStatus.Inactive);
}
