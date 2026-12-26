namespace CodeBeam.UltimateAuth.Client;

/// <summary>Identifies why the client requested an authentication refresh.</summary>
public enum UAuthRefreshTrigger
{
    /// <summary>Refresh requested after an access credential was rejected.</summary>
    Reactive = 0,
    /// <summary>Refresh requested before sending an authenticated request.</summary>
    Proactive = 10,
    /// <summary>Refresh requested by the background session coordinator.</summary>
    Background = 20,
    /// <summary>Refresh requested to recover application authentication state.</summary>
    Recovery = 30,
    /// <summary>Refresh explicitly requested by the application.</summary>
    Manual = 40
}
