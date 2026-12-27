namespace CodeBeam.UltimateAuth.Client.Infrastructure;

/// <summary>Resolves the application route used to display the login page.</summary>
public interface IUAuthLoginPageResolver
{
    /// <summary>Resolves the login route for the current application.</summary>
    /// <returns>The login page route used for navigation.</returns>
    string Resolve();
}
