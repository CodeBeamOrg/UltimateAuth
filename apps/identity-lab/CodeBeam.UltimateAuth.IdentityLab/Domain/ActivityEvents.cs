namespace CodeBeam.UltimateAuth.IdentityLab.Domain;

public static class ActivityEvents
{
    public const string Login = "user.login";
    public const string Logout = "user.logout";
    public const string UserCreated = "user.created";
    public const string UserUpdated = "user.updated";
    public const string UserDeleted = "user.deleted";
    public const string UserRestored = "user.restored";
    public const string UserPurged = "user.purged";
}
