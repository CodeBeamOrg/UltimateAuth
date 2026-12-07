namespace CodeBeam.UltimateAuth.Server.Options;

/// <summary>
/// Controls the lifecycle of soft-deleted entities.
/// </summary>
public sealed class UAuthSoftDeleteOptions
{
    /// <summary>
    /// Minimum time an entity must remain soft-deleted before it can be permanently purged.
    /// </summary>
    /// <remarks>
    /// Defaults to 30 days.
    /// Set to TimeSpan.Zero to allow immediate purge after soft deletion.
    /// </remarks>
    public TimeSpan MinimumPurgeAge { get; set; } = TimeSpan.FromDays(30);

    public UAuthSoftDeleteOptions Clone()
    {
        return new UAuthSoftDeleteOptions
        {
            MinimumPurgeAge = MinimumPurgeAge
        };
    }
}
