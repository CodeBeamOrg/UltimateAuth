namespace CodeBeam.UltimateAuth.IdentityLab.Tests.Infrastructure;

internal static class LabTestCleanup
{
    public static async ValueTask DisposeAfterFailureAsync(
        IAsyncDisposable resource, Exception failure, string cleanupStage)
    {
        try
        {
            await resource.DisposeAsync();
        }
        catch (Exception cleanupFailure)
        {
            failure.Data[cleanupStage] = cleanupFailure;
        }
    }
}
