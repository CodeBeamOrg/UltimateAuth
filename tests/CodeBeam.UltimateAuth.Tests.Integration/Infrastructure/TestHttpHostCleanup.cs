using System.Runtime.ExceptionServices;
using Microsoft.AspNetCore.Builder;

namespace CodeBeam.UltimateAuth.Tests.Integration.Infrastructure;

internal static class TestHttpHostCleanup
{
    public static async ValueTask DisposeAsync(
        WebApplication app, HttpClient? client = null, bool stop = true, Exception? failure = null)
    {
        var firstFailure = failure;

        try
        {
            client?.Dispose();
        }
        catch (Exception clientFailure)
        {
            Record(clientFailure, "HttpClientDisposal");
        }

        try
        {
            if (stop)
                await app.StopAsync();
        }
        catch (Exception stopFailure)
        {
            Record(stopFailure, "HttpApplicationStop");
        }

        try
        {
            await app.DisposeAsync();
        }
        catch (Exception disposalFailure)
        {
            Record(disposalFailure, "HttpApplicationDisposal");
        }

        if (failure is null && firstFailure is not null)
            ExceptionDispatchInfo.Throw(firstFailure);

        void Record(Exception error, string stage)
        {
            if (firstFailure is null)
                firstFailure = error;
            else
                firstFailure.Data[stage] = error;
        }
    }
}
