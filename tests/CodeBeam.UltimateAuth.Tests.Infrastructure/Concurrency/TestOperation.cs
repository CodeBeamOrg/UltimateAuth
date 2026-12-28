namespace CodeBeam.UltimateAuth.Tests.Infrastructure.Concurrency;

public static class TestOperation
{
    /// <summary>Joins a started operation during cleanup, independently of test cancellation.</summary>
    public static async Task DrainAsync(Task operation, string name, TimeSpan timeout, Exception? primaryFailure = null)
    {
        try
        {
            try
            {
                await operation.WaitAsync(timeout);
            }
            catch (TimeoutException ex) when (!operation.IsCompleted)
            {
                throw new TimeoutException(
                    $"'{name}' was still running after {timeout}. Resource teardown cannot be guaranteed safe.", ex);
            }
        }
        catch (Exception ex) when (primaryFailure is not null)
        {
            if (ReferenceEquals(primaryFailure, ex))
                return;

            var failure = (Exception?)operation.Exception?.Flatten() ?? ex;
            primaryFailure.Data[$"Failure while draining {name}"] = failure;
            Console.Error.WriteLine($"Failure while draining {name}: {failure}");
        }
    }
}
