using CodeBeam.UltimateAuth.Tests.Integration.Infrastructure;
using AwesomeAssertions;
using Microsoft.AspNetCore.Mvc.Testing;

public sealed class UAuthHubSampleSmokeTests : IClassFixture<AuthServerFactory>, IDisposable
{
    private readonly HttpClient _client;

    public void Dispose() => _client.Dispose();

    public UAuthHubSampleSmokeTests(AuthServerFactory factory)
    {
        _client = factory.CreateClient(
            new WebApplicationFactoryClientOptions
            {
                AllowAutoRedirect = false
            });
    }

    [Theory]
    [InlineData("/")]
    [InlineData("/login")]
    public async Task CriticalPages_ShouldRenderWithoutServerError(string path)
    {
        var response = await _client.GetAsync(path, TestContext.Current.CancellationToken);

        ((int)response.StatusCode)
            .Should()
            .BeLessThan(500);
    }
}