using AwesomeAssertions;
using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Extensions;
using CodeBeam.UltimateAuth.Core.Runtime;
using Microsoft.Extensions.DependencyInjection;

namespace CodeBeam.UltimateAuth.Tests.Unit.Core;

public sealed class CoreRegistrationTests
{
    [Fact]
    public void AddUltimateAuth_ShouldRegisterCoreServices()
    {
        var services = new ServiceCollection();

        services.AddUltimateAuth();

        using var provider = services.BuildServiceProvider();

        provider.GetRequiredService<IUserIdConverterResolver>()
            .Should().NotBeNull();

        provider.GetRequiredService<IUAuthProductInfoProvider>()
            .Should().NotBeNull();

        provider.GetRequiredService<IUserAgentParser>()
            .Should().NotBeNull();
    }

    [Fact]
    public void AddUltimateAuth_ShouldBeIdempotent()
    {
        var services = new ServiceCollection();

        services.AddUltimateAuth();
        services.AddUltimateAuth();

        using var provider = services.BuildServiceProvider();

        provider.GetServices<IUserIdConverterResolver>()
            .Should().ContainSingle();

        provider.GetServices<IUAuthProductInfoProvider>()
            .Should().ContainSingle();

        provider.GetServices<IUserAgentParser>()
            .Should().ContainSingle();
    }

    [Fact]
    public void AddUltimateAuth_ShouldRegisterSingletonServices()
    {
        var services = new ServiceCollection();

        services.AddUltimateAuth();

        using var provider = services.BuildServiceProvider();
        using var firstScope = provider.CreateScope();
        using var secondScope = provider.CreateScope();

        firstScope.ServiceProvider
            .GetRequiredService<IUserIdConverterResolver>()
            .Should().BeSameAs(
                secondScope.ServiceProvider
                    .GetRequiredService<IUserIdConverterResolver>());

        firstScope.ServiceProvider
            .GetRequiredService<IUAuthProductInfoProvider>()
            .Should().BeSameAs(
                secondScope.ServiceProvider
                    .GetRequiredService<IUAuthProductInfoProvider>());

        firstScope.ServiceProvider
            .GetRequiredService<IUserAgentParser>()
            .Should().BeSameAs(
                secondScope.ServiceProvider
                    .GetRequiredService<IUserAgentParser>());
    }

    [Fact]
    public void AddUltimateAuth_ShouldRejectNullServices()
    {
        IServiceCollection services = null!;

        Action act = () => services.AddUltimateAuth();

        act.Should().Throw<ArgumentNullException>();
    }
}
