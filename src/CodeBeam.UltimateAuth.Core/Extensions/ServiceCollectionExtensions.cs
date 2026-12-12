using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Infrastructure;
using CodeBeam.UltimateAuth.Core.Runtime;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace CodeBeam.UltimateAuth.Core.Extensions;

/// <summary>
/// Provides extension methods for registering UltimateAuth core services into the application's dependency injection container.
/// 
/// These methods required for the authentication subsystem.
/// 
/// IMPORTANT:
/// This extension registers only CORE services — session stores, token factories, PKCE handlers, and any server-specific 
/// logic must be added from the Server package (e.g., AddUltimateAuthServer()).
/// </summary>
public static class ServiceCollectionExtensions
{
    public static IServiceCollection AddUltimateAuth(this IServiceCollection services)
    {
        ArgumentNullException.ThrowIfNull(services);

        services.TryAddSingleton<IUserIdConverterResolver, UAuthUserIdConverterResolver>();
        services.TryAddSingleton<IUAuthProductInfoProvider, UAuthProductInfoProvider>();
        services.TryAddSingleton<IUserAgentParser, UAuthUserAgentParser>();

        return services;
    }
}
