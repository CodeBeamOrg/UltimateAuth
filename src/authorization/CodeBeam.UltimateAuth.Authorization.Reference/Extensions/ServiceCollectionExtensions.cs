using CodeBeam.UltimateAuth.Server.Endpoints;
using CodeBeam.UltimateAuth.Users;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace CodeBeam.UltimateAuth.Authorization.Reference.Extensions;

public static class ServiceCollectionExtensions
{
    public static IServiceCollection AddUltimateAuthAuthorizationReference(this IServiceCollection services)
    {
        services.TryAddScoped<IAuthorizationService, AuthorizationService>();
        services.TryAddScoped<IRoleService, RoleService>();
        services.TryAddScoped<IUserRoleService, UserRoleService>();
        services.TryAddScoped<IUserPermissionService, UserPermissionService>();
        services.TryAddScoped<IUserPermissionStore, UserPermissionStore>();
        services.TryAddScoped<IRolePermissionResolver, RolePermissionResolver>();
        services.TryAddScoped<IAuthorizationEndpointHandler, AuthorizationEndpointHandler>();
        services.TryAddEnumerable(ServiceDescriptor.Scoped<IUserLifecycleIntegration, AuthorizationUserLifecycleIntegration>());

        return services;
    }
}
