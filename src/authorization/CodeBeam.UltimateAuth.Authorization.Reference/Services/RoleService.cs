using CodeBeam.UltimateAuth.Authorization.Contracts;
using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Errors;
using CodeBeam.UltimateAuth.Server.Infrastructure;
using CodeBeam.UltimateAuth.Server.Options;
using Microsoft.Extensions.Options;

namespace CodeBeam.UltimateAuth.Authorization.Reference;

internal sealed class RoleService : IRoleService
{
    private readonly IAccessOrchestrator _accessOrchestrator;
    private readonly IRoleStoreFactory _roleFactory;
    private readonly IUserRoleStoreFactory _userRoleFactory;
    private readonly IUAuthAtomicExecutor _atomicExecutor;
    private readonly UAuthServerOptions _options;
    private readonly IClock _clock;

    public RoleService(
        IAccessOrchestrator accessOrchestrator,
        IRoleStoreFactory roleFactory,
        IUserRoleStoreFactory userRoleFactory,
        IUAuthAtomicExecutor atomicExecutor,
        IOptions<UAuthServerOptions> options,
        IClock clock)
    {
        _accessOrchestrator = accessOrchestrator;
        _roleFactory = roleFactory;
        _userRoleFactory = userRoleFactory;
        _atomicExecutor = atomicExecutor;
        _options = options.Value;
        _clock = clock;
    }

    public async Task<Role> CreateAsync(AccessContext context, string name, IEnumerable<Permission>? permissions, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        var cmd = new AccessCommand<Role>(async innerCt =>
        {
            var role = Role.Create(RoleId.New(), context.ResourceTenant, name, permissions, _clock.UtcNow);
            var roleStore = _roleFactory.Create(context.ResourceTenant);
            await roleStore.AddAsync(role, innerCt);

            return role;
        });

        return await _accessOrchestrator.ExecuteAsync(context, cmd, ct);
    }

    public async Task RenameAsync(AccessContext context, RoleId roleId, string newName, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        var cmd = new AccessCommand(async innerCt =>
        {
            var key = new RoleKey(context.ResourceTenant, roleId);
            var roleStore = _roleFactory.Create(context.ResourceTenant);
            var role = await roleStore.GetAsync(key, innerCt);

            if (role is null || role.IsDeleted)
                throw new UAuthNotFoundException("role_not_found");

            var expected = role.Version;
            role.Rename(newName, _clock.UtcNow);

            await roleStore.SaveAsync(role, expected, innerCt);
        });

        await _accessOrchestrator.ExecuteAsync(context, cmd, ct);
    }

    public async Task<RoleDeleteResult> DeleteAsync(AccessContext context, RoleId roleId, DeleteMode mode, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        var cmd = new AccessCommand<RoleDeleteResult>(async innerCt =>
        {
            var key = new RoleKey(context.ResourceTenant, roleId);
            var roleStore = _roleFactory.Create(context.ResourceTenant);
            var role = await roleStore.GetAsync(key, innerCt);

            if (role is null)
                throw new UAuthNotFoundException("role_not_found");

            if (mode != DeleteMode.Soft)
                throw new UAuthValidationException("hard_delete_not_supported");

            var now = _clock.UtcNow;

            await roleStore.DeleteAsync(key, role.Version, now, innerCt);

            return new RoleDeleteResult
            {
                RoleId = roleId,
                RemovedAssignments = 0,
                Mode = mode,
                DeletedAt = role.DeletedAt ?? now
            };
        });

        return await _accessOrchestrator.ExecuteAsync(context, cmd, ct);
    }

    public async Task SetPermissionsAsync(AccessContext context, RoleId roleId, IEnumerable<Permission> permissions, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        var cmd = new AccessCommand(async innerCt =>
        {
            var roleStore = _roleFactory.Create(context.ResourceTenant);
            var key = new RoleKey(context.ResourceTenant, roleId);
            var role = await roleStore.GetAsync(key, innerCt);

            if (role is null || role.IsDeleted)
                throw new UAuthNotFoundException("role_not_found");

            var expected = role.Version;
            role.SetPermissions(permissions, _clock.UtcNow);

            await roleStore.SaveAsync(role, expected, innerCt);
        });

        await _accessOrchestrator.ExecuteAsync(context, cmd, ct);
    }

    public async Task<PagedResult<Role>> QueryAsync(AccessContext context, RoleQuery query, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        var cmd = new AccessCommand<PagedResult<Role>>(async innerCt =>
        {
            var roleStore = _roleFactory.Create(context.ResourceTenant);
            return await roleStore.QueryAsync(query, innerCt);
        });

        return await _accessOrchestrator.ExecuteAsync(context, cmd, ct);
    }

    public async Task RestoreAsync(AccessContext context, RoleId roleId, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        var cmd = new AccessCommand(
            innerCt => _atomicExecutor.ExecuteAsync(
                async atomicCt =>
                {
                    var tenant = context.ResourceTenant;
                    var key = new RoleKey(tenant, roleId);
                    var now = _clock.UtcNow;

                    var roleStore = _roleFactory.Create(tenant);

                    var role = await roleStore.GetAsync(key, atomicCt);

                    if (role is null)
                        throw new UAuthNotFoundException("role_not_found");

                    SoftDeletePolicy.EnsureRestorable(role.DeletedAt);

                    await roleStore.RestoreAsync(key, role.Version, now, atomicCt);
                },
                innerCt));

        await _accessOrchestrator.ExecuteAsync(context, cmd, ct);
    }

    public async Task PurgeAsync(AccessContext context, RoleId roleId, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        var cmd = new AccessCommand(
            innerCt => _atomicExecutor.ExecuteAsync(
                async atomicCt =>
                {
                    var tenant = context.ResourceTenant;
                    var key = new RoleKey(tenant, roleId);
                    var now = _clock.UtcNow;

                    var roleStore = _roleFactory.Create(tenant);
                    var userRoleStore = _userRoleFactory.Create(tenant);

                    var role = await roleStore.GetAsync(key, atomicCt);

                    if (role is null)
                        throw new UAuthNotFoundException("role_not_found");

                    var cutoff = SoftDeletePolicy.GetPurgeCutoff(role.DeletedAt, now, _options.SoftDelete.MinimumPurgeAge);

                    await userRoleStore.RemoveAssignmentsByRoleAsync(roleId, atomicCt);

                    await roleStore.PurgeAsync(key, role.Version, cutoff, atomicCt);
                },
                innerCt));

        await _accessOrchestrator.ExecuteAsync(context, cmd, ct);
    }
}
