using CodeBeam.UltimateAuth.Authorization;
using CodeBeam.UltimateAuth.Client;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.IdentityLab.Authorization;
using CodeBeam.UltimateAuth.IdentityLab.Contracts;
using CodeBeam.UltimateAuth.IdentityLab.Domain;
using CodeBeam.UltimateAuth.IdentityLab.Persistence;
using CodeBeam.UltimateAuth.Users.Contracts;
using Microsoft.EntityFrameworkCore;

namespace CodeBeam.UltimateAuth.IdentityLab.Services;

public sealed class LabAdminService(IDbContextFactory<LabDbContext> dbFactory, IRoleStoreFactory roleStoreFactory, 
                                    IUserRoleStoreFactory userRoleStoreFactory, IUserSummaryQueryStoreFactory userSummaryQueryStoreFactory,
                                    IUAuthClient uAuthClient, ILogger<LabAdminService> logger)
{
    public static readonly TimeSpan SandboxMinimumPurgeAge = TimeSpan.FromSeconds(30);

    public async Task<bool> IsAdminAsync(UserKey actorUserKey, CancellationToken ct = default)
    {
        var tenant = TenantKeys.Single;

        var roles = await roleStoreFactory.Create(tenant).GetByIdsAsync([LabRoleIds.Admin], ct);

        var adminRole = roles.FirstOrDefault(x =>
            x.Id == LabRoleIds.Admin &&
            x.Tenant == tenant &&
            !x.IsDeleted);

        if (adminRole is null)
            return false;

        var assignments = await userRoleStoreFactory.Create(tenant).GetAssignmentsAsync(actorUserKey, ct);

        return assignments.Any(x => x.RoleId == LabRoleIds.Admin);
    }

    private async Task RequireAdminAsync(UserKey actorUserKey, CancellationToken ct)
    {
        if (!await IsAdminAsync(actorUserKey, ct))
            throw new UnauthorizedAccessException("Platform administrator access is required.");
    }

    public async Task<AdminSandboxItem?> GetSandboxAsync(UserKey actorUserKey, Guid sandboxId, CancellationToken ct = default)
    {
        await RequireAdminAsync(actorUserKey, ct);

        await using var db = await dbFactory.CreateDbContextAsync(ct);

        var sandbox = await db.Sandboxes
            .AsNoTracking()
            .Where(x => x.Id == sandboxId)
            .Select(x => new
            {
                x.Id,
                x.Name,
                x.OwnerUserKey,
                x.Status,
                MaxUsers = x.Settings.MaxUsers,
                MemberCount = x.Members.Count(),
                x.DeletedAt,
                x.PurgeStartedAt
            })
            .FirstOrDefaultAsync(ct);

        if (sandbox is null)
            return null;

        return new AdminSandboxItem(
            sandbox.Id,
            sandbox.Name,
            sandbox.OwnerUserKey,
            sandbox.OwnerUserKey.Value,
            string.Empty,
            sandbox.Status,
            sandbox.MemberCount,
            sandbox.MaxUsers,
            sandbox.DeletedAt,
            sandbox.PurgeStartedAt);
    }

    public async Task UpdateSandboxAsync(UserKey actorUserKey, Guid sandboxId, UpdateSandboxRequest request, CancellationToken ct = default)
    {
        await RequireAdminAsync(actorUserKey, ct);

        if (request.MaxUsers is < 1 or > SandboxLimits.AbsoluteMaxUsers)
        {
            throw new ArgumentOutOfRangeException(nameof(request.MaxUsers), $"Sandbox capacity must be between 1 and {SandboxLimits.AbsoluteMaxUsers}.");
        }

        var name = request.Name.Trim();

        if (string.IsNullOrWhiteSpace(name))
            throw new ArgumentException("Sandbox name is required.");

        if (name.Length > 120)
            throw new ArgumentException("Sandbox name is too long.");

        if (request.MaxUsers < 1)
            throw new ArgumentException("Maximum users must be at least 1.");

        if (!Enum.IsDefined(request.Status))
            throw new ArgumentException("Invalid sandbox status.");

        await using var db =
            await dbFactory.CreateDbContextAsync(ct);

        await using var transaction = await db.Database.BeginTransactionAsync(System.Data.IsolationLevel.Serializable, ct);

        var sandbox = await db.Sandboxes
            .Include(x => x.Settings)
            .Include(x => x.Members)
            .FirstOrDefaultAsync(x => x.Id == sandboxId, ct);

        if (sandbox is null)
            throw new InvalidOperationException("Sandbox not found.");

        if (sandbox.IsDeleted)
        {
            throw new InvalidOperationException("Deleted sandboxes cannot be modified.");
        }

        if (request.MaxUsers < sandbox.Members.Count)
            throw new InvalidOperationException("Maximum users cannot be lower than the current member count.");

        sandbox.Name = name;
        sandbox.Status = request.Status;
        sandbox.Settings.MaxUsers = request.MaxUsers;

        await db.SaveChangesAsync(ct);
        await transaction.CommitAsync(ct);
    }

    public async Task DeleteSandboxAsync(UserKey actorUserKey, Guid sandboxId, CancellationToken ct = default)
    {
        await RequireAdminAsync(actorUserKey, ct);

        await using var db = await dbFactory.CreateDbContextAsync(ct);

        var sandbox = await db.Sandboxes
            .SingleOrDefaultAsync(x => x.Id == sandboxId, ct)
            ?? throw new InvalidOperationException(
                "Sandbox not found.");

        if (sandbox.IsDeleted)
            return;

        sandbox.DeletedAt = DateTimeOffset.UtcNow;

        await db.SaveChangesAsync(ct);

        logger.LogInformation("Ladmin {Actor} soft-deleted sandbox {SandboxId}.", actorUserKey.Value, sandboxId);
    }

    public async Task RestoreSandboxAsync(UserKey actorUserKey, Guid sandboxId, CancellationToken ct = default)
    {
        await RequireAdminAsync(actorUserKey, ct);

        await using var db = await dbFactory.CreateDbContextAsync(ct);

        var sandbox = await db.Sandboxes
            .SingleOrDefaultAsync(x => x.Id == sandboxId, ct)
            ?? throw new InvalidOperationException("Sandbox not found.");

        if (!sandbox.IsDeleted)
            return;

        if (sandbox.PurgeStartedAt.HasValue)
        {
            throw new InvalidOperationException("Sandbox purge has already started.");
        }

        var userStore = userSummaryQueryStoreFactory.Create(TenantKeys.Single);

        var owners = await userStore.GetByKeysAsync([sandbox.OwnerUserKey], SoftDeleteFilter.ExcludeDeleted, ct);

        if (owners.Count != 1)
        {
            throw new InvalidOperationException("The sandbox owner must exist and must not be deleted.");
        }

        sandbox.DeletedAt = null;

        await db.SaveChangesAsync(ct);

        logger.LogInformation("Ladmin {Actor} restored sandbox {SandboxId}.", actorUserKey.Value, sandboxId);
    }

    public async Task PrepareSandboxPurgeAsync(UserKey actorUserKey, Guid sandboxId, CancellationToken ct = default)
    {
        await RequireAdminAsync(actorUserKey, ct);

        await using var db = await dbFactory.CreateDbContextAsync(ct);

        var sandbox = await db.Sandboxes
            .Include(x => x.Members)
            .SingleOrDefaultAsync(x => x.Id == sandboxId, ct)
            ?? throw new InvalidOperationException("Sandbox not found.");

        if (!sandbox.IsDeleted)
        {
            throw new InvalidOperationException("The sandbox must be deleted first.");
        }

        var memberKeys = sandbox.Members
            .Where(x =>
                x.Role == SandboxMemberRole.Member &&
                x.UserKey != sandbox.OwnerUserKey)
            .Select(x => x.UserKey)
            .ToArray();

        await EnsurePurgeTargetsAsync(memberKeys, ct);

        sandbox.PurgeStartedAt = DateTimeOffset.UtcNow;

        await db.SaveChangesAsync(ct);

        var userStore = userSummaryQueryStoreFactory.Create(TenantKeys.Single);

        var users = await userStore.GetByKeysAsync(
            memberKeys,
            SoftDeleteFilter.IncludeDeleted,
            ct);

        foreach (var user in users.Where(x => !x.IsDeleted))
        {
            ct.ThrowIfCancellationRequested();

            var result = await uAuthClient.Users.DeleteUserAsync(user.UserKey);

            if (!result.IsSuccess)
            {
                throw new InvalidOperationException(result.ErrorText ?? $"Unable to delete user {user.UserKey.Value}.");
            }
        }
    }

    public async Task PurgeSandboxAsync(UserKey actorUserKey, Guid sandboxId, CancellationToken ct = default)
    {
        await RequireAdminAsync(actorUserKey, ct);

        await using var db = await dbFactory.CreateDbContextAsync(ct);

        var sandbox = await db.Sandboxes
            .Include(x => x.Members)
            .SingleOrDefaultAsync(x => x.Id == sandboxId, ct)
            ?? throw new InvalidOperationException("Sandbox not found.");

        if (sandbox.DeletedAt is not { } deletedAt)
        {
            throw new InvalidOperationException("The sandbox must be deleted first.");
        }

        if (DateTimeOffset.UtcNow - deletedAt < SandboxMinimumPurgeAge)
        {
            throw new InvalidOperationException("The minimum sandbox purge age has not elapsed.");
        }

        var memberKeys = sandbox.Members
            .Where(x =>
                x.Role == SandboxMemberRole.Member &&
                x.UserKey != sandbox.OwnerUserKey)
            .Select(x => x.UserKey)
            .ToArray();

        await EnsurePurgeTargetsAsync(memberKeys, ct);

        var userStore = userSummaryQueryStoreFactory.Create(TenantKeys.Single);

        var users = await userStore.GetByKeysAsync(
            memberKeys,
            SoftDeleteFilter.IncludeDeleted,
            ct);

        var now = DateTimeOffset.UtcNow;

        if (users.Any(x => x.DeletedAt is null || now - x.DeletedAt.Value < SandboxMinimumPurgeAge))
        {
            throw new InvalidOperationException("All sandbox members must be deleted and satisfy the minimum purge age.");
        }

        sandbox.PurgeStartedAt ??= now;

        await db.SaveChangesAsync(ct);

        foreach (var user in users)
        {
            ct.ThrowIfCancellationRequested();

            var result = await uAuthClient.Users.PurgeUserAsync(user.UserKey);

            if (!result.IsSuccess)
            {
                throw new InvalidOperationException(result.ErrorText ?? $"Unable to purge user {user.UserKey.Value}.");
            }
        }

        var remainingUsers = await userStore.GetByKeysAsync(memberKeys, SoftDeleteFilter.IncludeDeleted, ct);

        if (remainingUsers.Count != 0)
        {
            throw new InvalidOperationException("Some sandbox member accounts still exist.");
        }

        db.Sandboxes.Remove(sandbox);

        await db.SaveChangesAsync(ct);

        logger.LogWarning(
            "Ladmin {Actor} purged sandbox {SandboxId}. " +
            "Owner {Owner} was preserved.",
            actorUserKey.Value,
            sandboxId,
            sandbox.OwnerUserKey.Value);
    }

    public async Task<IReadOnlyList<SandboxMember>> GetMembersAsync(UserKey actorUserKey, Guid sandboxId, CancellationToken ct = default)
    {
        await RequireAdminAsync(actorUserKey, ct);

        await using var db = await dbFactory.CreateDbContextAsync(ct);

        return await db.SandboxMembers
            .AsNoTracking()
            .Where(x => x.SandboxId == sandboxId)
            .OrderBy(x => x.JoinedAt)
            .ToListAsync(ct);
    }

    public async Task<IReadOnlyList<AdminSandboxMemberItem>> GetMemberDetailsAsync(UserKey actorUserKey, Guid sandboxId, CancellationToken ct = default)
    {
        var members = await GetMembersAsync(actorUserKey, sandboxId, ct);

        if (members.Count == 0)
            return Array.Empty<AdminSandboxMemberItem>();

        var keys = members.Select(x => x.UserKey).Distinct().ToArray();

        var store = userSummaryQueryStoreFactory.Create(TenantKeys.Single);

        var summaries = await store.GetByKeysAsync(keys, SoftDeleteFilter.IncludeDeleted, ct);

        var userMap = summaries.ToDictionary(x => x.UserKey);

        var result = new List<AdminSandboxMemberItem>(members.Count);

        foreach (var member in members)
        {
            if (!userMap.TryGetValue(member.UserKey, out var user))
            {
                continue;
            }

            result.Add(new AdminSandboxMemberItem(
                member.UserKey,
                user.DisplayName ?? user.UserName ?? "Unknown",
                user.PrimaryEmail ?? string.Empty,
                member.Role,
                user.Status,
                member.JoinedAt,
                user.DeletedAt));
        }

        return result;
    }

    public async Task<AdminSandboxPage> QuerySandboxesAsync(UserKey actorUserKey, AdminSandboxQuery request, CancellationToken ct = default)
    {
        await RequireAdminAsync(actorUserKey, ct);

        var page = Math.Max(0, request.Page);
        var pageSize = Math.Clamp(request.PageSize, 1, 50);

        await using var db = await dbFactory.CreateDbContextAsync(ct);

        var query = db.Sandboxes.AsNoTracking();

        query = request.DeletionFilter switch
        {
            SoftDeleteFilter.ExcludeDeleted =>
                query.Where(x => x.DeletedAt == null),

            SoftDeleteFilter.OnlyDeleted =>
                query.Where(x => x.DeletedAt != null),

            SoftDeleteFilter.IncludeDeleted =>
                query,

            _ => throw new ArgumentOutOfRangeException(
                nameof(request.DeletionFilter))
        };

        if (!string.IsNullOrWhiteSpace(request.Search))
        {
            var search = request.Search.Trim();

            query = query.Where(x => EF.Functions.ILike(x.Name, $"%{search}%"));
        }

        if (Enum.TryParse<SandboxStatus>(request.Status, true, out var status))
        {
            query = query.Where(x => x.Status == status);
        }

        var totalCount = await query.CountAsync(ct);

        var items = await query
            .OrderBy(x => x.Name)
            .ThenBy(x => x.Id)
            .Skip(page * pageSize)
            .Take(pageSize)
            .Select(x => new AdminSandboxItem(
                x.Id,
                x.Name,
                x.OwnerUserKey,
                x.OwnerUserKey.Value,
                string.Empty,
                x.Status,
                x.Members.Count(),
                x.Settings.MaxUsers,
                x.DeletedAt,
                x.PurgeStartedAt))
            .ToListAsync(ct);

        return new AdminSandboxPage(items, totalCount, page, pageSize);
    }

    public async Task<AdminDashboardSnapshot> GetStatisticsAsync(UserKey actorUserKey, CancellationToken ct = default)
    {
        await RequireAdminAsync(actorUserKey, ct);

        await using var db =
            await dbFactory.CreateDbContextAsync(ct);

        var total = await db.Sandboxes.CountAsync(ct);

        var active = await db.Sandboxes.CountAsync(
            x => x.Status == SandboxStatus.Active, ct);

        var suspended = await db.Sandboxes.CountAsync(
            x => x.Status == SandboxStatus.Suspended, ct);

        var members = await db.SandboxMembers.CountAsync(ct);

        return new AdminDashboardSnapshot(
            total, active, suspended, members);
    }

    public async Task RemovePurgedUserMembershipAsync(UserKey actorUserKey, UserKey targetUserKey, CancellationToken ct = default)
    {
        await RequireAdminAsync(actorUserKey, ct);

        var userStore = userSummaryQueryStoreFactory.Create(TenantKeys.Single);

        var users = await userStore.GetByKeysAsync([targetUserKey], SoftDeleteFilter.IncludeDeleted, ct);

        // Never remove membership for an existing account, including soft-deleted accounts.
        if (users.Count != 0)
            return;

        await using var db = await dbFactory.CreateDbContextAsync(ct);

        await db.SandboxMembers
            .Where(x =>
                x.UserKey == targetUserKey &&
                x.Role == SandboxMemberRole.Member)
            .ExecuteDeleteAsync(ct);
    }

    private async Task EnsurePurgeTargetsAsync(IEnumerable<UserKey> memberKeys, CancellationToken ct)
    {
        var roleStore = roleStoreFactory.Create(TenantKeys.Single);
        var assignmentStore = userRoleStoreFactory.Create(TenantKeys.Single);

        var ownerRole = await roleStore.GetByNameAsync(LabRoles.Owner.ToUpperInvariant(), ct);

        if (ownerRole is null)
        {
            throw new InvalidOperationException("Owner role is not configured.");
        }

        foreach (var key in memberKeys)
        {
            var assignments = await assignmentStore.GetAssignmentsAsync(key, ct);

            if (assignments.Any(x =>
                x.RoleId == LabRoleIds.Admin ||
                x.RoleId == ownerRole.Id))
            {
                throw new InvalidOperationException($"Privileged account {key.Value} cannot be purged as a regular sandbox member.");
            }
        }
    }
}
