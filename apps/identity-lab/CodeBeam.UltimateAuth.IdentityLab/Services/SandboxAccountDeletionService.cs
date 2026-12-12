using CodeBeam.UltimateAuth.Client;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.IdentityLab.Domain;
using CodeBeam.UltimateAuth.IdentityLab.Persistence;
using Microsoft.EntityFrameworkCore;

namespace CodeBeam.UltimateAuth.IdentityLab.Services;

public sealed class SandboxAccountDeletionService(IDbContextFactory<LabDbContext> dbFactory, IUAuthClient client, ILogger<SandboxAccountDeletionService> logger)
{
    public async Task<bool> DeleteMemberAsync(UserKey authenticatedUserKey, CancellationToken ct = default)
    {
        await using var db = await dbFactory.CreateDbContextAsync(ct);

        var membership = await db.SandboxMembers
            .AsNoTracking()
            .SingleOrDefaultAsync(x => x.UserKey == authenticatedUserKey, ct);

        if (membership is null || membership.Role != SandboxMemberRole.Member)
        {
            return false;
        }

        var result = await client.Users.DeleteMeAsync();

        if (!result.IsSuccess)
            return false;

        // Preserve sandbox membership during soft deletion.
        // Membership is removed only after a successful purge.

        logger.LogInformation("Soft-deleted sandbox member {UserKey}.", authenticatedUserKey.Value);

        return true;
    }
}
