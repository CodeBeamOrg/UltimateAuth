using CodeBeam.UltimateAuth.Client;
using CodeBeam.UltimateAuth.Client.Services;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.IdentityLab.Services;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using Moq;

namespace CodeBeam.UltimateAuth.IdentityLab.Tests.Services;

public sealed class AccountDeletionTests(PostgresFixture postgres) : IClassFixture<PostgresFixture>
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Membership_is_preserved_regardless_of_framework_self_deletion_result(bool success)
    {
        var ct = TestContext.Current.CancellationToken;

        await using var db = await postgres.CreateAsync();
        await db.SeedAsync();

        var before = await db.SnapshotAsync();

        var users = new Mock<IUserClient>(MockBehavior.Strict);

        users.Setup(x => x.DeleteMeAsync())
            .ReturnsAsync(new UAuthResult
            {
                IsSuccess = success
            });

        var client = new Mock<IUAuthClient>(MockBehavior.Strict);

        client.SetupGet(x => x.Users).Returns(users.Object);

        var service = new SandboxAccountDeletionService(db, client.Object, NullLogger<SandboxAccountDeletionService>.Instance);

        var result = await service.DeleteMemberAsync(LabDatabase.MemberA, ct);

        Assert.Equal(success, result);

        // Soft deletion must not remove sandbox membership.
        Assert.Equal(before, await db.SnapshotAsync());

        await using var verify = db.CreateDbContext();

        Assert.True(await verify.SandboxMembers.AnyAsync(
            x => x.UserKey == LabDatabase.MemberA, ct));

        Assert.True(await verify.SandboxMembers.AnyAsync(
            x => x.UserKey == LabDatabase.MemberB, ct));

        Assert.True(await verify.SandboxMembers.AnyAsync(
            x => x.UserKey == LabDatabase.OwnerA, ct));

        users.Verify(x => x.DeleteMeAsync(), Times.Once);
        users.VerifyNoOtherCalls();

        client.VerifyGet(x => x.Users, Times.Once);
        client.VerifyNoOtherCalls();
    }

    [Fact]
    public async Task Owner_self_deletion_never_calls_framework_client()
    {
        await using var db = await postgres.CreateAsync();
        await db.SeedAsync();
        var before = await db.SnapshotAsync();
        var client = new Mock<IUAuthClient>(MockBehavior.Strict);
        var service = new SandboxAccountDeletionService(db, client.Object, NullLogger<SandboxAccountDeletionService>.Instance);
        Assert.False(await service.DeleteMemberAsync(LabDatabase.OwnerA, TestContext.Current.CancellationToken));
        client.VerifyNoOtherCalls();
        Assert.Equal(before, await db.SnapshotAsync());
    }
}
