using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Events;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.Tests.Infrastructure.Data;

namespace CodeBeam.UltimateAuth.Tests.Unit;

public sealed class AuthEventContractTests
{
    [Fact]
    public void Metadata_normalizes_the_offset_without_changing_the_instant()
    {
        var timestamp = new DateTimeOffset(2026, 12, 1, 12, 0, 0, TimeSpan.FromHours(3));
        var id = Guid.NewGuid();

        var metadata = new AuthEventMetadata(id, timestamp);

        Assert.Equal(id, metadata.EventId);
        Assert.Equal(timestamp.UtcDateTime, metadata.OccurredAt.UtcDateTime);
        Assert.Equal(TimeSpan.Zero, metadata.OccurredAt.Offset);
        Assert.Throws<ArgumentException>(() => new AuthEventMetadata(Guid.Empty, timestamp));
    }

    [Fact]
    public void Reuse_contract_requires_resolved_tenant_and_allows_unknown_subject()
    {
        var data = new TestData();
        var metadata = new AuthEventMetadata(Guid.NewGuid(), data.Clock.UtcNow);
        var reuse = new RefreshTokenReuseDetectedContext(
            metadata, data.Ids.DefaultTenant, null, UAuthMode.PureJwt, RefreshTokenReplayMitigation.NoTarget);

        Assert.Same(metadata, ((IAuthEventContext)reuse).Metadata);
        Assert.Equal(data.Ids.DefaultTenant, reuse.Tenant);
        Assert.Null(reuse.SubjectUserKey);
        Assert.Equal(UAuthMode.PureJwt, reuse.EffectiveMode);
        Assert.Equal(RefreshTokenReplayMitigation.NoTarget, reuse.Mitigation);

        Assert.Throws<ArgumentException>(() => new RefreshTokenReuseDetectedContext(
            metadata, TenantKey.Unresolved, null, UAuthMode.PureJwt, RefreshTokenReplayMitigation.NoTarget));
    }

    [Fact]
    public async Task Typed_and_catch_all_observers_use_the_same_contract_and_metadata()
    {
        var data = new TestData();
        var metadata = new AuthEventMetadata(Guid.NewGuid(), data.Clock.UtcNow);
        var login = new UserLoggedInContext(metadata, data.Ids.DefaultTenant, data.Ids.DefaultUser, UAuthMode.PureJwt);
        var observer = new MetadataObserver();
        IUAuthEventHandler catchAll = observer;
        IUAuthEventHandler<IAuthEventContext> generic = observer;
        IUAuthEventHandler<UserLoggedInContext> typed = generic;
        var ct = TestContext.Current.CancellationToken;

        await catchAll.HandleAsync(login, ct);
        await typed.HandleAsync(login, ct);

        Assert.Collection(observer.Observed,
            item => Assert.Same(metadata, item),
            item => Assert.Same(metadata, item));
    }

    private sealed class MetadataObserver : IUAuthEventHandler, IUAuthEventHandler<IAuthEventContext>
    {
        public List<AuthEventMetadata> Observed { get; } = [];

        public Task HandleAsync(IAuthEventContext context, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Observed.Add(context.Metadata);
            return Task.CompletedTask;
        }
    }
}
