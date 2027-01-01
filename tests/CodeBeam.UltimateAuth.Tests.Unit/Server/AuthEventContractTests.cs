using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Events;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.Tests.Infrastructure.Data;

namespace CodeBeam.UltimateAuth.Tests.Unit;

public sealed class AuthEventContractTests
{
    private static readonly Dictionary<Type, Func<AuthEventMetadata, TenantKey, UserKey, IAuthEventContext>> Factories =
        new()
        {
            [typeof(SessionRevokedContext)] = (m, t, u) => new SessionRevokedContext(m, t, u),
            [typeof(SessionChainRevocationCompletedContext)] = (m, t, u) => new SessionChainRevocationCompletedContext(m, t, u),
            [typeof(DeviceSessionRevocationCompletedContext)] = (m, t, u) => new DeviceSessionRevocationCompletedContext(m, t, u),
            [typeof(PasswordChangedContext)] = (m, t, u) => new PasswordChangedContext(m, t, u),
            [typeof(PasswordResetCompletedContext)] = (m, t, u) => new PasswordResetCompletedContext(m, t, u),
            [typeof(AccountCreatedContext)] = (m, t, u) => new AccountCreatedContext(m, t, u),
            [typeof(AccountDisabledContext)] = (m, t, u) => new AccountDisabledContext(m, t, u),
            [typeof(AccountEnabledContext)] = (m, t, u) => new AccountEnabledContext(m, t, u),
            [typeof(AccountDeletedContext)] = (m, t, u) => new AccountDeletedContext(m, t, u),
            [typeof(AccountRestoredContext)] = (m, t, u) => new AccountRestoredContext(m, t, u),
            [typeof(AccountPurgedContext)] = (m, t, u) => new AccountPurgedContext(m, t, u),
            [typeof(UserLoggedInContext)] = (m, t, u) => new UserLoggedInContext(m, t, u, UAuthMode.Hybrid),
            [typeof(UserLoggedOutContext)] = (m, t, u) => new UserLoggedOutContext(m, t, u, UAuthMode.PureJwt),
            [typeof(UserLoginFailedContext)] = (m, t, u) => new UserLoginFailedContext(m, t, u, UAuthMode.PureOpaque),
            [typeof(RefreshTokenReuseDetectedContext)] = (m, t, u) => new RefreshTokenReuseDetectedContext(m, t, u, UAuthMode.SemiHybrid, RefreshTokenReplayMitigation.NoTarget),
            [typeof(AccountLockedContext)] = (m, t, u) => new AccountLockedContext(m, t, u, AuthenticationSecurityScope.Factor, CredentialType.Password, DateTimeOffset.UnixEpoch.AddMinutes(5)),
            [typeof(AccountUnlockedContext)] = (m, t, u) => new AccountUnlockedContext(m, t, u, AuthenticationSecurityScope.Account, null),
            [typeof(CredentialAddedContext)] = (m, t, u) => new CredentialAddedContext(m, t, u, CredentialType.Password),
            [typeof(CredentialRemovedContext)] = (m, t, u) => new CredentialRemovedContext(m, t, u, CredentialType.Password),
        };

    public static TheoryData<Type> EventTypes => new(Factories.Keys);

    [Fact]
    public void Every_framework_context_has_a_contract_case()
    {
        var catalog = typeof(AuthEventMetadata).Assembly.GetExportedTypes()
            .Where(type => type.IsClass && typeof(IAuthEventContext).IsAssignableFrom(type));
        Assert.Equal(catalog.OrderBy(type => type.Name), Factories.Keys.OrderBy(type => type.Name));
    }

    [Theory]
    [MemberData(nameof(EventTypes))]
    public void Contexts_require_resolved_tenant_valid_supplied_subject_and_metadata(Type eventType)
    {
        var create = Factories[eventType];
        var metadata = new AuthEventMetadata(Guid.NewGuid(), DateTimeOffset.UnixEpoch);
        var user = UserKey.FromString("subject");
        foreach (var tenant in new[] { TenantKey.FromExternal("resource"), TenantKey.Single })
        {
            var context = create(metadata, tenant, user);
            Assert.Same(metadata, context.Metadata);
            Assert.Equal(tenant, eventType.GetProperty("Tenant")!.GetValue(context));
            Assert.Equal(user, eventType.GetProperty("SubjectUserKey")!.GetValue(context));
        }

        foreach (var tenant in new[] { default(TenantKey), TenantKey.Unresolved, TenantKey.System })
            Assert.Throws<ArgumentException>("tenant", () => create(metadata, tenant, user));

        Assert.Throws<ArgumentNullException>("metadata", () => create(null!, TenantKey.Single, user));
        Assert.Throws<ArgumentException>("subjectUserKey", () => create(metadata, TenantKey.Single, default));
        Assert.All(eventType.GetProperties(), property => Assert.False(property.CanWrite));
    }

    [Fact]
    public void Enum_and_scope_contracts_reject_undefined_or_inconsistent_values()
    {
        var metadata = new AuthEventMetadata(Guid.NewGuid(), DateTimeOffset.UnixEpoch);
        var tenant = TenantKey.Single;
        var user = UserKey.FromString("subject");

        Assert.Null(new UserLoginFailedContext(metadata, tenant, null, UAuthMode.PureOpaque).SubjectUserKey);
        Assert.Throws<ArgumentOutOfRangeException>("effectiveMode",
            () => new UserLoggedInContext(metadata, tenant, user, (UAuthMode)(-1)));
        Assert.Throws<ArgumentOutOfRangeException>("mitigation",
            () => new RefreshTokenReuseDetectedContext(metadata, tenant, null, UAuthMode.PureJwt, (RefreshTokenReplayMitigation)(-1)));
        Assert.Throws<ArgumentOutOfRangeException>("credentialType",
            () => new CredentialAddedContext(metadata, tenant, user, (CredentialType)(-1)));
        Assert.Throws<ArgumentOutOfRangeException>("scope",
            () => new AccountUnlockedContext(metadata, tenant, user, (AuthenticationSecurityScope)(-1), null));
        Assert.Throws<ArgumentException>("credentialType",
            () => new AccountUnlockedContext(metadata, tenant, user, AuthenticationSecurityScope.Account, CredentialType.Password));
        Assert.Throws<ArgumentException>("credentialType",
            () => new AccountLockedContext(metadata, tenant, user, AuthenticationSecurityScope.Factor, null, metadata.OccurredAt));
    }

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
