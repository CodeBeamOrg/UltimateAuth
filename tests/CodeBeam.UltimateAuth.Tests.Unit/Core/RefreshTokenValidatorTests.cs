using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Infrastructure;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.InMemory;
using CodeBeam.UltimateAuth.Server.Infrastructure;
using CodeBeam.UltimateAuth.Tests.Unit.Helpers;
using CodeBeam.UltimateAuth.Tokens.InMemory;
using System.Text;
using CodeBeam.UltimateAuth.Tests.Infrastructure.Data;
using Moq;

namespace CodeBeam.UltimateAuth.Tests.Unit;

public sealed class RefreshTokenValidatorTests
{
    private const string ValidDeviceId = "deviceidshouldbelongandstrongenough!?1234567890";

    private static InMemoryRefreshTokenStoreFactory CreateFactory()
    {
        return new InMemoryRefreshTokenStoreFactory(new InMemoryAtomicContextAccessor());
    }

    private static UAuthRefreshTokenValidator CreateValidator(InMemoryRefreshTokenStoreFactory factory, ITokenHasher hasher)
    {
        return new UAuthRefreshTokenValidator(factory, hasher);
    }

    private static ITokenHasher CreateHasher()
    {
        return new HmacSha256TokenHasher(Encoding.UTF8.GetBytes("unit-test-secret-key"));
    }

    private static DeviceContext CreateDevice()
    {
        return DeviceContext.Create(
            DeviceId.Create(ValidDeviceId),
            null,
            null,
            null,
            null,
            null);
    }

    [Theory]
    [InlineData("tenant")]
    [InlineData("session")]
    [InlineData("device")]
    [InlineData("revoked")]
    public async Task Detailed_validation_distinguishes_invalid_conditions_without_disclosing_identity(string condition)
    {
        var data = new TestData();
        var now = data.Clock.UtcNow;
        var ct = TestContext.Current.CancellationToken;
        const string token = "test-credential";
        var hasher = CreateHasher();
        var hash = hasher.Hash(token);
        var sessionId = data.Ids.NewSession();
        var device = data.Ids.DefaultDevice;
        var stored = RefreshToken.Create(
            tokenId: TokenId.New(),
            tokenHash: hash,
            tenant: condition == "tenant" ? data.Ids.NewTenant() : data.Ids.DefaultTenant,
            userKey: data.Ids.DefaultUser,
            sessionId: sessionId,
            sessionChainId: data.Ids.NewChain(),
            createdAt: now.AddMinutes(-1),
            authenticatedAt: now.AddMinutes(-1),
            expiresAt: now.AddMinutes(10),
            deviceId: device);
        if (condition == "revoked")
            stored = stored.Revoke(now);

        var store = new Mock<IRefreshTokenStore>(MockBehavior.Strict);
        store.Setup(service => service.FindByHashAsync(hash, ct)).ReturnsAsync(stored);
        var factory = new Mock<IRefreshTokenStoreFactory>(MockBehavior.Strict);
        factory.Setup(service => service.Create(data.Ids.DefaultTenant)).Returns(store.Object);
        var validator = new UAuthRefreshTokenValidator(factory.Object, hasher);
        var context = new RefreshTokenValidationContext
        {
            Tenant = data.Ids.DefaultTenant,
            RefreshToken = token,
            Now = now,
            Device = DeviceContext.Create(condition == "device" ? data.Ids.NewDevice() : device),
            ExpectedSessionId = condition == "session" ? data.Ids.NewSession() : sessionId
        };

        var (result, reason) = await validator.ValidateWithReasonAsync(context, ct);

        Assert.Equal(condition switch
        {
            "tenant" => RefreshTokenRejectionReason.TenantMismatch,
            "session" => RefreshTokenRejectionReason.SessionMismatch,
            "device" => RefreshTokenRejectionReason.DeviceMismatch,
            _ => RefreshTokenRejectionReason.Revoked
        }, reason);
        Assert.Equal(RefreshTokenValidationResult.Invalid(), result);
        Assert.Equal(result, await validator.ValidateAsync(context, ct));
    }

    [Fact]
    public async Task Invalid_When_Token_Not_Found()
    {
        var factory = CreateFactory();
        var hasher = CreateHasher();
        var validator = CreateValidator(factory, hasher);

        var result = await validator.ValidateAsync(
            new RefreshTokenValidationContext
            {
                Tenant = TenantKey.Single,
                RefreshToken = "non-existing",
                Now = DateTimeOffset.UtcNow,
                Device = CreateDevice()
            },
            ct: TestContext.Current.CancellationToken);

        Assert.False(result.IsValid);
        Assert.Equal(
            RefreshTokenValidationState.NotFound,
            result.State);
    }

    [Fact]
    public async Task Invalid_When_Token_Is_Revoked_Without_Replacement()
    {
        var factory = CreateFactory();
        var store = factory.Create(TenantKey.Single);

        var hasher = CreateHasher();
        var validator = CreateValidator(factory, hasher);

        var now = DateTimeOffset.UtcNow;

        const string rawToken = "refresh-token-1";
        var hash = hasher.Hash(rawToken);

        var token = RefreshToken.Create(
            TokenId.New(),
            hash,
            TenantKey.Single,
            UserKey.FromString("user-1"),
            TestIds.Session("session-1-aaaaaaaaaaaaaaaaaaaaaa"),
            SessionChainId.New(),
            now.AddMinutes(-5),
            now.AddMinutes(5));

        await store.StoreAsync(
            token.Revoke(now),
            ct: TestContext.Current.CancellationToken);

        var result = await validator.ValidateAsync(
            new RefreshTokenValidationContext
            {
                Tenant = TenantKey.Single,
                RefreshToken = rawToken,
                Now = now,
                Device = CreateDevice()
            },
            ct: TestContext.Current.CancellationToken);

        Assert.False(result.IsValid);
        Assert.Equal(
            RefreshTokenValidationState.Invalid,
            result.State);
    }

    [Fact]
    public async Task Consumed_When_Token_Was_Replaced_By_Rotation()
    {
        var factory = CreateFactory();
        var store = factory.Create(TenantKey.Single);

        var hasher = CreateHasher();
        var validator = CreateValidator(factory, hasher);

        var now = DateTimeOffset.UtcNow;

        const string rawToken = "refresh-token-1";
        var hash = hasher.Hash(rawToken);

        var token = RefreshToken.Create(
            TokenId.New(),
            hash,
            TenantKey.Single,
            UserKey.FromString("user-1"),
            TestIds.Session("session-1-aaaaaaaaaaaaaaaaaaaaaa"),
            SessionChainId.New(),
            now.AddMinutes(-5),
            now.AddMinutes(5));

        await store.StoreAsync(
            token.Revoke(
                now,
                "replacement-refresh-token-hash"),
            ct: TestContext.Current.CancellationToken);

        var result = await validator.ValidateAsync(
            new RefreshTokenValidationContext
            {
                Tenant = TenantKey.Single,
                RefreshToken = rawToken,
                Now = now,
                Device = CreateDevice()
            },
            ct: TestContext.Current.CancellationToken);

        Assert.False(result.IsValid);

        Assert.Equal(
            RefreshTokenValidationState.Consumed,
            result.State);

        Assert.Equal(
            "replacement-refresh-token-hash",
            result.ReplacedByTokenHash);
    }

    [Fact]
    public async Task Invalid_When_Expected_Session_Id_Does_Not_Match()
    {
        var factory = CreateFactory();
        var store = factory.Create(TenantKey.Single);

        var hasher = CreateHasher();
        var validator = CreateValidator(factory, hasher);

        var now = DateTimeOffset.UtcNow;

        const string rawToken = "refresh-token-2";
        var tokenHash = hasher.Hash(rawToken);

        var token = RefreshToken.Create(
            TokenId.New(),
            tokenHash,
            TenantKey.Single,
            UserKey.FromString("user-1"),
            TestIds.Session("session-1-bbbbbbbbbbbbbbbbbbbbbb"),
            SessionChainId.New(),
            now,
            now.AddMinutes(10));

        await store.StoreAsync(
            token,
            ct: TestContext.Current.CancellationToken);

        var result = await validator.ValidateAsync(
            new RefreshTokenValidationContext
            {
                Tenant = TenantKey.Single,
                RefreshToken = rawToken,
                ExpectedSessionId = TestIds.Session(
                    "session-2-cccccccccccccccccccccc"),
                Now = now,
                Device = CreateDevice()
            },
            ct: TestContext.Current.CancellationToken);

        Assert.False(result.IsValid);

        Assert.Equal(
            RefreshTokenValidationState.Invalid,
            result.State);
    }

    [Fact]
    public async Task Invalid_When_Token_Is_Expired()
    {
        var factory = CreateFactory();
        var store = factory.Create(TenantKey.Single);

        var hasher = CreateHasher();
        var validator = CreateValidator(factory, hasher);

        var now = DateTimeOffset.UtcNow;

        const string rawToken = "expired-refresh-token";
        var tokenHash = hasher.Hash(rawToken);

        var token = RefreshToken.Create(
            TokenId.New(),
            tokenHash,
            TenantKey.Single,
            UserKey.FromString("user-1"),
            TestIds.Session("session-expired"),
            SessionChainId.New(),
            now.AddMinutes(-10),
            now.AddMinutes(-1));

        await store.StoreAsync(
            token,
            ct: TestContext.Current.CancellationToken);

        var result = await validator.ValidateAsync(
            new RefreshTokenValidationContext
            {
                Tenant = TenantKey.Single,
                RefreshToken = rawToken,
                Now = now,
                Device = CreateDevice()
            },
            ct: TestContext.Current.CancellationToken);

        Assert.False(result.IsValid);

        Assert.Equal(
            RefreshTokenValidationState.Expired,
            result.State);
    }

    [Fact]
    public async Task Valid_When_Token_Is_Active()
    {
        var factory = CreateFactory();
        var store = factory.Create(TenantKey.Single);

        var hasher = CreateHasher();
        var validator = CreateValidator(factory, hasher);

        var now = DateTimeOffset.UtcNow;

        const string raw = "valid-token";
        var hash = hasher.Hash(raw);

        var token = RefreshToken.Create(
            TokenId.New(),
            hash,
            TenantKey.Single,
            UserKey.FromString("user-1"),
            TestIds.Session("session-valid"),
            SessionChainId.New(),
            now,
            now.AddMinutes(10));

        await store.StoreAsync(
            token,
            ct: TestContext.Current.CancellationToken);

        var result = await validator.ValidateAsync(
            new RefreshTokenValidationContext
            {
                Tenant = TenantKey.Single,
                RefreshToken = raw,
                Now = now,
                Device = CreateDevice()
            },
            ct: TestContext.Current.CancellationToken);

        Assert.True(result.IsValid);

        Assert.Equal(
            RefreshTokenValidationState.Valid,
            result.State);
    }

    [Fact]
    public async Task Reuse_Detected_When_Old_Token_Is_Reused_After_Rotation()
    {
        var factory = CreateFactory();
        var store = factory.Create(TenantKey.Single);

        var hasher = CreateHasher();
        var validator = CreateValidator(factory, hasher);

        var now = DateTimeOffset.UtcNow;

        const string raw = "token-1";
        var hash = hasher.Hash(raw);

        var token = RefreshToken.Create(
            TokenId.New(),
            hash,
            TenantKey.Single,
            UserKey.FromString("user-1"),
            TestIds.Session("session-rotate"),
            SessionChainId.New(),
            now,
            now.AddMinutes(10));

        await store.StoreAsync(
            token.Revoke(now, "new-hash"),
            ct: TestContext.Current.CancellationToken);

        var result = await validator.ValidateAsync(
            new RefreshTokenValidationContext
            {
                Tenant = TenantKey.Single,
                RefreshToken = raw,
                Now = now,
                Device = CreateDevice()
            },
            ct: TestContext.Current.CancellationToken);

        Assert.False(result.IsValid);

        Assert.Equal(
            RefreshTokenValidationState.Consumed,
            result.State);
    }
}
