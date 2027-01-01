using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Events;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.Server.Infrastructure;
using CodeBeam.UltimateAuth.Server.Extensions;
using CodeBeam.UltimateAuth.Tests.Integration.Infrastructure;
using CodeBeam.UltimateAuth.Users.Contracts;
using CodeBeam.UltimateAuth.Users.Reference;
using AwesomeAssertions;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Moq;
using System.Net;
using System.Net.Http.Json;
using CodeBeam.UltimateAuth.Core.Options;

namespace CodeBeam.UltimateAuth.Tests.Integration;

public sealed class UserLifecycleTests : IClassFixture<AuthServerFactory>
{
    private readonly AuthServerFactory _factory;

    public UserLifecycleTests(AuthServerFactory factory)
    {
        _factory = factory;
    }

    [Fact]
    public async Task CreateUser_ShouldCreateUsableUser()
    {
        var captured = new AccountCreationObservations();
        var generic = new List<AccountCreatedContext>();
        await using var factory = AuthServerFactory.Create(options =>
        {
            options.Events.On<AccountCreatedContext>(_ => throw new InvalidOperationException("observer failure"));
            options.Events.On<AccountCreatedContext>(context =>
            {
                generic.Add(context);
                return Task.CompletedTask;
            });
        }, services =>
        {
            services.AddSingleton(captured);
            services.AddUAuthEventHandler<AccountCreatedContext, AccountCreatedHandler>();
            services.AddUAuthEventHandler<AccountCreationCatchAll>();
        });
        factory.Clock.Reset();

        using var client = CreateClient(factory);
        captured.All.Clear();
        captured.Typed.Clear();
        generic.Clear();

        var username = $"user-{Guid.NewGuid():N}";
        var secret = $"Test-{Guid.NewGuid():N}!";

        var response = await client.PostAsJsonAsync(
            "/auth/users/create",
            new CreateUserRequest
            {
                UserName = username,
                Password = secret,
                DisplayName = "Integration User"
            }, cancellationToken: TestContext.Current.CancellationToken);

        response.StatusCode.Should()
            .Be(HttpStatusCode.OK);

        var result =
            await response.Content.ReadFromJsonAsync<UserCreateResult>(cancellationToken: TestContext.Current.CancellationToken);

        result.Should().NotBeNull();
        result!.IsSuccess.Should().BeTrue();
        result.UserKey.Should().NotBe(default);

        var occurrence = Assert.IsType<AccountCreatedContext>(Assert.Single(captured.All));
        Assert.Equal(result.UserKey, occurrence.SubjectUserKey.Value);
        Assert.Same(occurrence, Assert.Single(generic));
        Assert.Same(occurrence, Assert.Single(captured.Typed));

        //
        // The aggregate must be usable, not merely persisted.
        //
        var login = await CsrfTestClient.PostJsonAsync(
            client,
            "/auth/login",
            new
            {
                identifier = username,
                secret
            });

        login.StatusCode.Should().Be(HttpStatusCode.Found);

        Assert.Single(captured.All.OfType<AccountCreatedContext>());
    }

    private sealed class AccountCreationObservations
    {
        public List<IAuthEventContext> All { get; } = [];
        public List<AccountCreatedContext> Typed { get; } = [];
    }

    private sealed class AccountCreatedHandler(AccountCreationObservations captured) : IUAuthEventHandler<AccountCreatedContext>
    {
        public Task HandleAsync(AccountCreatedContext context, CancellationToken cancellationToken)
        {
            captured.Typed.Add(context);
            return Task.CompletedTask;
        }
    }

    private sealed class AccountCreationCatchAll(AccountCreationObservations captured) : IUAuthEventHandler
    {
        public Task HandleAsync(IAuthEventContext context, CancellationToken cancellationToken)
        {
            captured.All.Add(context);
            return Task.CompletedTask;
        }
    }

    [Fact]
    public async Task CreateUser_ShouldCreateLifecycle()
    {
        _factory.Clock.Reset();

        using var client = CreateClient();

        var username = $"lifecycle-{Guid.NewGuid():N}";

        var result = await CreateUserAsync(
            client,
            username);

        var userKey = GetUserKey(result);

        using var scope =
            _factory.Services.CreateScope();

        var factory =
            scope.ServiceProvider
                .GetRequiredService<IUserLifecycleStoreFactory>();

        var store =
            factory.Create(TenantKeys.Single);

        var lifecycle = await store.GetAsync(
            new UserLifecycleKey(
                TenantKeys.Single,
                userKey), TestContext.Current.CancellationToken);

        lifecycle.Should().NotBeNull();

        lifecycle!.UserKey.Should()
            .Be(userKey);

        lifecycle.Tenant.Should()
            .Be(TenantKeys.Single);

        lifecycle.IsDeleted.Should()
            .BeFalse();

        lifecycle.Status.Should()
            .Be(UserStatus.Active);

        lifecycle.CreatedAt.Should()
            .Be(_factory.Clock.UtcNow);
    }

    [Fact]
    public async Task CreateUser_ShouldCreateDefaultProfile()
    {
        _factory.Clock.Reset();

        using var client = CreateClient();

        var username = $"profile-{Guid.NewGuid():N}";
        var displayName = "Lifecycle Integration User";

        var result = await CreateUserAsync(
            client,
            username,
            displayName: displayName);

        var userKey = GetUserKey(result);

        using var scope =
            _factory.Services.CreateScope();

        var factory =
            scope.ServiceProvider
                .GetRequiredService<IUserProfileStoreFactory>();

        var store =
            factory.Create(TenantKeys.Single);

        var profile = await store.GetAsync(
            new UserProfileKey(
                TenantKeys.Single,
                userKey,
                ProfileKey.Default), TestContext.Current.CancellationToken);

        profile.Should().NotBeNull();

        profile!.UserKey.Should()
            .Be(userKey);

        profile.ProfileKey.Should()
            .Be(ProfileKey.Default);

        profile.DisplayName.Should()
            .Be(displayName);

        profile.IsDeleted.Should()
            .BeFalse();
    }

    [Fact]
    public async Task CreateUser_WithUsername_ShouldCreatePrimaryUsername()
    {
        _factory.Clock.Reset();

        using var client = CreateClient();

        var username =
            $"identifier-{Guid.NewGuid():N}";

        var result = await CreateUserAsync(
            client,
            username);

        var userKey = GetUserKey(result);

        using var scope =
            _factory.Services.CreateScope();

        var factory =
            scope.ServiceProvider
                .GetRequiredService<IUserIdentifierStoreFactory>();

        var store =
            factory.Create(TenantKeys.Single);

        var identifiers =
            await store.GetByUserAsync(
                userKey, TestContext.Current.CancellationToken);

        var identifier = identifiers
            .Single(x =>
                x.Type == UserIdentifierType.Username);

        identifier.Value.Should()
            .Be(username);

        identifier.UserKey.Should()
            .Be(userKey);

        identifier.IsPrimary.Should()
            .BeTrue();

        identifier.IsDeleted.Should()
            .BeFalse();
    }

    [Fact]
    public async Task CreateUser_WithVerifiedEmail_ShouldNotPersistEmailAsVerified()
    {
        _factory.Clock.Reset();

        using var client = CreateClient();

        var username = $"email-user-{Guid.NewGuid():N}";

        var email = $"{Guid.NewGuid():N}@example.com";

        var result = await CreateUserAsync(client, username, email: email, emailVerified: true);

        var userKey = GetUserKey(result);

        using var scope = _factory.Services.CreateScope();
        var factory = scope.ServiceProvider.GetRequiredService<IUserIdentifierStoreFactory>();
        var store = factory.Create(TenantKeys.Single);
        var identifiers = await store.GetByUserAsync(userKey, TestContext.Current.CancellationToken);
        var identifier = identifiers.Single(x => x.Type == UserIdentifierType.Email);
        
        identifier.Value.Should().Be(email);
        identifier.IsPrimary.Should().BeTrue();
        identifier.IsVerified.Should().BeFalse("anonymous registration must ignore client-supplied verification flags");
        identifier.VerifiedAt.Should().BeNull();
    }

    [Fact]
    public async Task CreateUser_WithUnverifiedEmail_ShouldPersistEmailAsUnverified()
    {
        _factory.Clock.Reset();

        using var client = CreateClient();

        var username =
            $"unverified-{Guid.NewGuid():N}";

        var email =
            $"{Guid.NewGuid():N}@example.com";

        var result = await CreateUserAsync(
            client,
            username,
            email: email,
            emailVerified: false);

        var userKey = GetUserKey(result);

        using var scope =
            _factory.Services.CreateScope();

        var factory =
            scope.ServiceProvider
                .GetRequiredService<IUserIdentifierStoreFactory>();

        var store =
            factory.Create(TenantKeys.Single);

        var identifiers =
            await store.GetByUserAsync(
                userKey, TestContext.Current.CancellationToken);

        var identifier = identifiers
            .Single(x =>
                x.Type == UserIdentifierType.Email);

        identifier.IsVerified.Should()
            .BeFalse();

        identifier.VerifiedAt.Should()
            .BeNull();
    }

    [Fact]
    public async Task CreateUser_WithUsernameAndEmail_ShouldCreateBothIdentifiers()
    {
        _factory.Clock.Reset();

        using var client = CreateClient();

        var username =
            $"multi-{Guid.NewGuid():N}";

        var email =
            $"{Guid.NewGuid():N}@example.com";

        var result = await CreateUserAsync(
            client,
            username,
            email: email);

        var userKey = GetUserKey(result);

        using var scope =
            _factory.Services.CreateScope();

        var factory =
            scope.ServiceProvider
                .GetRequiredService<IUserIdentifierStoreFactory>();

        var store =
            factory.Create(TenantKeys.Single);

        var identifiers =
            await store.GetByUserAsync(
                userKey, TestContext.Current.CancellationToken);

        identifiers.Should()
            .ContainSingle(x =>
                x.Type == UserIdentifierType.Username &&
                x.Value == username);

        identifiers.Should()
            .ContainSingle(x =>
                x.Type == UserIdentifierType.Email &&
                x.Value == email);
    }

    [Fact]
    public async Task CreateUser_ShouldCreateCredentialAndAllowLogin()
    {
        _factory.Clock.Reset();

        using var client = CreateClient();

        var username =
            $"credential-{Guid.NewGuid():N}";

        var secret =
            $"Test-{Guid.NewGuid():N}!";

        await CreateUserAsync(
            client,
            username,
            secret: secret);

        //
        // Do not inspect password hashes here.
        //
        // The externally observable invariant is that the
        // lifecycle integration produced a credential that
        // the authentication pipeline can consume.
        //
        var login = await CsrfTestClient.PostJsonAsync(
            client,
            "/auth/login",
            new
            {
                identifier = username,
                secret
            });

        login.StatusCode.Should().Be(HttpStatusCode.Found);

        login.StatusCode.Should()
            .Be(HttpStatusCode.Found);

        login.Headers.Contains("Set-Cookie")
            .Should()
            .BeTrue();
    }

    [Fact]
    public async Task CreateUser_WithExistingUsername_ShouldNotCreateSecondUser()
    {
        _factory.Clock.Reset();

        using var client = CreateClient();

        var username = $"duplicate-{Guid.NewGuid():N}";

        // First registration succeeds.
        var firstResponse = await CreateUserResponseAsync(client, username);

        firstResponse.StatusCode.Should()
            .Be(HttpStatusCode.OK);

        var firstResult =
            await firstResponse.Content
                .ReadFromJsonAsync<UserCreateResult>(cancellationToken: TestContext.Current.CancellationToken);

        firstResult.Should().NotBeNull();
        firstResult!.IsSuccess.Should().BeTrue();

        var firstUserKey =
            GetUserKey(firstResult);

        //
        // Second sequential registration with the same username
        // must be rejected.
        //
        var secondResponse =
            await CreateUserResponseAsync(
                client,
                username);

        secondResponse.IsSuccessStatusCode.Should().BeFalse("creating a user with an identifier already owned by another user must be rejected");

        ((int)secondResponse.StatusCode).Should().BeInRange(400, 499);

        var problem = await secondResponse.Content.ReadFromJsonAsync<UAuthProblem>(cancellationToken: TestContext.Current.CancellationToken);

        problem.Should().NotBeNull();

        problem!.Status.Should().Be((int)secondResponse.StatusCode);

        //
        // Verify ownership did not change.
        //
        using var scope =
            _factory.Services.CreateScope();

        var identifierFactory =
            scope.ServiceProvider
                .GetRequiredService<IUserIdentifierStoreFactory>();

        var normalizer =
            scope.ServiceProvider
                .GetRequiredService<IIdentifierNormalizer>();

        var store =
            identifierFactory.Create(TenantKeys.Single);

        var normalized =
            normalizer.Normalize(
                UserIdentifierType.Username,
                username);

        var identifier =
            await store.GetAsync(
                UserIdentifierType.Username,
                normalized.Normalized, TestContext.Current.CancellationToken);

        identifier.Should().NotBeNull();

        identifier!.UserKey.Should().Be(
            firstUserKey,
            "the original user must remain the owner of the username");

        identifier.IsDeleted.Should().BeFalse();
    }

    [Fact]
    public async Task CreateUser_ResultUserKey_ShouldMatchPersistedAggregate()
    {
        _factory.Clock.Reset();

        using var client = CreateClient();

        var username =
            $"key-{Guid.NewGuid():N}";

        var result =
            await CreateUserAsync(
                client,
                username);

        var userKey = GetUserKey(result);

        using var scope =
            _factory.Services.CreateScope();

        var lifecycleFactory =
            scope.ServiceProvider
                .GetRequiredService<IUserLifecycleStoreFactory>();

        var profileFactory =
            scope.ServiceProvider
                .GetRequiredService<IUserProfileStoreFactory>();

        var identifierFactory =
            scope.ServiceProvider
                .GetRequiredService<IUserIdentifierStoreFactory>();

        var lifecycle =
            await lifecycleFactory
                .Create(TenantKeys.Single)
                .GetAsync(
                    new UserLifecycleKey(
                        TenantKeys.Single,
                        userKey), TestContext.Current.CancellationToken);

        var profile =
            await profileFactory
                .Create(TenantKeys.Single)
                .GetAsync(
                    new UserProfileKey(
                        TenantKeys.Single,
                        userKey,
                        ProfileKey.Default), TestContext.Current.CancellationToken);

        var identifiers =
            await identifierFactory
                .Create(TenantKeys.Single)
                .GetByUserAsync(
                    userKey, TestContext.Current.CancellationToken);

        lifecycle.Should().NotBeNull();
        profile.Should().NotBeNull();
        identifiers.Should().NotBeEmpty();

        lifecycle!.UserKey.Should()
            .Be(userKey);

        profile!.UserKey.Should()
            .Be(userKey);

        identifiers.Should()
            .OnlyContain(x =>
                x.UserKey == userKey);
    }

    [Fact]
    public async Task QueryUsersAsync_AppliesConfiguredPaginationAndSorting()
    {
        using var factory = AuthServerFactory.Create(
            configureServer: options =>
            {
                options.Pagination.DefaultPageSize = 2;
                options.Pagination.MaxPageSize = 3;
            },
            configureServices: services =>
            {
                var access = new Mock<IAccessOrchestrator>();

                access
                    .Setup(x => x.ExecuteAsync(
                        It.IsAny<AccessContext>(),
                        It.IsAny<AccessCommand<PagedResult<UserSummary>>>(),
                        It.IsAny<CancellationToken>()))
                    .Returns<
                        AccessContext,
                        AccessCommand<PagedResult<UserSummary>>,
                        CancellationToken>(
                        (_, command, ct) => command.ExecuteAsync(ct));

                services.RemoveAll<IAccessOrchestrator>();
                services.AddScoped(_ => access.Object);
            });

        var prefix = $"pagination-{Guid.NewGuid():N}";

        var names = new[]
        {
            "Charlie",
            "Alice",
            "Echo",
            "Bob",
            "Delta"
        };

        foreach (var name in names)
        {
            var user = await factory.CreateLoginUserAsync(ct: TestContext.Current.CancellationToken);

            using var seedScope = factory.Services.CreateScope();

            var profileFactory = seedScope.ServiceProvider
                .GetRequiredService<IUserProfileStoreFactory>();

            await profileFactory
                .Create(TenantKeys.Single)
                .AddAsync(UserProfile.Create(
                    Guid.NewGuid(),
                    TenantKeys.Single,
                    user.UserKey,
                    ProfileKey.Default,
                    factory.Clock.UtcNow,
                    displayName: $"{prefix}-{name}"), TestContext.Current.CancellationToken);
        }

        using var scope = factory.Services.CreateScope();

        var service = scope.ServiceProvider
            .GetRequiredService<IUserApplicationService>();

        var actor = UserKey.New();

        var context = new AccessContext(
            actorUserKey: actor,
            actorTenant: TenantKeys.Single,
            isAuthenticated: true,
            isSystemActor: false,
            actorChainId: null,
            actorRoles: Array.Empty<AccessActorRole>(),
            resource: "users",
            targetUserKey: actor,
            resourceTenant: TenantKeys.Single,
            action: "test",
            applicationProfile: UAuthApplicationProfile.NotSpecified,
            attributes: EmptyAttributes.Instance);

        // DefaultPageSize = 2
        var firstPage = await service.QueryUsersAsync(
            context,
            new UserQuery
            {
                PageNumber = 1,
                PageSize = 0,
                Search = prefix,
                SortBy = nameof(UserSummary.DisplayName)
            }, TestContext.Current.CancellationToken);

        firstPage.TotalCount.Should().Be(5);
        firstPage.PageNumber.Should().Be(1);
        firstPage.PageSize.Should().Be(2);
        firstPage.Items.Should().HaveCount(2);

        firstPage.Items
            .Select(x => x.DisplayName)
            .Should()
            .Equal($"{prefix}-Alice", $"{prefix}-Bob");

        // Requested 100 -> MaxPageSize = 3
        var secondPage = await service.QueryUsersAsync(
            context,
            new UserQuery
            {
                PageNumber = 2,
                PageSize = 100,
                Search = prefix,
                SortBy = nameof(UserSummary.DisplayName)
            }, TestContext.Current.CancellationToken);

        secondPage.TotalCount.Should().Be(5);
        secondPage.PageNumber.Should().Be(2);
        secondPage.PageSize.Should().Be(3);
        secondPage.Items.Should().HaveCount(2);

        secondPage.Items
            .Select(x => x.DisplayName)
            .Should()
            .Equal($"{prefix}-Delta", $"{prefix}-Echo");
    }

    [Fact]
    public async Task AdminCreate_WhenAnonymous_ShouldReturnUnauthorized()
    {
        _factory.Clock.Reset();

        using var client = CreateClient();

        var response = await CsrfTestClient.PostJsonAsync(
            client,
            "/auth/admin/users/create",
            new CreateUserRequest
            {
                UserName = $"admin-create-{Guid.NewGuid():N}",
                Password = $"Test-{Guid.NewGuid():N}!",
                DisplayName = "Unauthorized Creation"
            });

        response.StatusCode.Should()
            .Be(HttpStatusCode.Unauthorized);
    }


    // -------------------------------------------------------
    // Helpers
    // -------------------------------------------------------

    private HttpClient CreateClient(AuthServerFactory? factory = null)
        => (factory ?? _factory).CreateManualCookieClient(
            deviceId: $"user-lifecycle-{Guid.NewGuid():N}",
            origin: AuthServerFactory.SampleClientOrigin);

    private async Task<UserCreateResult> CreateUserAsync(
        HttpClient client,
        string username,
        string? secret = null,
        string? displayName = null,
        string? email = null,
        bool emailVerified = false)
    {
        var response =
            await CreateUserResponseAsync(
                client,
                username,
                secret,
                displayName,
                email,
                emailVerified);

        response.StatusCode.Should()
            .Be(HttpStatusCode.OK);

        var result =
            await response.Content
                .ReadFromJsonAsync<UserCreateResult>();

        result.Should().NotBeNull();
        result!.IsSuccess.Should().BeTrue();

        return result;
    }

    private static Task<HttpResponseMessage>
        CreateUserResponseAsync(
            HttpClient client,
            string username,
            string? secret = null,
            string? displayName = null,
            string? email = null,
            bool emailVerified = false)
    {
        secret ??=
            $"Test-{Guid.NewGuid():N}!";

        return client.PostAsJsonAsync(
            "/auth/users/create",
            new CreateUserRequest
            {
                UserName = username,
                Email = email,
                EmailVerified = emailVerified,
                DisplayName = displayName ?? username,
                Password = secret
            });
    }


    private static UserKey GetUserKey(UserCreateResult result)
    {
        result.UserKey.Should().NotBeNullOrWhiteSpace();

        return UserKey.FromString(result.UserKey!);
    }
}
