using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Defaults;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Errors;
using CodeBeam.UltimateAuth.Core.Events;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.Core.Extensions;
using CodeBeam.UltimateAuth.Server.Infrastructure;
using CodeBeam.UltimateAuth.Server.Events;
using CodeBeam.UltimateAuth.Server.Options;
using CodeBeam.UltimateAuth.Server.Services;
using CodeBeam.UltimateAuth.Users.Contracts;
using Microsoft.Extensions.Options;

namespace CodeBeam.UltimateAuth.Users.Reference;

internal sealed class UserApplicationService : IUserApplicationService
{
    private readonly IAccessOrchestrator _accessOrchestrator;
    private readonly IUAuthAtomicExecutor _atomicExecutor;
    private readonly IUserLifecycleStoreFactory _lifecycleStoreFactory;
    private readonly IUserIdentifierStoreFactory _identifierStoreFactory;
    private readonly IUserProfileStoreFactory _profileStoreFactory;
    private readonly IUserCreateValidator _userCreateValidator;
    private readonly IUserIdentifierValidator _identifierValidator;
    private readonly IEnumerable<IUserLifecycleIntegration> _integrations;
    private readonly IIdentifierNormalizer _identifierNormalizer;
    private readonly IUserIdentifierAvailabilityService _identifierAvailabilityService;
    private readonly ISessionStoreFactory _sessionStoreFactory;
    private readonly IUserIdentifierVerifier _identifierVerifier;
    private readonly IUserSummaryQueryStoreFactory _queryStoreFactory;
    private readonly IUserRuntimeStateProvider _userRuntime;
    private readonly IRefreshTokenStoreFactory _refreshTokenStoreFactory;
    private readonly IAuthenticationSecurityStateStoreFactory _authenticationSecurityStateStoreFactory;
    private readonly UAuthServerOptions _options;
    private readonly IClock _clock;
    private readonly UAuthEventDispatcher _events;

    public UserApplicationService(
        IAccessOrchestrator accessOrchestrator,
        IUAuthAtomicExecutor atomicExecutor,
        IUserLifecycleStoreFactory lifecycleStoreFactory,
        IUserIdentifierStoreFactory identifierStoreFactory,
        IUserProfileStoreFactory profileStoreFactory,
        IUserCreateValidator userCreateValidator,
        IUserIdentifierValidator identifierValidator,
        IEnumerable<IUserLifecycleIntegration> integrations,
        IIdentifierNormalizer identifierNormalizer,
        IUserIdentifierAvailabilityService identifierAvailabilityService,
        ISessionStoreFactory sessionStoreFactory,
        IUserIdentifierVerifier ıdentifierVerifier,
        IUserSummaryQueryStoreFactory queryStoreFactory,
        IUserRuntimeStateProvider userRuntime,
        IRefreshTokenStoreFactory refreshTokenStoreFactory,
        IAuthenticationSecurityStateStoreFactory authenticationSecurityStateStoreFactory,
        IOptions<UAuthServerOptions> options,
        IClock clock,
        UAuthEventDispatcher events)
    {
        _accessOrchestrator = accessOrchestrator;
        _atomicExecutor = atomicExecutor;
        _lifecycleStoreFactory = lifecycleStoreFactory;
        _identifierStoreFactory = identifierStoreFactory;
        _profileStoreFactory = profileStoreFactory;
        _userCreateValidator = userCreateValidator;
        _identifierValidator = identifierValidator;
        _integrations = integrations;
        _identifierNormalizer = identifierNormalizer;
        _identifierAvailabilityService = identifierAvailabilityService;
        _sessionStoreFactory = sessionStoreFactory;
        _identifierVerifier = ıdentifierVerifier;
        _queryStoreFactory = queryStoreFactory;
        _userRuntime = userRuntime;
        _refreshTokenStoreFactory = refreshTokenStoreFactory;
        _authenticationSecurityStateStoreFactory = authenticationSecurityStateStoreFactory;
        _options = options.Value;
        _clock = clock;
        _events = events;
    }

    #region User Lifecycle

    public async Task<UserCreateResult> CreateUserAsync(AccessContext context, CreateUserRequest request, CancellationToken ct = default)
    {
        var observe = CanObserve<AccountCreatedContext>(context.ResourceTenant);
        var command = new AccessCommand<(UserCreateResult Result, UserKey? Subject)>(async innerCt =>
        {
            var validationResult = await _userCreateValidator.ValidateAsync(context, request, innerCt);
            if (validationResult.IsValid != true)
            {
                throw new UAuthValidationException(string.Join(", ", validationResult.Errors));
            }

            UserProfileSafetyValidation.EnsureValid(new UserProfileInfo
            {
                FirstName = request.FirstName,
                LastName = request.LastName,
                DisplayName = request.DisplayName ?? request.UserName ?? request.Email ?? request.Phone,
                BirthDate = request.BirthDate,
                Gender = request.Gender,
                Bio = request.Bio,
                Language = request.Language,
                TimeZone = request.TimeZone,
                Culture = request.Culture,
                Metadata = request.Metadata
            });

            EnsureCreateUserIdentifierLimits(request);

            return await _atomicExecutor.ExecuteAsync<(UserCreateResult Result, UserKey? Subject)>(
            async atomicCt =>
            {
                var now = _clock.UtcNow;

                var allowVerifiedContacts = context.IsSystemActor ||
                    (
                        context.IsAuthenticated && string.Equals(context.Action, UAuthActions.Users.CreateAdmin, StringComparison.Ordinal)
                    );

                var userKey = UserKey.New();

                var lifecycleStore = _lifecycleStoreFactory.Create(context.ResourceTenant);
                await lifecycleStore.AddAsync(UserLifecycle.Create(context.ResourceTenant, userKey, now), atomicCt);

                var profileStore = _profileStoreFactory.Create(context.ResourceTenant);
                await profileStore.AddAsync(
                    UserProfile.Create(
                        Guid.NewGuid(),
                        context.ResourceTenant,
                        userKey,
                        ProfileKey.Default,
                        now,
                        firstName: request.FirstName,
                        lastName: request.LastName,
                        displayName: request.DisplayName ?? request.UserName ?? request.Email ?? request.Phone,
                        birthDate: request.BirthDate,
                        gender: request.Gender,
                        bio: request.Bio,
                        language: request.Language,
                        timezone: request.TimeZone,
                        culture: request.Culture,
                        metadata: request.Metadata), atomicCt);

                var identifierStore = _identifierStoreFactory.Create(context.ResourceTenant);
                if (!string.IsNullOrWhiteSpace(request.UserName))
                {
                    await identifierStore.AddAsync(
                        UserIdentifier.Create(
                            Guid.NewGuid(),
                            context.ResourceTenant,
                            userKey,
                            UserIdentifierType.Username,
                            request.UserName,
                            _identifierNormalizer.Normalize(UserIdentifierType.Username, request.UserName).Normalized,
                            now,
                            true,
                            allowVerifiedContacts && request.UserNameVerified ? now : null), atomicCt);
                }

                if (!string.IsNullOrWhiteSpace(request.Email))
                {
                    await identifierStore.AddAsync(
                        UserIdentifier.Create(
                            Guid.NewGuid(),
                            context.ResourceTenant,
                            userKey,
                            UserIdentifierType.Email,
                            request.Email,
                            _identifierNormalizer.Normalize(UserIdentifierType.Email, request.Email).Normalized,
                            now,
                            true,
                            allowVerifiedContacts && request.EmailVerified ? now : null), atomicCt);
                }

                if (!string.IsNullOrWhiteSpace(request.Phone))
                {
                    await identifierStore.AddAsync(
                        UserIdentifier.Create(
                            Guid.NewGuid(),
                            context.ResourceTenant,
                            userKey,
                            UserIdentifierType.Phone,
                            request.Phone,
                            _identifierNormalizer.Normalize(UserIdentifierType.Phone, request.Phone).Normalized,
                            now,
                            true,
                            allowVerifiedContacts && request.PhoneVerified ? now : null), atomicCt);
                }

                foreach (var integration in _integrations)
                {
                    // Credential creation handle on here
                    await integration.OnUserCreatedAsync(context.ResourceTenant, userKey, request, context.ApplicationProfile, atomicCt);
                }

                return (UserCreateResult.Success(userKey), observe ? userKey : null);
            },
            innerCt);

            
        });

        var execution = await _accessOrchestrator.ExecuteAsync(context, command, ct);
        if (execution.Subject is UserKey subject && !string.IsNullOrWhiteSpace(subject.Value))
            await _events.DispatchAsync(new AccountCreatedContext(CreateEventMetadata(), context.ResourceTenant, subject));

        return execution.Result;
    }


    public async Task<UserStatusChangeResult> ChangeUserStatusAsync(AccessContext context, object request, CancellationToken ct = default)
    {
        var observeDisabled = CanObserve<AccountDisabledContext>(context.ResourceTenant);
        var observeEnabled = CanObserve<AccountEnabledContext>(context.ResourceTenant);
        var command = new AccessCommand<(UserStatusChangeResult Result, UserKey? Subject)>(async innerCt =>
        {
            await EnsureTargetAvailableAsync(context, innerCt);

            var newStatus = request switch
            {
                ChangeUserStatusSelfRequest r => UserStatusMapper.ToUserStatus(r.NewStatus),
                ChangeUserStatusAdminRequest r => UserStatusMapper.ToUserStatus(r.NewStatus),

                _ => throw new InvalidOperationException("invalid_request")
            };

            var targetUserKey = context.GetTargetUserKey();
            var userLifecycleKey = new UserLifecycleKey(context.ResourceTenant, targetUserKey);
            var lifecycleStore = _lifecycleStoreFactory.Create(context.ResourceTenant);

            var current = await lifecycleStore.GetAsync(userLifecycleKey, innerCt);

            if (current is null)
                throw new UAuthNotFoundException("user_not_found");

            if (context.IsSelfAction && !IsSelfTransitionAllowed(current.Status, newStatus))
            {
                throw new UAuthConflictException("self_transition_not_allowed");
            }

            if (!context.IsSelfAction && newStatus is UserStatus.SelfSuspended)
            {
                throw new UAuthConflictException("admin_cannot_set_self_status");
            }

            var previousStatus = current.Status;

            // NoChange: no persistence operation is required.
            if (previousStatus == newStatus)
                return (UserStatusChangeResult.NoChange(previousStatus), null);

            var now = _clock.UtcNow;

            var newEntity = current.ChangeStatus(now, newStatus);
            await lifecycleStore.SaveAsync(newEntity, current.Version, innerCt);

            var observe = (observeDisabled && newStatus is UserStatus.Disabled) ||
                (observeEnabled && previousStatus is UserStatus.Disabled && newStatus is UserStatus.Active);
            return (UserStatusChangeResult.Success(previousStatus, newStatus),
                observe && current.Tenant == context.ResourceTenant && current.UserKey == targetUserKey ? current.UserKey : null);
        });

        var execution = await _accessOrchestrator.ExecuteAsync(context, command, ct);
        if (execution.Subject is UserKey subject && !string.IsNullOrWhiteSpace(subject.Value))
        {
            if (execution.Result.CurrentStatus is UserStatus.Disabled)
                await _events.DispatchAsync(new AccountDisabledContext(CreateEventMetadata(), context.ResourceTenant, subject));
            else
                await _events.DispatchAsync(new AccountEnabledContext(CreateEventMetadata(), context.ResourceTenant, subject));
        }

        return execution.Result;
    }

    public async Task DeleteMeAsync(AccessContext context, CancellationToken ct = default)
    {
        await DeleteUserAsync(context, ct);
    }

    public async Task<UserDeleteResult> DeleteUserAsync(AccessContext context, CancellationToken ct = default)
    {
        var observe = CanObserve<AccountDeletedContext>(context.ResourceTenant);
        var command = new AccessCommand<(UserDeleteResult Result, UserKey? Subject)>(
            innerCt => _atomicExecutor.ExecuteAsync<(UserDeleteResult Result, UserKey? Subject)>(
                async atomicCt =>
                {
                    var tenant = context.ResourceTenant;
                    var userKey = context.GetTargetUserKey();
                    var now = _clock.UtcNow;

                    var lifecycleStore = _lifecycleStoreFactory.Create(tenant);
                    var lifecycleKey = new UserLifecycleKey(tenant, userKey);
                    var lifecycle = await lifecycleStore.GetAsync(lifecycleKey, atomicCt);

                    if (lifecycle is null)
                        throw new UAuthNotFoundException("user_not_found");

                    if (lifecycle.IsDeleted)
                        return (UserDeleteResult.AlreadyDeleted(), null);

                    await lifecycleStore.DeleteAsync(lifecycleKey, lifecycle.Version, now, atomicCt);

                    foreach (var integration in _integrations)
                        await integration.OnUserDeletedAsync(tenant, userKey, atomicCt);

                    var sessionStore = _sessionStoreFactory.Create(tenant);
                    await sessionStore.ExecuteAsync(
                        sessionCt => sessionStore.RevokeRootCascadeAsync(userKey, now, sessionCt),
                        atomicCt);

                    var refreshStore = _refreshTokenStoreFactory.Create(tenant);
                    await refreshStore.ExecuteAsync(
                        refreshCt => refreshStore.RevokeAllForUserAsync(userKey, now, refreshCt),
                        atomicCt);

                    return (UserDeleteResult.Success(),
                        observe && lifecycle.Tenant == tenant && lifecycle.UserKey == userKey ? lifecycle.UserKey : null);
                },
                innerCt));

        var execution = await _accessOrchestrator.ExecuteAsync(context, command, ct);
        if (execution.Subject is UserKey subject && !string.IsNullOrWhiteSpace(subject.Value))
            await _events.DispatchAsync(new AccountDeletedContext(CreateEventMetadata(), context.ResourceTenant, subject));

        return execution.Result;
    }

    public async Task RestoreUserAsync(AccessContext context, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        var observe = CanObserve<AccountRestoredContext>(context.ResourceTenant);
        var command = new AccessCommand<UserKey?>(
            innerCt => _atomicExecutor.ExecuteAsync<UserKey?>(
                async atomicCt =>
                {
                    var tenant = context.ResourceTenant;
                    var userKey = context.GetTargetUserKey();
                    var now = _clock.UtcNow;

                    var store = _lifecycleStoreFactory.Create(tenant);

                    var key = new UserLifecycleKey(tenant, userKey);
                    var lifecycle = await store.GetAsync(key, atomicCt);

                    if (lifecycle is null)
                        throw new UAuthNotFoundException("user_not_found");

                    SoftDeletePolicy.EnsureRestorable(lifecycle.DeletedAt);

                    await store.RestoreAsync(key, lifecycle.Version, now, atomicCt);

                    foreach (var integration in _integrations)
                    {
                        await integration.OnUserRestoredAsync(tenant, userKey, atomicCt);
                    }

                    return observe && lifecycle.Tenant == tenant && lifecycle.UserKey == userKey ? lifecycle.UserKey : null;
                },
                innerCt));

        var subject = await _accessOrchestrator.ExecuteAsync(context, command, ct);
        if (subject is UserKey owner && !string.IsNullOrWhiteSpace(owner.Value))
            await _events.DispatchAsync(new AccountRestoredContext(CreateEventMetadata(), context.ResourceTenant, owner));
    }

    public async Task PurgeUserAsync(AccessContext context, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        var observe = CanObserve<AccountPurgedContext>(context.ResourceTenant);
        var command = new AccessCommand<UserKey?>(
            innerCt => _atomicExecutor.ExecuteAsync<UserKey?>(
                async atomicCt =>
                {
                    var tenant = context.ResourceTenant;
                    var userKey = context.GetTargetUserKey();
                    var now = _clock.UtcNow;

                    var lifecycleStore = _lifecycleStoreFactory.Create(tenant);

                    var lifecycleKey = new UserLifecycleKey(tenant, userKey);

                    var lifecycle = await lifecycleStore.GetAsync(lifecycleKey, atomicCt);

                    if (lifecycle is null)
                        throw new UAuthNotFoundException("user_not_found");

                    var cutoff = SoftDeletePolicy.GetPurgeCutoff(lifecycle.DeletedAt, now, _options.SoftDelete.MinimumPurgeAge);

                    await PurgeAuthenticationDataAsync(tenant, userKey, atomicCt);

                    foreach (var integration in _integrations)
                    {
                        await integration.OnUserPurgingAsync(tenant, userKey, atomicCt);
                    }

                    var identifierStore = _identifierStoreFactory.Create(tenant);

                    await identifierStore.PurgeByUserAsync(userKey, atomicCt);

                    var profileStore = _profileStoreFactory.Create(tenant);

                    await profileStore.PurgeByUserAsync(userKey, atomicCt);

                    await lifecycleStore.PurgeAsync(lifecycleKey, lifecycle.Version, cutoff, atomicCt);

                    return observe && lifecycle.Tenant == tenant && lifecycle.UserKey == userKey ? lifecycle.UserKey : null;
                },
                UAuthAtomicRequirement.Serializable,
                innerCt));

        var subject = await _accessOrchestrator.ExecuteAsync(context, command, ct);
        if (subject is UserKey owner && !string.IsNullOrWhiteSpace(owner.Value))
            await _events.DispatchAsync(new AccountPurgedContext(CreateEventMetadata(), context.ResourceTenant, owner));
    }

    #endregion


    #region User Profile

    public async Task<UserView> GetMeAsync(AccessContext context, ProfileKey? profileKey = null, CancellationToken ct = default)
    {
        var command = new AccessCommand<UserView>(async innerCt =>
        {
            var effectiveProfileKey = profileKey ?? ProfileKey.Default;

            if (context.ActorUserKey is null)
                throw new UnauthorizedAccessException();

            if (!_options.UserProfile.EnableMultiProfile && effectiveProfileKey != ProfileKey.Default)
                throw new UAuthConflictException("multi_profile_disabled");

            return await BuildUserViewAsync(context.ResourceTenant, context.ActorUserKey.Value, effectiveProfileKey, innerCt);
        });

        return await _accessOrchestrator.ExecuteAsync(context, command, ct);
    }

    public async Task<UserView> GetUserProfileAsync(AccessContext context, ProfileKey? profileKey = null, CancellationToken ct = default)
    {
        var command = new AccessCommand<UserView>(async innerCt =>
        {
            var effectiveProfileKey = profileKey ?? ProfileKey.Default;

            if (!_options.UserProfile.EnableMultiProfile && effectiveProfileKey != ProfileKey.Default)
                throw new UAuthConflictException("multi_profile_disabled");

            var targetUserKey = context.GetTargetUserKey();
            return await BuildUserViewAsync(context.ResourceTenant, targetUserKey, effectiveProfileKey, innerCt);

        });

        return await _accessOrchestrator.ExecuteAsync(context, command, ct);
    }

    public async Task<PagedResult<UserProfileInfo>> GetProfilesByUserAsync(AccessContext context, UserProfileQuery query, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        var command = new AccessCommand<PagedResult<UserProfileInfo>>(
            async innerCt =>
            {
                var tenant = context.ResourceTenant;
                var userKey = context.GetTargetUserKey();

                var effectiveQuery = (query ?? new UserProfileQuery()) with
                {
                    UserKey = userKey
                };

                var lifecycleStore = _lifecycleStoreFactory.Create(tenant);
                var lifecycle = await lifecycleStore.GetAsync(new UserLifecycleKey(tenant, userKey), innerCt);

                if (lifecycle is null || lifecycle.IsDeleted)
                    throw new UAuthNotFoundException("user_not_found");

                var profileStore = _profileStoreFactory.Create(tenant);

                var result = await profileStore.QueryAsync(effectiveQuery, innerCt);

                var items = result.Items
                    .Select(profile => profile.ToDto())
                    .ToList()
                    .AsReadOnly();

                return new PagedResult<UserProfileInfo>(
                    items,
                    result.TotalCount,
                    result.PageNumber,
                    result.PageSize,
                    result.SortBy,
                    result.Descending);
            });

        return await _accessOrchestrator.ExecuteAsync(context, command, ct);
    }

    public async Task CreateProfileAsync(AccessContext context, CreateProfileRequest request, CancellationToken ct = default)
    {
        var command = new AccessCommand(async innerCt =>
        {
            await EnsureTargetAvailableAsync(context, innerCt);

            var tenant = context.ResourceTenant;
            var userKey = context.GetTargetUserKey();
            var now = _clock.UtcNow;

            var profileKey = request.ProfileKey;

            if (!_options.UserProfile.EnableMultiProfile)
                throw new UAuthConflictException("multi_profile_disabled");

            if (profileKey == ProfileKey.Default)
                throw new UAuthConflictException("default_profile_already_exists");

            var store = _profileStoreFactory.Create(tenant);

            var exists = await store.ExistsAsync(new UserProfileKey(tenant, userKey, profileKey), innerCt);

            if (exists)
                throw new UAuthConflictException("profile_already_exists");

            UserProfile profile;
            if (request.CloneFrom is ProfileKey cloneFromKey)
            {
                var source = await store.GetAsync(new UserProfileKey(tenant, userKey, cloneFromKey), innerCt);

                if (source == null)
                    throw new UAuthNotFoundException("source_profile_not_found");

                profile = source.CloneTo(Guid.NewGuid(), profileKey, now);
            }
            else
            {
                profile = UserProfile.Create(
                    Guid.NewGuid(),
                    tenant,
                    userKey,
                    profileKey,
                    now,
                    firstName: request.FirstName,
                    lastName: request.LastName,
                    displayName: request.DisplayName,
                    birthDate: request.BirthDate,
                    gender: request.Gender,
                    bio: request.Bio,
                    language: request.Language,
                    timezone: request.TimeZone,
                    culture: request.Culture,
                    metadata: request.Metadata);
            }

            UserProfileSafetyValidation.EnsureValid(profile.ToDto());
            await store.AddAsync(profile, innerCt);
        });

        await _accessOrchestrator.ExecuteAsync(context, command, ct);
    }

    public async Task UpdateUserProfileAsync(AccessContext context, UpdateProfileRequest request, CancellationToken ct = default)
    {
        var command = new AccessCommand(async innerCt =>
        {
            await EnsureTargetAvailableAsync(context, innerCt);

            var tenant = context.ResourceTenant;
            var userKey = context.GetTargetUserKey();
            var now = _clock.UtcNow;

            var profileKey = request.ProfileKey ?? ProfileKey.Default;
            var key = new UserProfileKey(tenant, userKey, profileKey);
            var profileStore = _profileStoreFactory.Create(tenant);
            var profile = await profileStore.GetAsync(key, innerCt);

            if (profile is null)
                throw new UAuthNotFoundException();

            if (!_options.UserProfile.EnableMultiProfile && profileKey != ProfileKey.Default)
                throw new UAuthConflictException("multi_profile_disabled");

            UserProfileSafetyValidation.EnsureValid(new UserProfileInfo
            {
                ProfileKey = profileKey,
                FirstName = request.FirstName,
                LastName = request.LastName,
                DisplayName = request.DisplayName,
                BirthDate = request.BirthDate,
                Gender = request.Gender,
                Bio = request.Bio,
                Language = request.Language,
                TimeZone = request.TimeZone,
                Culture = request.Culture,
                Metadata = request.Metadata
            });

            var expectedVersion = profile.Version;

            profile
                .UpdateName(request.FirstName, request.LastName, request.DisplayName, now)
                .UpdatePersonalInfo(request.BirthDate, request.Gender, request.Bio, now)
                .UpdateLocalization(request.Language, request.TimeZone, request.Culture, now)
                .UpdateMetadata(request.Metadata, now);

            await profileStore.SaveAsync(profile, expectedVersion, innerCt);
        });

        await _accessOrchestrator.ExecuteAsync(context, command, ct);
    }

    public async Task DeleteProfileAsync(AccessContext context, ProfileKey profileKey, CancellationToken ct = default)
    {
        var command = new AccessCommand(async innerCt =>
        {
            await EnsureTargetAvailableAsync(context, innerCt);

            var tenant = context.ResourceTenant;
            var userKey = context.GetTargetUserKey();
            var now = _clock.UtcNow;

            if (!_options.UserProfile.EnableMultiProfile)
                throw new UAuthConflictException("multi_profile_disabled");

            if (profileKey == ProfileKey.Default)
                throw new UAuthConflictException("cannot_delete_default_profile");

            var store = _profileStoreFactory.Create(tenant);

            var key = new UserProfileKey(tenant, userKey, profileKey);
            var profile = await store.GetAsync(key, innerCt);

            if (profile is null || profile.IsDeleted)
                throw new UAuthNotFoundException("user_profile_not_found");

            var profiles = await store.GetAllProfilesByUserAsync(userKey, innerCt);

            if (profiles.Count <= 1)
                throw new UAuthConflictException("cannot_delete_last_profile");

            await store.DeleteAsync(key, profile.Version, now, innerCt);
        });

        await _accessOrchestrator.ExecuteAsync(context, command, ct);
    }

    public async Task RestoreProfileAsync(AccessContext context, ProfileKey profileKey, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        var command = new AccessCommand(
            innerCt => _atomicExecutor.ExecuteAsync(
                async atomicCt =>
                {
                    await EnsureTargetAvailableAsync(context, atomicCt);

                    var tenant = context.ResourceTenant;
                    var userKey = context.GetTargetUserKey();
                    var now = _clock.UtcNow;

                    if (!_options.UserProfile.EnableMultiProfile)
                        throw new UAuthConflictException("multi_profile_disabled");

                    var key = new UserProfileKey(tenant, userKey, profileKey);

                    var store = _profileStoreFactory.Create(tenant);

                    var profile = await store.GetAsync(key, atomicCt);

                    if (profile is null)
                        throw new UAuthNotFoundException("profile_not_found");

                    SoftDeletePolicy.EnsureRestorable(profile.DeletedAt);

                    await store.RestoreAsync(key, profile.Version, now, atomicCt);
                },
                innerCt));

        await _accessOrchestrator.ExecuteAsync(context, command, ct);
    }

    public async Task PurgeProfileAsync(AccessContext context, ProfileKey profileKey, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        var command = new AccessCommand(
            innerCt => _atomicExecutor.ExecuteAsync(
                async atomicCt =>
                {
                    await EnsureTargetAvailableAsync(context, atomicCt);

                    var tenant = context.ResourceTenant;
                    var userKey = context.GetTargetUserKey();
                    var now = _clock.UtcNow;

                    if (profileKey == ProfileKey.Default)
                        throw new UAuthConflictException("default_profile_cannot_be_purged");

                    var key = new UserProfileKey(tenant, userKey, profileKey);

                    var store = _profileStoreFactory.Create(tenant);

                    var profile = await store.GetAsync(key, atomicCt);

                    if (profile is null)
                        throw new UAuthNotFoundException("profile_not_found");

                    var cutoff = SoftDeletePolicy.GetPurgeCutoff(profile.DeletedAt, now, _options.SoftDelete.MinimumPurgeAge);

                    await store.PurgeAsync(key, profile.Version, cutoff, atomicCt);
                },
                innerCt));

        await _accessOrchestrator.ExecuteAsync(context, command, ct);
    }

    #endregion


    #region Identifiers

    public async Task<PagedResult<UserIdentifierInfo>> GetIdentifiersByUserAsync(AccessContext context, UserIdentifierQuery query, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        var command = new AccessCommand<PagedResult<UserIdentifierInfo>>(async innerCt =>
        {
            await EnsureTargetAvailableAsync(context, innerCt);

            var targetUserKey = context.GetTargetUserKey();

            query ??= new UserIdentifierQuery();
            query = query with
            {
                UserKey = targetUserKey
            };
            var identifierStore = _identifierStoreFactory.Create(context.ResourceTenant);
            var result = await identifierStore.QueryAsync(query, innerCt);
            var dtoItems = result.Items.Select(UserIdentifierMapper.ToDto).ToList().AsReadOnly();

            return new PagedResult<UserIdentifierInfo>(
                dtoItems,
                result.TotalCount,
                result.PageNumber,
                result.PageSize,
                result.SortBy,
                result.Descending);
        });

        return await _accessOrchestrator.ExecuteAsync(context, command, ct);
    }

    public async Task<UserIdentifierInfo?> GetIdentifierAsync(AccessContext context, UserIdentifierType type, string value, CancellationToken ct = default)
    {
        var command = new AccessCommand<UserIdentifierInfo?>(async innerCt =>
        {
            var normalized = _identifierNormalizer.Normalize(type, value);
            if (!normalized.IsValid)
                return null;

            var identifierStore = _identifierStoreFactory.Create(context.ResourceTenant);
            var identifier = await identifierStore.GetAsync(type, normalized.Normalized, innerCt);
            return identifier is null ? null : UserIdentifierMapper.ToDto(identifier);
        });

        return await _accessOrchestrator.ExecuteAsync(context, command, ct);
    }

    public async Task<bool> UserIdentifierExistsAsync(AccessContext context, UserIdentifierType type, string value, IdentifierExistenceScope scope = IdentifierExistenceScope.TenantPrimaryOnly, CancellationToken ct = default)
    {
        var command = new AccessCommand<bool>(async innerCt =>
        {
            var normalized = _identifierNormalizer.Normalize(type, value);
            if (!normalized.IsValid)
                return false;

            UserKey? userKey = scope == IdentifierExistenceScope.WithinUser ? context.GetTargetUserKey() : null;

            var identifierStore = _identifierStoreFactory.Create(context.ResourceTenant);
            var result = await identifierStore.ExistsAsync(new IdentifierExistenceQuery(type, normalized.Normalized, scope, userKey), innerCt);
            return result.Exists;
        });

        return await _accessOrchestrator.ExecuteAsync(context, command, ct);
    }

    public async Task AddUserIdentifierAsync(AccessContext context, AddUserIdentifierRequest request, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        var command = new AccessCommand(
            innerCt => _atomicExecutor.ExecuteAsync(
                async atomicCt =>
                {
                    await EnsureTargetAvailableAsync(context, atomicCt);

                    var validationDto = new UserIdentifierInfo
                    {
                        Type = request.Type,
                        Value = request.Value
                    };

                    var validationResult = await _identifierValidator.ValidateAsync(context, validationDto, atomicCt);

                    if (!validationResult.IsValid)
                    {
                        throw new UAuthValidationException(string.Join(", ", validationResult.Errors));
                    }

                    EnsureOverrideAllowed(context);

                    var tenant = context.ResourceTenant;
                    var userKey = context.GetTargetUserKey();
                    var now = _clock.UtcNow;

                    var normalized = _identifierNormalizer.Normalize(request.Type, request.Value);

                    if (!normalized.IsValid)
                    {
                        throw new UAuthIdentifierValidationException(normalized.ErrorCode ?? "identifier_invalid");
                    }

                    var identifierStore = _identifierStoreFactory.Create(tenant);

                    var existing = await identifierStore.GetByUserAsync(userKey, atomicCt);

                    EnsureMultipleIdentifierAllowed(request.Type, existing);

                    EnsureIdentifierLimits(request.Type, existing);

                    var userScopeResult =
                        await identifierStore.ExistsAsync(
                            new IdentifierExistenceQuery(
                                request.Type,
                                normalized.Normalized,
                                IdentifierExistenceScope.WithinUser,
                                UserKey: userKey),
                            atomicCt);

                    if (userScopeResult.Exists)
                    {
                        throw new UAuthIdentifierConflictException("identifier_already_exists_for_user");
                    }

                    await EnsureIdentifierUniquenessAsync(
                        identifierStore,
                        request.Type,
                        normalized.Normalized,
                        userKey,
                        excludeIdentifierId: null,
                        atomicCt);

                    if (request.IsPrimary)
                    {
                        EnsureVerificationRequirements(request.Type, isVerified: false);
                    }

                    // Always insert as non-primary.
                    // Primary reassignment is handled atomically by the store.
                    var identifier = UserIdentifier.Create(
                        Guid.NewGuid(),
                        tenant,
                        userKey,
                        request.Type,
                        request.Value,
                        normalized.Normalized,
                        now,
                        false);

                    await identifierStore.AddAsync(identifier, atomicCt);

                    if (request.IsPrimary)
                    {
                        await identifierStore.SetPrimaryAsync(identifier.Id, identifier.Version, now, atomicCt);
                    }
                },
                UAuthAtomicRequirement.Serializable,
                innerCt));

        await _accessOrchestrator.ExecuteAsync(context, command, ct);
    }

    public async Task UpdateUserIdentifierAsync(AccessContext context, UpdateUserIdentifierRequest request, CancellationToken ct = default)
    {
        var command = new AccessCommand(async innerCt =>
        {
            EnsureOverrideAllowed(context);
            await EnsureTargetAvailableAsync(context, innerCt);

            var identifierStore = _identifierStoreFactory.Create(context.ResourceTenant);
            var identifier = await identifierStore.GetByIdAsync(request.Id, innerCt);

            if (identifier is null || identifier.IsDeleted || identifier.UserKey != context.GetTargetUserKey())
                throw new UAuthIdentifierNotFoundException("identifier_not_found");

            if (identifier.Type == UserIdentifierType.Username && !_options.Identifiers.Behavior.AllowUsernameChange)
            {
                throw new UAuthIdentifierValidationException("username_change_not_allowed");
            }

            var normalized = _identifierNormalizer.Normalize(identifier.Type, request.NewValue);
            if (!normalized.IsValid)
                throw new UAuthIdentifierValidationException(normalized.ErrorCode ?? "identifier_invalid");

            if (string.Equals(identifier.NormalizedValue, normalized.Normalized, StringComparison.Ordinal))
                throw new UAuthIdentifierValidationException("identifier_value_unchanged");

            var validationDto = identifier.ToDto();
            validationDto.Value = request.NewValue;
            validationDto.NormalizedValue = normalized.Normalized;

            var validationResult = await _identifierValidator.ValidateAsync(context, validationDto, innerCt);

            if (!validationResult.IsValid)
            {
                throw new UAuthValidationException(string.Join(", ", validationResult.Errors));
            }

            var withinUserResult = await identifierStore.ExistsAsync(
                new IdentifierExistenceQuery(
                    identifier.Type,
                    normalized.Normalized,
                    IdentifierExistenceScope.WithinUser,
                    UserKey: identifier.UserKey,
                    ExcludeIdentifierId: identifier.Id),
                innerCt);

            if (withinUserResult.Exists)
                throw new UAuthIdentifierConflictException("identifier_already_exists_for_user");

            await EnsureIdentifierUniquenessAsync(identifierStore, identifier.Type, normalized.Normalized, identifier.UserKey, excludeIdentifierId: identifier.Id, innerCt);

            var expectedVersion = identifier.Version;
            identifier.ChangeValue(request.NewValue, normalized.Normalized, _clock.UtcNow);

            await identifierStore.SaveAsync(identifier, expectedVersion, innerCt);
        });

        await _accessOrchestrator.ExecuteAsync(context, command, ct);
    }

    public async Task SetPrimaryUserIdentifierAsync(AccessContext context, SetPrimaryUserIdentifierRequest request, CancellationToken ct = default)
    {
        var command = new AccessCommand(async innerCt =>
        {
            EnsureOverrideAllowed(context);
            await EnsureTargetAvailableAsync(context, innerCt);

            await _atomicExecutor.ExecuteAsync(
                async atomicCt =>
                {
                    var store = _identifierStoreFactory.Create(context.ResourceTenant);
                    var identifier = await store.GetByIdAsync(request.Id, atomicCt);

                    if (identifier is null || identifier.IsDeleted || identifier.UserKey != context.GetTargetUserKey())
                        throw new UAuthIdentifierNotFoundException("identifier_not_found");

                    if (identifier.IsPrimary)
                        throw new UAuthIdentifierValidationException("identifier_already_primary");

                    EnsureVerificationRequirements(identifier.Type, identifier.IsVerified);

                    await store.SetPrimaryAsync(identifier.Id, identifier.Version, _clock.UtcNow, atomicCt);
                },
                innerCt);
        });

        await _accessOrchestrator.ExecuteAsync(context, command, ct);
    }

    public async Task UnsetPrimaryUserIdentifierAsync(AccessContext context, UnsetPrimaryUserIdentifierRequest request, CancellationToken ct = default)
    {
        var command = new AccessCommand(async innerCt =>
        {
            EnsureOverrideAllowed(context);
            await EnsureTargetAvailableAsync(context, innerCt);

            var identifierStore = _identifierStoreFactory.Create(context.ResourceTenant);
            var identifier = await identifierStore.GetByIdAsync(request.Id, innerCt);
            if (identifier is null || identifier.IsDeleted || identifier.UserKey != context.GetTargetUserKey())
                throw new UAuthIdentifierNotFoundException("identifier_not_found");

            if (!identifier.IsPrimary)
                throw new UAuthIdentifierValidationException("identifier_already_not_primary");

            var userIdentifiers = await identifierStore.GetByUserAsync(identifier.UserKey, innerCt);

            var activeLoginPrimaries = userIdentifiers
                .Where(i =>
                    !i.IsDeleted &&
                    i.IsPrimary &&
                    _options.LoginIdentifiers.AllowedTypes.Contains(i.Type))
                .ToList();

            if (activeLoginPrimaries.Count == 1 && activeLoginPrimaries[0].Id == identifier.Id)
            {
                throw new UAuthIdentifierConflictException("cannot_unset_last_login_identifier");
            }

            var expectedVersion = identifier.Version;
            identifier.UnsetPrimary(_clock.UtcNow);
            await identifierStore.SaveAsync(identifier, expectedVersion, innerCt);
        });

        await _accessOrchestrator.ExecuteAsync(context, command, ct);
    }

    public async Task VerifyUserIdentifierAsync(AccessContext context, VerifyUserIdentifierRequest request, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        var command = new AccessCommand(async innerCt =>
        {
            innerCt.ThrowIfCancellationRequested();

            EnsureOverrideAllowed(context);
            await EnsureTargetAvailableAsync(context, innerCt);

            var identifierStore = _identifierStoreFactory.Create(context.ResourceTenant);
            var identifier = await identifierStore.GetByIdAsync(request.Id, innerCt);
            if (identifier is null || identifier.IsDeleted || identifier.UserKey != context.GetTargetUserKey())
                throw new UAuthIdentifierNotFoundException("identifier_not_found");

            var expectedVersion = identifier.Version;

            if (context.IsSelfAction)
            {
                if (_identifierVerifier is NotConfiguredUserIdentifierVerifier)
                    throw NotConfiguredUserIdentifierVerifier.CreateException();

                if (string.IsNullOrWhiteSpace(request.Proof))
                    throw new UAuthIdentifierValidationException("identifier_verification_proof_required");

                var verified = await _identifierVerifier.VerifyAsync(
                    new UserIdentifierVerificationContext(
                        Tenant: context.ResourceTenant,
                        UserKey: identifier.UserKey,
                        IdentifierId: identifier.Id,
                        Type: identifier.Type,
                        Value: identifier.Value,
                        Proof: request.Proof),
                    innerCt);

                if (!verified)
                    throw new UAuthIdentifierValidationException("identifier_verification_failed");
            }

            // TODO: Provide a built-in identifier verification challenge flow:
            // issuance, hashed storage, expiry, attempt limits and notification.
            // Bind each challenge to tenant, user, identifier and current value.
            //
            // TODO: Coordinate single-use proof consumption with persistence.
            // A concurrent identifier change must not be marked verified
            // using proof issued for the previous value.

            identifier.MarkVerified(_clock.UtcNow);
            await identifierStore.SaveAsync(identifier, expectedVersion, innerCt);
        });

        await _accessOrchestrator.ExecuteAsync(context, command, ct);
    }

    public async Task DeleteUserIdentifierAsync(AccessContext context, DeleteUserIdentifierRequest request, CancellationToken ct = default)
    {
        var command = new AccessCommand(async innerCt =>
        {
            EnsureOverrideAllowed(context);
            await EnsureTargetAvailableAsync(context, innerCt);

            var identifierStore = _identifierStoreFactory.Create(context.ResourceTenant);
            var identifier = await identifierStore.GetByIdAsync(request.Id, innerCt);
            if (identifier is null || identifier.IsDeleted || identifier.UserKey != context.GetTargetUserKey())
                throw new UAuthIdentifierNotFoundException("identifier_not_found");

            var identifiers = await identifierStore.GetByUserAsync(identifier.UserKey, innerCt);
            var loginIdentifiers = identifiers.Where(i => !i.IsDeleted && IsLoginIdentifier(i.Type)).ToList();

            if (identifier.IsPrimary)
                throw new UAuthIdentifierValidationException("cannot_delete_primary_identifier");

            if (_options.Identifiers.Behavior.RequireUsernameIdentifier && identifier.Type == UserIdentifierType.Username)
            {
                var activeUsernames = identifiers
                    .Where(i => !i.IsDeleted && i.Type == UserIdentifierType.Username)
                    .ToList();

                if (activeUsernames.Count == 1)
                    throw new UAuthIdentifierConflictException("cannot_delete_last_username_identifier");
            }

            if (IsLoginIdentifier(identifier.Type) && loginIdentifiers.Count == 1)
                throw new UAuthIdentifierConflictException("cannot_delete_last_login_identifier");

            var expectedVersion = identifier.Version;

            await identifierStore.DeleteAsync(identifier.Id, identifier.Version, _clock.UtcNow, innerCt);
        });

        await _accessOrchestrator.ExecuteAsync(context, command, ct);
    }

    public async Task<UserIdentifierAvailabilityResult> CheckIdentifierAvailabilityAsync(AccessContext context, CheckUserIdentifierAvailabilityRequest request, CancellationToken ct = default)
    {
        var command = new AccessCommand<UserIdentifierAvailabilityResult>(innerCt => _identifierAvailabilityService.CheckAsync(context, request, innerCt));

        return await _accessOrchestrator.ExecuteAsync(context, command, ct);
    }

    public async Task RestoreUserIdentifierAsync(AccessContext context, Guid identifierId, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        var command = new AccessCommand(
            innerCt => _atomicExecutor.ExecuteAsync(
                async atomicCt =>
                {
                    EnsureOverrideAllowed(context);

                    await EnsureTargetAvailableAsync(context, atomicCt);

                    var tenant = context.ResourceTenant;
                    var userKey = context.GetTargetUserKey();
                    var now = _clock.UtcNow;

                    var store = _identifierStoreFactory.Create(tenant);

                    var identifier = await store.GetByIdAsync(identifierId, atomicCt);

                    if (identifier is null || identifier.UserKey != userKey)
                        throw new UAuthIdentifierNotFoundException("identifier_not_found");

                    SoftDeletePolicy.EnsureRestorable(identifier.DeletedAt);

                    var existing = await store.GetByUserAsync(userKey, atomicCt);

                    var activeIdentifiers = existing
                        .Where(i => !i.IsDeleted && i.Id != identifier.Id)
                        .ToArray();

                    EnsureMultipleIdentifierAllowed(identifier.Type, activeIdentifiers);
                    EnsureIdentifierLimits(identifier.Type, activeIdentifiers);

                    if (identifier.IsPrimary)
                    {
                        var hasConflictingPrimary = activeIdentifiers.Any(i => i.Type == identifier.Type && i.IsPrimary);

                        if (hasConflictingPrimary)
                            throw new UAuthIdentifierConflictException("identifier_primary_conflict");

                        EnsureVerificationRequirements(identifier.Type, identifier.IsVerified);
                    }

                    var withinUserResult = await store.ExistsAsync(
                        new IdentifierExistenceQuery(
                            identifier.Type,
                            identifier.NormalizedValue,
                            IdentifierExistenceScope.WithinUser,
                            UserKey: userKey,
                            ExcludeIdentifierId: identifier.Id),
                        atomicCt);

                    if (withinUserResult.Exists)
                        throw new UAuthIdentifierConflictException("identifier_already_exists_for_user");

                    await EnsureIdentifierUniquenessAsync(
                        store,
                        identifier.Type,
                        identifier.NormalizedValue,
                        userKey,
                        excludeIdentifierId: identifier.Id,
                        atomicCt);

                    await store.RestoreAsync(identifier.Id, identifier.Version, now, atomicCt);
                },
                UAuthAtomicRequirement.Serializable,
                innerCt));

        await _accessOrchestrator.ExecuteAsync(context, command, ct);
    }

    public async Task PurgeUserIdentifierAsync(AccessContext context, Guid identifierId, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        var command = new AccessCommand(
            innerCt => _atomicExecutor.ExecuteAsync(
                async atomicCt =>
                {
                    EnsureOverrideAllowed(context);

                    await EnsureTargetAvailableAsync(context, atomicCt);

                    var tenant = context.ResourceTenant;
                    var userKey = context.GetTargetUserKey();
                    var now = _clock.UtcNow;

                    var store = _identifierStoreFactory.Create(tenant);

                    var identifier = await store.GetByIdAsync(identifierId, atomicCt);

                    if (identifier is null || identifier.UserKey != userKey)
                        throw new UAuthIdentifierNotFoundException("identifier_not_found");

                    var cutoff = SoftDeletePolicy.GetPurgeCutoff(identifier.DeletedAt, now, _options.SoftDelete.MinimumPurgeAge);

                    await store.PurgeAsync(identifier.Id, identifier.Version, cutoff, atomicCt);
                },
                innerCt));

        await _accessOrchestrator.ExecuteAsync(context, command, ct);
    }

    #endregion


    public async Task<PagedResult<UserSummary>> QueryUsersAsync(AccessContext context, UserQuery query, CancellationToken ct = default)
    {
        var command = new AccessCommand<PagedResult<UserSummary>>(
            async innerCt =>
            {
                var normalized = (UserQuery)(query ?? new UserQuery()).Normalize(_options.Pagination);
                var store = _queryStoreFactory.Create(context.ResourceTenant);

                return await store.QueryAsync(normalized, innerCt);
            });

        return await _accessOrchestrator.ExecuteAsync(context, command, ct);
    }

    public async Task<IReadOnlyList<UserSummary>> GetUsersByKeysAsync(AccessContext context, IReadOnlyCollection<UserKey> userKeys, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(userKeys);

        const int maxBatchSize = 250;

        var keys = userKeys.Distinct().ToArray();

        if (keys.Length > maxBatchSize)
        {
            throw new UAuthValidationException("user_batch_size_exceeded");
        }

        var command = new AccessCommand<IReadOnlyList<UserSummary>>(
            async innerCt =>
            {
                if (keys.Length == 0)
                    return Array.Empty<UserSummary>();

                var store = _queryStoreFactory.Create(context.ResourceTenant);

                return await store.GetByKeysAsync(keys, innerCt);
            });

        return await _accessOrchestrator.ExecuteAsync(context, command, ct);
    }

    #region Helpers

    private async Task<UserView> BuildUserViewAsync(TenantKey tenant, UserKey userKey, ProfileKey? profileKey, CancellationToken ct)
    {
        var effectiveProfileKey = profileKey ?? ProfileKey.Default;

        var lifecycleStore = _lifecycleStoreFactory.Create(tenant);
        var identifierStore = _identifierStoreFactory.Create(tenant);
        var profileStore = _profileStoreFactory.Create(tenant);
        var lifecycle = await lifecycleStore.GetAsync(new UserLifecycleKey(tenant, userKey));
        var profile = await profileStore.GetAsync(new UserProfileKey(tenant, userKey, effectiveProfileKey), ct);

        if (lifecycle is null || lifecycle.IsDeleted)
            throw new UAuthNotFoundException("user_not_found");

        if (profile is null || profile.IsDeleted)
            throw new UAuthNotFoundException("user_profile_not_found");

        var identifiers = await identifierStore.GetByUserAsync(userKey, ct);

        var username = identifiers.FirstOrDefault(x => x.Type == UserIdentifierType.Username && x.IsPrimary);
        var primaryEmail = identifiers.FirstOrDefault(x => x.Type == UserIdentifierType.Email && x.IsPrimary);
        var primaryPhone = identifiers.FirstOrDefault(x => x.Type == UserIdentifierType.Phone && x.IsPrimary);

        var dto = UserProfileMapper.ToDto(profile);

        return dto with
        {
            UserName = username?.Value,
            PrimaryEmail = primaryEmail?.Value,
            PrimaryPhone = primaryPhone?.Value,
            EmailVerified = primaryEmail?.IsVerified ?? false,
            PhoneVerified = primaryPhone?.IsVerified ?? false,
            Status = lifecycle.Status
        };
    }

    private void EnsureMultipleIdentifierAllowed(UserIdentifierType type, IReadOnlyList<UserIdentifier> existing)
    {
        bool hasSameType = existing.Any(i => !i.IsDeleted && i.Type == type);

        if (!hasSameType)
            return;

        if (type == UserIdentifierType.Username && !_options.Identifiers.Behavior.AllowMultipleUsernames)
            throw new UAuthValidationException("multiple_usernames_not_allowed");

        if (type == UserIdentifierType.Email && !_options.Identifiers.Behavior.AllowMultipleEmail)
            throw new UAuthValidationException("multiple_emails_not_allowed");

        if (type == UserIdentifierType.Phone && !_options.Identifiers.Behavior.AllowMultiplePhone)
            throw new UAuthValidationException("multiple_phones_not_allowed");
    }

    private void EnsureIdentifierLimits(UserIdentifierType type, IReadOnlyList<UserIdentifier> existing)
    {
        var behavior = _options.Identifiers.Behavior;

        var activeIdentifiers = existing.Where(i => !i.IsDeleted).ToList();

        if (activeIdentifiers.Count >= behavior.MaxIdentifiersPerUser)
        {
            throw new UAuthIdentifierValidationException("identifier_total_limit_exceeded");
        }

        if (behavior.MaxIdentifiersPerType.TryGetValue(type, out var maxPerType))
        {
            var activeTypeCount = activeIdentifiers.Count(i => i.Type == type);

            if (activeTypeCount >= maxPerType)
            {
                throw new UAuthIdentifierValidationException("identifier_type_limit_exceeded");
            }
        }
    }

    private void EnsureVerificationRequirements(UserIdentifierType type, bool isVerified)
    {
        if (type == UserIdentifierType.Email && _options.Identifiers.Behavior.RequireEmailVerification && !isVerified)
        {
            throw new UAuthValidationException("email_verification_required");
        }

        if (type == UserIdentifierType.Phone && _options.Identifiers.Behavior.RequirePhoneVerification && !isVerified)
        {
            throw new UAuthValidationException("phone_verification_required");
        }
    }

    private void EnsureOverrideAllowed(AccessContext context)
    {
        if (context.IsSelfAction && !_options.Identifiers.Behavior.AllowUserOverride)
            throw new UAuthConflictException("user_override_not_allowed");

        if (!context.IsSelfAction && !_options.Identifiers.Behavior.AllowAdminOverride)
            throw new UAuthConflictException("admin_override_not_allowed");
    }

    private static bool IsSelfTransitionAllowed(UserStatus from, UserStatus to)
        => (from, to) switch
        {
            (UserStatus.Active, UserStatus.SelfSuspended) => true,
            (UserStatus.SelfSuspended, UserStatus.Active) => true,
            _ => false
        };

    private static bool IsLoginIdentifier(UserIdentifierType type)
        => type is
            UserIdentifierType.Username or
            UserIdentifierType.Email or
            UserIdentifierType.Phone;

    #endregion

    private bool CanObserve<TEvent>(TenantKey tenant) where TEvent : IAuthEventContext
        => (tenant.IsNormal || tenant.IsSingle) && _events.HasObservers<TEvent>();

    private AuthEventMetadata CreateEventMetadata() => new(Guid.NewGuid(), _clock.UtcNow);

    private Task<UserRuntimeRecord> EnsureTargetAvailableAsync(AccessContext context, CancellationToken ct)
    {
        return _userRuntime.EnsureAvailableAsync(context.ResourceTenant, context.GetTargetUserKey(), ct);
    }

    private async Task EnsureIdentifierUniquenessAsync(
        IUserIdentifierStore store,
        UserIdentifierType type,
        string normalizedValue,
        UserKey userKey,
        Guid? excludeIdentifierId,
        CancellationToken ct)
    {
        var scope = GetUniquenessScope(type);

        if (scope == UniquenessScope.None)
            return;

        var existenceScope = scope switch
        {
            UniquenessScope.WithinUser => IdentifierExistenceScope.WithinUser,

            UniquenessScope.Tenant => IdentifierExistenceScope.TenantAny,

            _ => throw new UAuthValidationException("unsupported_identifier_uniqueness_scope")
        };

        var result = await store.ExistsAsync(
            new IdentifierExistenceQuery(
                type,
                normalizedValue,
                existenceScope,
                UserKey: scope == UniquenessScope.WithinUser
                    ? userKey
                    : null,
                ExcludeIdentifierId: excludeIdentifierId),
            ct);

        if (result.Exists)
        {
            throw new UAuthIdentifierConflictException("identifier_already_exists");
        }
    }

    private void EnsureCreateUserIdentifierLimits(CreateUserRequest request)
    {
        var behavior = _options.Identifiers.Behavior;

        var types = new List<UserIdentifierType>(3);

        if (!string.IsNullOrWhiteSpace(request.UserName))
            types.Add(UserIdentifierType.Username);

        if (!string.IsNullOrWhiteSpace(request.Email))
            types.Add(UserIdentifierType.Email);

        if (!string.IsNullOrWhiteSpace(request.Phone))
            types.Add(UserIdentifierType.Phone);

        if (types.Count > behavior.MaxIdentifiersPerUser)
        {
            throw new UAuthIdentifierValidationException("identifier_total_limit_exceeded");
        }

        foreach (var group in types.GroupBy(type => type))
        {
            if (behavior.MaxIdentifiersPerType.TryGetValue(group.Key, out var maxPerType) && group.Count() > maxPerType)
            {
                throw new UAuthIdentifierValidationException("identifier_type_limit_exceeded");
            }
        }
    }

    private async Task PurgeAuthenticationDataAsync(TenantKey tenant, UserKey userKey, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();

        var refreshStore = _refreshTokenStoreFactory.Create(tenant);

        await refreshStore.ExecuteAsync(refreshCt => refreshStore.PurgeByUserAsync(userKey, refreshCt), ct);

        var sessionStore = _sessionStoreFactory.Create(tenant);

        await sessionStore.ExecuteAsync(sessionCt => sessionStore.PurgeByUserAsync(userKey, sessionCt), ct);

        var securityStateStore = _authenticationSecurityStateStoreFactory.Create(tenant);

        await securityStateStore.PurgeByUserAsync(userKey, ct);
    }

    // TODO(policy): Move identifier uniqueness decision/enforcement to the Policy layer.
    private UniquenessScope GetUniquenessScope(UserIdentifierType type)
    {
        var uniqueness = _options.Identifiers.Uniqueness;

        return type switch
        {
            UserIdentifierType.Username => uniqueness.Username,
            UserIdentifierType.Email => uniqueness.Email,
            UserIdentifierType.Phone => uniqueness.Phone,
            _ => uniqueness.Custom
        };
    }
}
