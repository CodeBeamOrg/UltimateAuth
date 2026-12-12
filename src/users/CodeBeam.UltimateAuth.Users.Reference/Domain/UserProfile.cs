using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Errors;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.Users.Contracts;

namespace CodeBeam.UltimateAuth.Users.Reference;

public sealed class UserProfile : ITenantEntity, IVersionedEntity, ISoftDeletable<UserProfile>, IEntitySnapshot<UserProfile>
{
    private UserProfile() { }

    public Guid Id { get; private set; }
    public TenantKey Tenant { get; private set; }

    public UserKey UserKey { get; init; } = default!;
    public ProfileKey ProfileKey { get; private set; } = ProfileKey.Default;

    public string? FirstName { get; private set; }
    public string? LastName { get; private set; }
    public string? DisplayName { get; private set; }

    public DateOnly? BirthDate { get; private set; }
    public string? Gender { get; private set; }
    public string? Bio { get; private set; }

    public string? Language { get; private set; }
    public string? TimeZone { get; private set; }
    public string? Culture { get; private set; }

    public IReadOnlyDictionary<string, string>? Metadata { get; private set; }

    public DateTimeOffset CreatedAt { get; init; }
    public DateTimeOffset? UpdatedAt { get; private set; }
    public DateTimeOffset? DeletedAt { get; private set; }

    public long Version { get; set; }

    public bool IsDeleted => DeletedAt != null;
    public string EffectiveDisplayName => DisplayName ?? $"{FirstName} {LastName}";

    public UserProfile Snapshot()
    {
        return new UserProfile
        {
            Id = Id,
            Tenant = Tenant,
            UserKey = UserKey,
            ProfileKey = ProfileKey,
            FirstName = FirstName,
            LastName = LastName,
            DisplayName = DisplayName,
            BirthDate = BirthDate,
            Gender = Gender,
            Bio = Bio,
            Language = Language,
            TimeZone = TimeZone,
            Culture = Culture,
            Metadata = Metadata is null
                ? null
                : new Dictionary<string, string>(Metadata),
            CreatedAt = CreatedAt,
            UpdatedAt = UpdatedAt,
            DeletedAt = DeletedAt,
            Version = Version
        };
    }

    public static UserProfile Create(
        Guid? id,
        TenantKey tenant,
        UserKey userKey,
        ProfileKey? profileKey,
        DateTimeOffset createdAt,
        string? firstName = null,
        string? lastName = null,
        string? displayName = null,
        DateOnly? birthDate = null,
        string? gender = null,
        string? bio = null,
        string? language = null,
        string? timezone = null,
        string? culture = null,
        IReadOnlyDictionary<string, string>? metadata = null)
    {
        return new UserProfile
        {
            Id = id ?? Guid.NewGuid(),
            Tenant = tenant,
            UserKey = userKey,
            ProfileKey = profileKey ?? ProfileKey.Default,
            FirstName = firstName,
            LastName = lastName,
            DisplayName = displayName,
            BirthDate = birthDate,
            Gender = gender,
            Bio = bio,
            Language = language,
            TimeZone = timezone,
            Culture = culture,
            Metadata = metadata is null
                ? null
                : new Dictionary<string, string>(metadata),
            CreatedAt = createdAt,
            UpdatedAt = null,
            DeletedAt = null,
            Version = 0
        };
    }

    public UserProfile UpdateName(
        string? firstName,
        string? lastName,
        string? displayName,
        DateTimeOffset now)
    {
        EnsureNotDeleted();

        if (FirstName == firstName &&
            LastName == lastName &&
            DisplayName == displayName)
            return this;

        FirstName = firstName;
        LastName = lastName;
        DisplayName = displayName;
        UpdatedAt = now;

        return this;
    }

    public UserProfile UpdatePersonalInfo(
        DateOnly? birthDate,
        string? gender,
        string? bio,
        DateTimeOffset now)
    {
        EnsureNotDeleted();

        if (BirthDate == birthDate &&
            Gender == gender &&
            Bio == bio)
            return this;

        BirthDate = birthDate;
        Gender = gender;
        Bio = bio;
        UpdatedAt = now;

        return this;
    }

    public UserProfile UpdateLocalization(
        string? language,
        string? timeZone,
        string? culture,
        DateTimeOffset now)
    {
        EnsureNotDeleted();

        if (Language == language &&
            TimeZone == timeZone &&
            Culture == culture)
            return this;

        Language = language;
        TimeZone = timeZone;
        Culture = culture;
        UpdatedAt = now;

        return this;
    }

    public UserProfile UpdateMetadata(IReadOnlyDictionary<string, string>? metadata, DateTimeOffset now)
    {
        EnsureNotDeleted();

        if (Metadata is null && metadata is null)
            return this;

        if (Metadata is not null &&
            metadata is not null &&
            Metadata.Count == metadata.Count &&
            Metadata.All(x => metadata.TryGetValue(x.Key, out var value) && value == x.Value))
        {
            return this;
        }

        Metadata = metadata is null
            ? null
            : new Dictionary<string, string>(metadata);

        UpdatedAt = now;

        return this;
    }

    public UserProfile MarkDeleted(DateTimeOffset now)
    {
        if (IsDeleted)
            return this;

        DeletedAt = now;
        UpdatedAt = now;

        return this;
    }

    public UserProfile Restore(DateTimeOffset now)
    {
        if (!IsDeleted)
            return this;

        DeletedAt = null;
        UpdatedAt = now;

        return this;
    }

    public static UserProfile FromProjection(
        Guid id,
        TenantKey tenant,
        UserKey userKey,
        ProfileKey profileKey,
        string? firstName,
        string? lastName,
        string? displayName,
        DateOnly? birthDate,
        string? gender,
        string? bio,
        string? language,
        string? timeZone,
        string? culture,
        IReadOnlyDictionary<string, string>? metadata,
        DateTimeOffset createdAt,
        DateTimeOffset? updatedAt,
        DateTimeOffset? deletedAt,
        long version)
    {
        return new UserProfile
        {
            Id = id,
            Tenant = tenant,
            UserKey = userKey,
            ProfileKey = profileKey,
            FirstName = firstName,
            LastName = lastName,
            DisplayName = displayName,
            BirthDate = birthDate,
            Gender = gender,
            Bio = bio,
            Language = language,
            TimeZone = timeZone,
            Culture = culture,
            Metadata = metadata,
            CreatedAt = createdAt,
            UpdatedAt = updatedAt,
            DeletedAt = deletedAt,
            Version = version
        };
    }

    public UserProfileInfo ToDto()
    {
        return new UserProfileInfo
        {
            Id = Id,
            ProfileKey = ProfileKey,

            FirstName = FirstName,
            LastName = LastName,
            DisplayName = DisplayName,

            BirthDate = BirthDate,
            Gender = Gender,
            Bio = Bio,

            Language = Language,
            TimeZone = TimeZone,
            Culture = Culture,

            Metadata = Metadata is null
                ? null
                : new Dictionary<string, string>(Metadata),

            CreatedAt = CreatedAt,
            UpdatedAt = UpdatedAt,
            DeletedAt = DeletedAt,
            Version = Version
        };
    }

    public UserProfile CloneTo(
        Guid? newId,
        ProfileKey newProfileKey,
        DateTimeOffset now,
        Action<UserProfile>? mutate = null)
    {
        if (IsDeleted)
            throw new InvalidOperationException("cannot_clone_deleted_profile");

        var clone = new UserProfile
        {
            Id = newId ?? Guid.NewGuid(),
            Tenant = Tenant,
            UserKey = UserKey,
            ProfileKey = newProfileKey,

            FirstName = FirstName,
            LastName = LastName,
            DisplayName = DisplayName,

            BirthDate = BirthDate,
            Gender = Gender,
            Bio = Bio,

            Language = Language,
            TimeZone = TimeZone,
            Culture = Culture,

            Metadata = Metadata is null
                ? null
                : new Dictionary<string, string>(Metadata),

            CreatedAt = now,
            UpdatedAt = null,
            DeletedAt = null,
            Version = 0
        };

        mutate?.Invoke(clone);

        return clone;
    }

    private void EnsureNotDeleted()
    {
        if (IsDeleted)
            throw new UAuthConflictException("profile_deleted");
    }
}
