using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.EntityFrameworkCore;
using CodeBeam.UltimateAuth.Users.Contracts;
using CodeBeam.UltimateAuth.Users.Reference;
using Microsoft.EntityFrameworkCore;

namespace CodeBeam.UltimateAuth.Users.EntityFrameworkCore;

public static class UAuthUsersModelBuilder
{
    public static void Configure(ModelBuilder b)
    {
        ConfigureIdentifiers(b);
        ConfigureLifecycles(b);
        ConfigureProfiles(b);
    }

    private static void ConfigureIdentifiers(ModelBuilder b)
    {
        b.Entity<UserIdentifierProjection>(e =>
        {
            e.ToTable("UAuth_UserIdentifiers");

            e.HasKey(x => x.Id);

            e.Property(x => x.Version)
                .IsConcurrencyToken();

            e.Property(x => x.Tenant)
                .HasConversion(v => v.Value, v => TenantKey.FromInternal(v))
                .HasMaxLength(128)
                .IsRequired();

            e.Property(x => x.UserKey)
                .HasConversion(v => v.Value, v => UserKey.FromString(v))
                .HasMaxLength(128)
                .IsRequired();

            e.Property(x => x.Value)
                .HasMaxLength(256)
                .IsRequired();

            e.Property(x => x.NormalizedValue)
                .HasMaxLength(256)
                .IsRequired();

            e.Property(x => x.CreatedAt).HasUtcDateTimeOffsetConverter().IsRequired();
            e.Property(x => x.UpdatedAt).HasNullableUtcDateTimeOffsetConverter();
            e.Property(x => x.DeletedAt).HasNullableUtcDateTimeOffsetConverter();

            e.HasIndex(x => new { x.Tenant, x.Type, x.NormalizedValue }).IsUnique();
            e.HasIndex(x => new { x.Tenant, x.UserKey });
            e.HasIndex(x => new { x.Tenant, x.UserKey, x.IsPrimary });
            e.HasIndex(x => new { x.Tenant, x.NormalizedValue });
            e.HasIndex(x => new { x.Tenant, x.UserKey, x.Type, x.IsPrimary, x.DeletedAt, x.CreatedAt, x.Id });
            e.HasIndex(x => new { x.Tenant, x.UserKey, x.Type })
                .IsUnique()
                .HasDatabaseName("UX_UAuth_UserIdentifiers_ActivePrimary")
                .HasFilter("\"IsPrimary\" = TRUE AND \"DeletedAt\" IS NULL");
        });
    }

    private static void ConfigureLifecycles(ModelBuilder b)
    {
        b.Entity<UserLifecycleProjection>(e =>
        {
            e.ToTable("UAuth_UserLifecycles");

            e.HasKey(x => x.Id);

            e.Property(x => x.Version)
                .IsConcurrencyToken();

            e.Property(x => x.Tenant)
                .HasConversion(v => v.Value, v => TenantKey.FromInternal(v))
                .HasMaxLength(128)
                .IsRequired();

            e.Property(x => x.UserKey)
                .HasConversion(v => v.Value, v => UserKey.FromString(v))
                .HasMaxLength(128)
                .IsRequired();

            e.Property(x => x.CreatedAt).HasUtcDateTimeOffsetConverter().IsRequired();
            e.Property(x => x.UpdatedAt).HasNullableUtcDateTimeOffsetConverter();
            e.Property(x => x.DeletedAt).HasNullableUtcDateTimeOffsetConverter();

            e.Property(x => x.SecurityVersion)
                .IsRequired();

            e.HasIndex(x => new { x.Tenant, x.UserKey }).IsUnique();
            e.HasIndex(x => new { x.Tenant, x.DeletedAt, x.CreatedAt, x.Id });
            e.HasIndex(x => new { x.Tenant, x.Status, x.DeletedAt, x.CreatedAt, x.Id });
        });
    }

    private static void ConfigureProfiles(ModelBuilder b)
    {
        b.Entity<UserProfileProjection>(e =>
        {
            e.ToTable("UAuth_UserProfiles");

            e.HasKey(x => x.Id);

            e.Property(x => x.Version)
                .IsConcurrencyToken();

            e.Property(x => x.Tenant)
                .HasConversion(v => v.Value, v => TenantKey.FromInternal(v))
                .HasMaxLength(128)
                .IsRequired();

            e.Property(x => x.UserKey)
                .HasConversion(v => v.Value, v => UserKey.FromString(v))
                .HasMaxLength(128)
                .IsRequired();

            e.Property(x => x.ProfileKey)
                .HasConversion(v => v.Value, v => ProfileKey.Parse(v, null))
                .HasMaxLength(64)
                .IsRequired();

            e.Property(x => x.FirstName).HasMaxLength(UserProfileLimits.FirstName);
            e.Property(x => x.LastName).HasMaxLength(UserProfileLimits.LastName);
            e.Property(x => x.DisplayName).HasMaxLength(UserProfileLimits.DisplayName);
            e.Property(x => x.Gender).HasMaxLength(UserProfileLimits.Gender);
            e.Property(x => x.Bio).HasMaxLength(UserProfileLimits.Bio);
            e.Property(x => x.Language).HasMaxLength(UserProfileLimits.Language);
            e.Property(x => x.TimeZone).HasMaxLength(UserProfileLimits.TimeZone);
            e.Property(x => x.Culture).HasMaxLength(UserProfileLimits.Culture);

            e.Property(x => x.Metadata)
                .HasConversion(new NullableJsonValueConverter<Dictionary<string, string>>())
                .Metadata.SetValueComparer(JsonValueComparers.Create<Dictionary<string, string>>());

            e.Property(x => x.CreatedAt).HasUtcDateTimeOffsetConverter().IsRequired();
            e.Property(x => x.UpdatedAt).HasNullableUtcDateTimeOffsetConverter();
            e.Property(x => x.DeletedAt).HasNullableUtcDateTimeOffsetConverter();

            e.HasIndex(x => new { x.Tenant, x.UserKey, x.ProfileKey }).IsUnique();
        });
    }
}
