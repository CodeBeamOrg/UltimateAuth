using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Extensions;
using CodeBeam.UltimateAuth.Core.Infrastructure;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.Credentials.Contracts;
using CodeBeam.UltimateAuth.Credentials.Reference;
using CodeBeam.UltimateAuth.Users.Contracts;
using CodeBeam.UltimateAuth.Users.Reference;
using Microsoft.Extensions.DependencyInjection;

namespace CodeBeam.UltimateAuth.Tests.Infrastructure.Seeding;

public static class VerifiedPasswordUserSeed
{
    // The caller owns the service scope and chooses the tenant, identity, time and registered hasher.
    public static async Task AddAsync(IServiceProvider services, TenantKey tenant, UserKey userKey,
        string identifier, string secret, DateTimeOffset now, Func<string, string> normalizeUsername, CancellationToken ct)
    {
        var lifecycleFactory =
            services.GetRequiredService<IUserLifecycleStoreFactory>();

        var identifierFactory =
            services.GetRequiredService<IUserIdentifierStoreFactory>();

        var credentialFactory =
            services.GetRequiredService<IPasswordCredentialStoreFactory>();

        var hasher =
            services.GetRequiredService<IUAuthPasswordHasher>();

        var lifecycleStore = lifecycleFactory.Create(tenant);
        var identifierStore = identifierFactory.Create(tenant);
        var credentialStore = credentialFactory.Create(tenant);

        await lifecycleStore.AddAsync(
            UserLifecycle.Create(
                tenant,
                userKey,
                now),
            ct);

        var normalized = normalizeUsername(identifier);

        await identifierStore.AddAsync(
            UserIdentifier.Create(
                Guid.NewGuid(),
                tenant,
                userKey,
                UserIdentifierType.Username,
                identifier,
                normalized,
                now,
                isPrimary: true,
                verifiedAt: now),
            ct);

        await credentialStore.AddAsync(
            PasswordCredential.Create(
                Guid.NewGuid(),
                tenant,
                userKey,
                hasher.Hash(secret),
                CredentialSecurityState.Active(),
                new CredentialMetadata(),
                now),
            ct);
    }
}
