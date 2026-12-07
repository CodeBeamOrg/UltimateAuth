using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Errors;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.Core.Options;
using CodeBeam.UltimateAuth.Credentials.Contracts;
using CodeBeam.UltimateAuth.Credentials.Options;
using CodeBeam.UltimateAuth.Credentials.Policies;
using CodeBeam.UltimateAuth.Server.Abstractions;
using CodeBeam.UltimateAuth.Users;
using CodeBeam.UltimateAuth.Users.Contracts;

namespace CodeBeam.UltimateAuth.Credentials.Reference;

internal sealed class PasswordUserLifecycleIntegration : IUserLifecycleIntegration
{
    private readonly IPasswordCredentialStoreFactory _credentialStoreFactory;
    private readonly IUAuthPasswordHasher _passwordHasher;
    private readonly PasswordCredentialWriter _passwordWriter;
    private readonly IPasswordHistoryStoreFactory _historyStores;
    private readonly IPasswordPolicyContextProvider _passwordContextProvider;
    private readonly IEffectiveServerOptionsProvider _effectiveServerOptionsProvider;
    private readonly IClock _clock;

    public PasswordUserLifecycleIntegration(IPasswordCredentialStoreFactory credentialStoreFactory, IUAuthPasswordHasher passwordHasher, PasswordCredentialWriter passwordWriter, IPasswordHistoryStoreFactory historyStores, IPasswordPolicyContextProvider passwordContextProvider, IEffectiveServerOptionsProvider effectiveServerOptionsProvider, IClock clock)
    {
        _credentialStoreFactory = credentialStoreFactory;
        _passwordHasher = passwordHasher;
        _passwordWriter = passwordWriter;
        _historyStores = historyStores;
        _passwordContextProvider = passwordContextProvider;
        _effectiveServerOptionsProvider = effectiveServerOptionsProvider;
        _clock = clock;
    }

    public async Task OnUserCreatedAsync(TenantKey tenant, UserKey userKey, object request, UAuthApplicationProfile applicationProfile, CancellationToken ct)
    {
        if (request is not CreateUserRequest r)
            return;

        if (string.IsNullOrWhiteSpace(r.Password))
            return;

        var passwordContext = await _passwordContextProvider.CreateAsync(tenant, userKey, r.Password, ct);
        var effectiveServer = _effectiveServerOptionsProvider.GetEffective(tenant, applicationProfile);
        var passwordOptions = PasswordPolicyOptionsResolver.Resolve(effectiveServer.Options.Password);
        await _passwordWriter.CreateAsync(
            tenant,
            userKey,
            r.Password,
            passwordContext,
            passwordOptions,
            _clock.UtcNow,
            ct);
    }

    public Task OnUserDeletedAsync(TenantKey tenant, UserKey userKey, DeleteMode mode, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();

        if (mode != DeleteMode.Soft)
            throw new UAuthValidationException("hard_delete_not_supported");

        // Password credentials and password history survive reversible account deletion.
        return Task.CompletedTask;
    }

    public async Task OnUserPurgingAsync(TenantKey tenant, UserKey userKey, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        var historyStore = _historyStores.Create(tenant);
        var credentialStore = _credentialStoreFactory.Create(tenant);

        await historyStore.DeleteByUserAsync(userKey, ct);

        await credentialStore.PurgeByUserAsync(userKey, ct);
    }
}
