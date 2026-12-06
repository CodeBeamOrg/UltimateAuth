using CodeBeam.UltimateAuth.Core.Abstractions;
using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using CodeBeam.UltimateAuth.Core.Errors;
using CodeBeam.UltimateAuth.Core.MultiTenancy;
using CodeBeam.UltimateAuth.Server.Options;
using System.Security;
using Microsoft.Extensions.Options;
using CodeBeam.UltimateAuth.Server.Domain;

namespace CodeBeam.UltimateAuth.Server.Infrastructure;

public sealed class UAuthSessionIssuer : ISessionIssuer
{
    private readonly ISessionStoreFactory _storeFactory;
    private readonly IOpaqueTokenGenerator _opaqueGenerator;
    private readonly UAuthDeviceLimitOptions _deviceLimits;
    private readonly IUserRuntimeStateProvider _users;
    private readonly IUAuthAtomicExecutor _atomicExecutor;

    public UAuthSessionIssuer(
        ISessionStoreFactory storeFactory,
        IOpaqueTokenGenerator opaqueGenerator,
        IOptions<UAuthServerOptions> options,
        IUserRuntimeStateProvider users,
        IUAuthAtomicExecutor atomicExecutor)
    {
        _storeFactory = storeFactory;
        _opaqueGenerator = opaqueGenerator;
        _deviceLimits = options.Value.DeviceLimits.Clone();
        _users = users;
        _atomicExecutor = atomicExecutor;
    }

    public async Task<IssuedSession> IssueSessionAsync(SessionIssuanceContext context, CancellationToken ct = default)
    {
        // Defensive guard — enforcement belongs to Authority
        if (context.Mode == UAuthMode.PureJwt)
            throw new InvalidOperationException("Session issuance is not allowed in PureJwt mode.");

        var sessionOptions = context.SessionOptions;
        var now = context.Now;

        var purpose = context.Mode switch
        {
            UAuthMode.PureOpaque or UAuthMode.Hybrid
                => SessionIdPurpose.Opaque,

            UAuthMode.SemiHybrid
                => SessionIdPurpose.MetadataOnly,

            UAuthMode.PureJwt
                => throw new InvalidOperationException("PureJwt does not create sessions."),

            _ => throw new InvalidOperationException($"Unsupported auth mode: {context.Mode}")
        };

        var rawSessionId = purpose switch
        {
            SessionIdPurpose.Opaque => _opaqueGenerator.Generate(),
            SessionIdPurpose.MetadataOnly => _opaqueGenerator.Generate(),

            _ => throw new InvalidOperationException("Unsupported session credential purpose.")
        };

        if (!AuthSessionId.TryCreate(rawSessionId, out AuthSessionId sessionId))
        {
            throw new InvalidOperationException("Could not generate session identifier.");
        }

        var absoluteExpiresAt = sessionOptions.MaxLifetime is { } max
            ? now.Add(max)
            : (DateTimeOffset?)null;

        var sessionExpiresAt = now.Add(context.TokenOptions.SessionIdLifetime);

        if (absoluteExpiresAt is { } absolute && sessionExpiresAt > absolute)
            sessionExpiresAt = absolute;

        var kernel = _storeFactory.Create(context.Tenant);
        var enforceDeviceLimits = _deviceLimits.HasLimits;

        async Task<IssuedSession> IssueCoreAsync(CancellationToken innerCt)
        {
            var owner = await _users.GetAsync(context.Tenant, context.UserKey, innerCt);

            if (owner is not { Exists: true, IsDeleted: false, CanAuthenticate: true })
            {
                throw new UAuthConflictException("user_not_available_for_authentication");
            }

            var root = await kernel.GetActiveRootByUserAsync(context.UserKey, innerCt);

            if (root is null)
            {
                root = UAuthSessionRoot.Create(context.Tenant, context.UserKey, now, context.OwnerSecurityVersion);
                await kernel.CreateRootAsync(root, innerCt);
            }

            if (root.OwnerSecurityVersion != context.OwnerSecurityVersion)
            {
                throw new UAuthConflictException("session_root_owner_security_version_mismatch");
            }

            async Task<UAuthSessionChain> CreateNewChainAsync()
            {
                var chainDevice = context.Device;

                if (enforceDeviceLimits)
                {
                    if (context.Device.DeviceId is not DeviceId incomingId)
                        throw new UAuthValidationException("device_id_required");

                    var activeChains = await GetActiveDeviceChainsAsync(
                        kernel,
                        root.RootId,
                        context.UserKey,
                        now,
                        sessionOptions.IdleTimeout,
                        innerCt);

                    // Preserve the original classification when the device already has an active chain.
                    var existingDevice = activeChains
                        .Where(x => x.Device.DeviceId == incomingId)
                        .OrderBy(x => x.CreatedAt)
                        .ThenBy(x => x.ChainId.ToString(), StringComparer.Ordinal)
                        .FirstOrDefault();

                    if (existingDevice is not null)
                    {
                        chainDevice = DeviceContext.Create(
                            incomingId,
                            deviceType: existingDevice.Device.DeviceType,
                            platform: context.Device.Platform,
                            operatingSystem: context.Device.OperatingSystem,
                            browser: context.Device.Browser,
                            ipAddress: context.Device.IpAddress);
                    }

                    var chainsToRevoke = EvaluateDeviceLimits(_deviceLimits, activeChains, chainDevice);

                    foreach (var chainId in chainsToRevoke)
                    {
                        await kernel.RevokeChainCascadeAsync(chainId, now, innerCt);
                    }
                }

                var created = UAuthSessionChain.Create(
                    SessionChainId.New(),
                    root.RootId,
                    context.Tenant,
                    context.UserKey,
                    now,
                    absoluteExpiresAt,
                    chainDevice,
                    ClaimsSnapshot.Empty,
                    root.SecurityVersion);

                await kernel.CreateChainAsync(created, innerCt);
                return created;
            }

            bool reusedExistingChain = false;
            UAuthSessionChain chain;
            if (context.ChainId is not null)
            {
                var existing = await kernel.GetChainAsync(context.ChainId.Value, innerCt);

                // TODO(v0.x): Re-evaluate explicit ChainId semantics.
                // When the caller explicitly supplies a ChainId but that chain cannot be found,
                // the current behavior silently creates a new chain with a different ChainId.
                // Once SemiHybrid/PureJwt and the complete chain lifecycle semantics are finalized,
                // decide whether this should instead fail closed (e.g. chain-not-found/validation failure).
                // Do not change without reviewing login, refresh, reauthentication and device-chain flows.
                chain = existing ?? await CreateNewChainAsync();
                reusedExistingChain = existing is not null;

                //chain = await kernel.GetChainAsync(context.ChainId.Value)
                //    ?? throw new UAuthNotFoundException("Chain not found.");

                if (chain.GetState(now, sessionOptions.IdleTimeout) != SessionState.Active)
                    throw new UAuthValidationException("Chain is not active.");

                if (chain.UserKey != context.UserKey || chain.Tenant != context.Tenant)
                    throw new UAuthValidationException("Invalid chain ownership.");

                if (chain.RootId != root.RootId)
                    throw new UAuthValidationException("Chain does not belong to the active session root.");

                // A supplied chain must not be reused with a different device identity.
                if (enforceDeviceLimits &&
                    (chain.Device.DeviceId is not DeviceId chainDeviceId ||
                     context.Device.DeviceId is not DeviceId incomingDeviceId ||
                     chainDeviceId != incomingDeviceId))
                {
                    throw new UAuthValidationException("device_id_mismatch");
                }
            }
            else
            {
                chain = await CreateNewChainAsync();
            }

            if (enforceDeviceLimits && reusedExistingChain)
            {
                var activeChains = await GetActiveDeviceChainsAsync(
                    kernel,
                    root.RootId,
                    context.UserKey,
                    now,
                    sessionOptions.IdleTimeout,
                    innerCt);

                // The existing chain may be passive after logout.
                // Reusing its ChainId must not bypass device admission.
                var chainsToRevoke = EvaluateDeviceLimits(_deviceLimits, activeChains, chain.Device);

                foreach (var chainId in chainsToRevoke)
                {
                    await kernel.RevokeChainCascadeAsync(chainId, now, innerCt);
                }
            }

            var sessions = await kernel.GetSessionsByChainAsync(chain.ChainId, innerCt);
            if (sessions.Count >= sessionOptions.MaxSessionsPerChain)
            {
                var toDelete = sessions
                    .Where(x => x.SessionId != chain.ActiveSessionId)
                    .OrderBy(x => x.CreatedAt)
                    .Take(sessions.Count - sessionOptions.MaxSessionsPerChain + 1)
                    .ToList();

                foreach (var old in toDelete)
                    await kernel.RemoveSessionAsync(old.SessionId, innerCt);
            }

            var sessionDevice = context.Device;

            if (enforceDeviceLimits && context.Device.DeviceId is DeviceId sessionDeviceId)
            {
                sessionDevice = DeviceContext.Create(
                    sessionDeviceId,
                    deviceType: chain.Device.DeviceType,
                    platform: context.Device.Platform,
                    operatingSystem: context.Device.OperatingSystem,
                    browser: context.Device.Browser,
                    ipAddress: context.Device.IpAddress);
            }

            var effectiveExpiresAt = sessionExpiresAt;

            if (chain.AbsoluteExpiresAt is { } chainAbsolute && effectiveExpiresAt > chainAbsolute)
            {
                effectiveExpiresAt = chainAbsolute;
            }

            var session = UAuthSession.Create(
                sessionId: sessionId,
                tenant: context.Tenant,
                userKey: context.UserKey,
                chainId: chain.ChainId,
                now: now,
                expiresAt: effectiveExpiresAt,
                securityVersion: root.SecurityVersion,
                device: sessionDevice,
                claims: context.Claims,
                metadata: context.Metadata,
                credentialPurpose: purpose);

            await kernel.CreateSessionAsync(session, innerCt);
            var updatedChain = chain.AttachSession(session.SessionId, now);
            await kernel.SaveChainAsync(updatedChain, chain.Version, innerCt);

            return new IssuedSession
            {
                Session = session,
                OpaqueSessionId = purpose == SessionIdPurpose.Opaque ? rawSessionId : null
            };
        }

        var atomicRequirement = enforceDeviceLimits
            ? UAuthAtomicRequirement.Serializable
            : UAuthAtomicRequirement.Default;

        return await _atomicExecutor.ExecuteAsync<IssuedSession>(
            async atomicCt =>
            {
                var acquired = await _users.TryAcquireAuthenticationFenceAsync(context.Tenant, context.UserKey, context.OwnerSecurityVersion, atomicCt);

                if (!acquired)
                    throw new UAuthConflictException("authentication_security_state_changed");

                return enforceDeviceLimits
                    ? await kernel.ExecuteAdmissionAsync(IssueCoreAsync, atomicCt)
                    : await kernel.ExecuteAsync(IssueCoreAsync, atomicCt);
            },
            atomicRequirement,
            ct);
    }

    public async Task<IssuedSession> RotateSessionAsync(SessionRotationContext context, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();

        var kernel = _storeFactory.Create(context.Tenant);
        var now = context.Now;
        var sessionOptions = context.SessionOptions;

        var expectedPurpose = context.Mode switch
        {
            UAuthMode.PureOpaque or UAuthMode.Hybrid
                => SessionIdPurpose.Opaque,

            UAuthMode.SemiHybrid
                => SessionIdPurpose.MetadataOnly,

            _ => throw new InvalidOperationException("Session rotation is not supported in this mode.")
        };

        return await _atomicExecutor.ExecuteAsync<IssuedSession>(
            async atomicCt =>
            {
                var root = await kernel.GetActiveRootByUserAsync(context.UserKey, atomicCt);

                if (root is null || root.IsRevoked)
                    throw new SecurityException("Session root not found or revoked.");

                var acquired = await _users.TryAcquireAuthenticationFenceAsync(context.Tenant, context.UserKey, root.OwnerSecurityVersion, atomicCt);

                if (!acquired)
                    throw new SecurityException("session_owner_security_state_invalid");

                return await kernel.ExecuteAsync<IssuedSession>(
                    async innerCt =>
                    {
                        var currentRoot = await kernel.GetActiveRootByUserAsync(context.UserKey, innerCt);

                        if (currentRoot is null ||
                            currentRoot.IsRevoked ||
                            currentRoot.RootId != root.RootId ||
                            currentRoot.OwnerSecurityVersion != root.OwnerSecurityVersion)
                        {
                            throw new SecurityException("Session root changed during rotation.");
                        }

                        var oldSession = await kernel.GetSessionAsync(context.CurrentSessionId, innerCt)
                            ?? throw new SecurityException("Session not found.");

                        if (oldSession.IsRevoked || oldSession.ExpiresAt <= now)
                            throw new SecurityException("Session is not valid.");

                        if (oldSession.Tenant != context.Tenant || oldSession.UserKey != context.UserKey)
                            throw new SecurityException("Session does not belong to the current user/tenant.");

                        if (oldSession.SecurityVersionAtCreation != currentRoot.SecurityVersion)
                            throw new SecurityException("Security version mismatch.");

                        if (oldSession.CredentialPurpose != expectedPurpose)
                            throw new SecurityException("Session credential purpose does not match authentication mode.");

                        var chain = await kernel.GetChainAsync(oldSession.ChainId, innerCt)
                            ?? throw new SecurityException("Chain not found.");

                        if (chain.Tenant != context.Tenant || chain.UserKey != context.UserKey)
                            throw new SecurityException("Chain does not belong to the current user/tenant.");

                        if (chain.RootId != currentRoot.RootId)
                            throw new SecurityException("Chain does not belong to the active session root.");

                        if (chain.GetState(now, sessionOptions.IdleTimeout) != SessionState.Active)
                            throw new SecurityException("Session chain is not active.");

                        if (chain.ActiveSessionId != oldSession.SessionId)
                            throw new SecurityException("Session is not the active session of its chain.");

                        if (chain.SecurityVersionAtCreation != currentRoot.SecurityVersion)
                            throw new SecurityException("Chain security version mismatch.");

                        var expiresAt = now.Add(context.TokenOptions.SessionIdLifetime);

                        if (chain.AbsoluteExpiresAt is { } absolute && expiresAt > absolute)
                        {
                            expiresAt = absolute;
                        }

                        if (expiresAt <= now)
                            throw new SecurityException("Session lifetime has expired.");

                        var opaqueSessionId = _opaqueGenerator.Generate();

                        if (!AuthSessionId.TryCreate(opaqueSessionId ,out var newSessionId))
                            throw new InvalidOperationException("Could not generate session identifier.");

                        var newSessionUnbound = UAuthSession.Create(
                            sessionId: newSessionId,
                            tenant: context.Tenant,
                            userKey: context.UserKey,
                            chainId: SessionChainId.Unassigned,
                            now: now,
                            expiresAt: expiresAt,
                            securityVersion: currentRoot.SecurityVersion,
                            device: context.Device,
                            claims: context.Claims,
                            metadata: context.Metadata,
                            credentialPurpose: oldSession.CredentialPurpose);

                        var newSession = newSessionUnbound.WithChain(chain.ChainId);

                        await kernel.CreateSessionAsync(newSession, innerCt);

                        var chainExpected = chain.Version;

                        var updatedChain = chain.RotateSession(newSession.SessionId, now, context.Claims);

                        await kernel.SaveChainAsync(updatedChain, chainExpected ,innerCt);

                        var expected = oldSession.Version;
                        var revokedOld = oldSession.Revoke(now);

                        await kernel.SaveSessionAsync(revokedOld, expected, innerCt);

                        return new IssuedSession
                        {
                            Session = newSession,
                            OpaqueSessionId =newSession.IsOpaqueCredential ? opaqueSessionId : null
                        };
                    },
                    atomicCt);
            },
            ct);
    }

    public async Task<bool> RevokeSessionAsync(TenantKey tenant, AuthSessionId sessionId, DateTimeOffset at, CancellationToken ct = default)
    {
        var kernel = _storeFactory.Create(tenant);
        return await kernel.ExecuteAsync(_ => kernel.RevokeSessionAsync(sessionId, at), ct);
    }

    public async Task RevokeChainAsync(TenantKey tenant, SessionChainId chainId, DateTimeOffset at, CancellationToken ct = default)
    {
        var kernel = _storeFactory.Create(tenant);
        await kernel.ExecuteAsync(async _ =>
        {
            var chain = await kernel.GetChainAsync(chainId);
            if (chain is null)
                return;

            await kernel.RevokeChainCascadeAsync(chainId, at);
        }, ct);
    }

    public async Task RevokeAllChainsAsync(TenantKey tenant, UserKey userKey, SessionChainId? exceptChainId, DateTimeOffset at, CancellationToken ct = default)
    {
        var kernel = _storeFactory.Create(tenant);
        await kernel.ExecuteAsync(async _ =>
        {
            var chains = await kernel.GetChainsByUserAsync(userKey);

            foreach (var chain in chains)
            {
                if (exceptChainId.HasValue && chain.ChainId == exceptChainId.Value)
                    continue;

                await kernel.RevokeChainCascadeAsync(chain.ChainId, at);
            }
        }, ct);
    }

    public async Task RevokeRootAsync(TenantKey tenant, UserKey userKey, DateTimeOffset at, CancellationToken ct = default)
    {
        var kernel = _storeFactory.Create(tenant);

        await kernel.ExecuteAsync(
            _ => kernel.RevokeRootCascadeAsync(userKey, at),
            ct);
    }

    public async Task<SessionChainId?> GetChainIdBySessionAsync(TenantKey tenant, AuthSessionId sessionId, CancellationToken ct = default)
    {
        var kernel = _storeFactory.Create(tenant);
        return await kernel.ExecuteAsync(innerCt => kernel.GetChainIdBySessionAsync(sessionId, innerCt), ct);
    }

    public async Task<bool> LogoutChainAsync(TenantKey tenant, SessionChainId chainId, DateTimeOffset at, CancellationToken ct = default)
    {
        var kernel = _storeFactory.Create(tenant);

        return await kernel.ExecuteAsync(async innerCt =>
        {
            var chain = await kernel.GetChainAsync(chainId, innerCt);

            if (chain is null || chain.IsRevoked)
                return false;

            await kernel.LogoutChainAsync(chainId, at, innerCt);

            return true;
        }, ct);
    }

    private static IReadOnlyList<SessionChainId> EvaluateDeviceLimits(
        UAuthDeviceLimitOptions options,
        IReadOnlyList<UAuthSessionChain> activeChains,
        DeviceContext incomingDevice)
    {
        if (!options.HasLimits)
            return [];

        if (incomingDevice.DeviceId is not DeviceId incomingId)
            throw new UAuthValidationException("device_id_required");

        var devices = activeChains
            .Where(x => x.Device.DeviceId is not null)
            .GroupBy(x => x.Device.DeviceId!.Value)
            .Select(group => group
                .OrderBy(x => x.CreatedAt)
                .ThenBy(x => x.ChainId.ToString(), StringComparer.Ordinal)
                .ToArray())
            .OrderBy(group => group[0].CreatedAt)
            .ThenBy(group => group[0].ChainId.ToString(), StringComparer.Ordinal)
            .ToList();

        // A previously admitted device consumes only one slot.
        if (devices.Any(group => group[0].Device.DeviceId == incomingId))
            return [];

        static string Normalize(string? value) =>
            string.IsNullOrWhiteSpace(value)
                ? "web"
                : value.Trim().ToLowerInvariant();

        var incomingType = Normalize(incomingDevice.DeviceType);

        var typeLimit = options.TypeLimits
            .Where(x => string.Equals(
                x.Key,
                incomingType,
                StringComparison.OrdinalIgnoreCase))
            .Select(x => (int?)x.Value)
            .FirstOrDefault();

        bool GlobalExceeded() =>
            options.MaxDevices is int max &&
            devices.Count + 1 > max;

        bool TypeExceeded() =>
            typeLimit is int max &&
            devices.Count(group =>
                Normalize(group[0].Device.DeviceType) == incomingType) + 1 > max;

        if (!GlobalExceeded() && !TypeExceeded())
            return [];

        if (options.Behavior == DeviceLimitBehavior.RejectNewLogin)
            throw new UAuthConflictException("device_limit_exceeded");

        if (options.Behavior != DeviceLimitBehavior.RevokeOldest)
            throw new UAuthValidationException("invalid_device_limit_behavior");

        var chainsToRevoke = new List<SessionChainId>();

        while (GlobalExceeded() || TypeExceeded())
        {
            var victim = TypeExceeded()
                ? devices.FirstOrDefault(group =>
                    Normalize(group[0].Device.DeviceType) == incomingType)
                : devices.FirstOrDefault();

            if (victim is null)
                throw new UAuthConflictException("device_limit_exceeded");

            chainsToRevoke.AddRange(victim.Select(x => x.ChainId));
            devices.Remove(victim);
        }

        return chainsToRevoke;
    }

    private static async Task<IReadOnlyList<UAuthSessionChain>>
        GetActiveDeviceChainsAsync(
            ISessionStore store,
            SessionRootId rootId,
            UserKey userKey,
            DateTimeOffset now,
            TimeSpan? idleTimeout,
            CancellationToken ct)
    {
        var chains = await store.GetChainsByRootAsync(rootId, ct);
        var active = new List<UAuthSessionChain>();

        foreach (var chain in chains)
        {
            if (chain.UserKey != userKey ||
                chain.GetState(now, idleTimeout) != SessionState.Active ||
                chain.ActiveSessionId is not AuthSessionId sessionId)
            {
                continue;
            }

            var session = await store.GetSessionAsync(sessionId, ct);

            if (session is null ||
                session.ChainId != chain.ChainId ||
                session.UserKey != userKey ||
                session.GetState(now) != SessionState.Active ||
                session.SecurityVersionAtCreation !=
                    chain.SecurityVersionAtCreation)
            {
                continue;
            }

            active.Add(chain);
        }

        return active;
    }
}
