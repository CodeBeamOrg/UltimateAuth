using CodeBeam.UltimateAuth.Core.Contracts;

namespace CodeBeam.UltimateAuth.Client;

/// <summary>Captures a scope's access credential and its authentication continuity markers.</summary>
/// <param name="Token">The captured access token, if one is stored.</param>
/// <param name="Generation">The revision of the scoped token state, including rotations.</param>
/// <param name="Epoch">The revision of the scoped authentication lifecycle, which remains stable through token rotation.</param>
public sealed record UAuthTokenSnapshot(
    AccessToken? Token,
    long Generation,
    long Epoch);
