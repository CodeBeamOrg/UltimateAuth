namespace CodeBeam.UltimateAuth.Core.Events;

/// <summary>Describes the refresh-credential mitigation reported for a reuse observation.</summary>
/// <remarks>Command completion does not establish a new mutation or commit of an enclosing transaction.</remarks>
public enum RefreshTokenReplayMitigation
{
    /// <summary>No applicable refresh-credential target was available.</summary>
    NoTarget,

    /// <summary>The command targeting refresh credentials bound to a session lineage completed.</summary>
    SessionLineageCommandCompleted,

    /// <summary>The command targeting refresh credentials bound to a session completed.</summary>
    SessionCommandCompleted,

    /// <summary>The command targeting a refresh-token family completed.</summary>
    RefreshFamilyCommandCompleted
}
