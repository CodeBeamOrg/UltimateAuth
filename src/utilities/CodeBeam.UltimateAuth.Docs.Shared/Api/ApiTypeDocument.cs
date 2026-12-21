namespace CodeBeam.UltimateAuth.Docs.Shared;

public sealed record ApiTypeDocument
{
    public required ApiTypeIndexItem Type { get; init; }

    public string? Remarks { get; init; }

    public IReadOnlyList<string> Examples { get; init; } = [];

    public IReadOnlyList<ApiSignature> Signatures
    {
        get;
        init;
    } = [];

    public IReadOnlyList<string> Inheritance
    {
        get;
        init;
    } = [];

    public IReadOnlyList<string> Implements
    {
        get;
        init;
    } = [];

    public IReadOnlyList<string> InheritedMembers
    {
        get;
        init;
    } = [];

    public IReadOnlyList<ApiParameterDocument> TypeParameters
    {
        get;
        init;
    } = [];

    public IReadOnlyList<ApiMemberDocument> Members
    {
        get;
        init;
    } = [];
}
