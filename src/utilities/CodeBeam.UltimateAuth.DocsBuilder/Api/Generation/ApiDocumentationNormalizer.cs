using CodeBeam.UltimateAuth.Docs.Shared;

namespace CodeBeam.UltimateAuth.DocsBuilder.Api;

internal sealed class ApiDocumentationNormalizer
{
    public IReadOnlyList<ApiTypeDocument> Normalize(IReadOnlyList<ApiTypeDocument> documents, string versionId)
    {
        var normalizer = new ApiHtmlNormalizer(
            documents.Select(x => x.Type),
            versionId);

        return documents.Select(document =>
        {
            var assembly = document.Type.AssemblyName;

            string? Html(string? value) =>
                normalizer.Normalize(value, assembly);

            IReadOnlyList<string> Examples(
                IReadOnlyList<string> values) =>
                values.Select(x => Html(x) ?? "").ToArray();

            ApiParameterDocument Parameter(
                ApiParameterDocument parameter) =>
                parameter with
                {
                    Description = Html(parameter.Description)
                };

            return document with
            {
                Type = document.Type with
                {
                    Summary = Html(document.Type.Summary)
                },

                Remarks = Html(document.Remarks),

                Examples = Examples(document.Examples),

                TypeParameters = document.TypeParameters
                    .Select(Parameter)
                    .ToArray(),

                Members = document.Members
                    .Select(member => member with
                    {
                        Summary = Html(member.Summary),

                        Remarks = Html(member.Remarks),

                        Examples = Examples(member.Examples),

                        Parameters = member.Parameters
                            .Select(Parameter)
                            .ToArray(),

                        TypeParameters = member.TypeParameters
                            .Select(Parameter)
                            .ToArray(),

                        Returns = member.Returns is null
                            ? null
                            : member.Returns with
                            {
                                Description = Html(
                                    member.Returns.Description)
                            }
                    })
                    .ToArray()
            };
        }).ToArray();
    }
}
