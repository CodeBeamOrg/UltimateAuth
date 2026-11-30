using CodeBeam.UltimateAuth.Core.Domain;
using Microsoft.AspNetCore.Http;

namespace CodeBeam.UltimateAuth.Server.Auth;

public interface IApplicationProfileReader
{
    Task<UAuthApplicationProfile> ReadAsync(HttpContext context);
}
