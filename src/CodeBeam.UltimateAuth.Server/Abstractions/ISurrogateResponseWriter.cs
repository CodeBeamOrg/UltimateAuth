using CodeBeam.UltimateAuth.Core.Contracts;
using CodeBeam.UltimateAuth.Core.Domain;
using Microsoft.AspNetCore.Http;

namespace CodeBeam.UltimateAuth.Server.Abstractions;

public interface ISurrogateResponseWriter
{
    void Write(HttpContext context, SurrogateKind kind, AuthSessionId sessionId);
    void Write(HttpContext context, SurrogateKind kind, AccessToken accessToken);
    void Write(HttpContext context, SurrogateKind kind, RefreshTokenInfo refreshToken);
}
