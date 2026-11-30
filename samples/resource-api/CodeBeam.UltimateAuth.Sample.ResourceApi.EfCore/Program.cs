using CodeBeam.UltimateAuth.Server.Extensions;
using CodeBeam.UltimateAuth.Server.Infrastructure;
using CodeBeam.UltimateAuth.Server.Options;
using Microsoft.IdentityModel.Tokens;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddControllers();
builder.Services.AddOpenApi();

builder.Services.AddUltimateAuthResourceApi(o =>
{
    o.Auth.Jwt = new UAuthJwtValidationOptions
    {
        Issuer = "UAuth",
        Audience = "UAuthClient",
        ValidAlgorithms = [SecurityAlgorithms.HmacSha256]
    };

    o.Cryptography.JwtVerificationKeys.Add(
        new UAuthJwtVerificationKeyOptions
        {
            KeyId = UAuthCryptographyConstants.DefaultJwtKeyId,
            // Development only. Production must use secure key management.
            Key = UAuthCryptographyConstants.DevelopmentJwtSigningKey
        });

    o.Hub.BaseUrl = "https://localhost:6112";
    o.Cors.AllowedOrigins.Add("https://localhost:6132");
    o.Cors.PolicyName = "resourceApi";
});

var app = builder.Build();

if (app.Environment.IsDevelopment())
{
    app.MapOpenApi();
}

app.UseHttpsRedirection();

app.UseUltimateAuthResourceApiWithAspNetCore();

app.MapControllers();

app.Run();
