using Microsoft.Extensions.FileProviders;

namespace CodeBeam.UltimateAuth.Docs.Wasm.Documentation;

internal static class DocumentationStorageExtensions
{
    public static WebApplication UseDocumentationStorage(this WebApplication app)
    {
        var storagePath =
            DocumentationStoragePathResolver.Resolve(app);

        if (!Directory.Exists(storagePath))
        {
            if (!app.Environment.IsDevelopment())
            {
                throw new DirectoryNotFoundException($"Documentation storage does not exist: {storagePath}");
            }

            Directory.CreateDirectory(storagePath);
        }

        var provider = new PhysicalFileProvider(storagePath);

        app.Lifetime.ApplicationStopped.Register(provider.Dispose);

        app.Logger.LogInformation("Using documentation storage: {Path}", storagePath);

        if (!File.Exists(Path.Combine(storagePath, "versions.json")))
        {
            app.Logger.LogWarning("Documentation manifest is missing. Run DocsBuilder to generate documentation.");
        }

        app.MapWhen(
            context => context.Request.Path.StartsWithSegments("/documentation"),
            branch =>
            {
                branch.Use(async (context, next) =>
                {
                    context.SetEndpoint(null);

                    await next(context);
                });

                branch.UseStaticFiles(new StaticFileOptions
                {
                    FileProvider = provider,
                    RequestPath = "/documentation",

                    OnPrepareResponse = context =>
                    {
                        context.Context.Response.Headers.CacheControl = "no-cache";

                        context.Context.Response.Headers["X-Content-Type-Options"] = "nosniff";
                    }
                });

                branch.Run(context =>
                {
                    context.Response.StatusCode = StatusCodes.Status404NotFound;
                    return Task.CompletedTask;
                });
            });

        return app;
    }
}
