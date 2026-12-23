using CodeBeam.UltimateAuth.Docs.Wasm.Client.Documentation;
using CodeBeam.UltimateAuth.Docs.Wasm.Client.Pages;
using CodeBeam.UltimateAuth.Docs.Wasm.Client.Articles;
using Microsoft.AspNetCore.Components.WebAssembly.Hosting;
using MudBlazor.Services;
using MudExtensions.Services;

var builder = WebAssemblyHostBuilder.CreateDefault(args);

builder.Services.AddMudServices();
builder.Services.AddMudExtensions();

builder.Services.AddScoped<DocsPageState>();
builder.Services.AddScoped<DocumentationContentProvider>();
builder.Services.AddScoped<IArticleSource, HttpArticleSource>();

builder.Services.AddScoped(sp =>
    new HttpClient
    {
        BaseAddress = new Uri(builder.HostEnvironment.BaseAddress)
    });

await builder.Build().RunAsync();
