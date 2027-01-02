# BUILD
FROM mcr.microsoft.com/dotnet/sdk:11.0 AS build

WORKDIR /src

ENV CI=true

COPY . .

RUN dotnet restore \
    docs/website/CodeBeam.UltimateAuth.Docs.Wasm/CodeBeam.UltimateAuth.Docs.Wasm/CodeBeam.UltimateAuth.Docs.Wasm.csproj \
    -p:UltimateAuthBuildTargetFrameworks=net11.0

RUN dotnet publish \
    docs/website/CodeBeam.UltimateAuth.Docs.Wasm/CodeBeam.UltimateAuth.Docs.Wasm/CodeBeam.UltimateAuth.Docs.Wasm.csproj \
    -c Release \
    --no-restore \
    -p:UltimateAuthBuildTargetFrameworks=net11.0 \
    -o /app/publish

# RUNTIME
FROM mcr.microsoft.com/dotnet/aspnet:11.0

WORKDIR /app

COPY --from=build /app/publish .

USER $APP_UID

EXPOSE 8080

ENTRYPOINT ["dotnet", "CodeBeam.UltimateAuth.Docs.Wasm.dll"]
