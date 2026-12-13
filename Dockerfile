# Passwordkept Server
# Original project by TECH.TEAM Informatica - Stocco Thomas
# SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)
#
# docker build -t passwordkept-server .   (from the root of the repository, submodules included)

FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src
COPY . .
RUN dotnet publish src/Vault.Server/Vault.Server.csproj -c Release -o /app --nologo \
    -p:DebugType=none -p:GenerateDocumentationFile=false

# Ubuntu 26.04: OpenSSL 3.5, which offers the post-quantum key exchange X25519MLKEM768 when the server speaks HTTPS itself.
FROM mcr.microsoft.com/dotnet/aspnet:10.0-resolute
# Kerberos library the PostgreSQL driver looks for at start (not used, but its absence fills the log).
RUN apt-get update && apt-get install -y --no-install-recommends libgssapi-krb5-2 && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=build /app .
COPY LICENSE LICENSE-ADDITIONAL-TERMS.md /app/
# Not root: the server only needs its data folder.
RUN mkdir -p /data && chown app:app /data
USER app
ENV ASPNETCORE_URLS=http://+:8080 PK_DATA=/data DOTNET_CLI_TELEMETRY_OPTOUT=1
EXPOSE 8080
VOLUME /data
HEALTHCHECK --interval=30s --timeout=5s CMD ["dotnet", "Vault.Server.dll", "--health"]
ENTRYPOINT ["dotnet", "Vault.Server.dll"]
