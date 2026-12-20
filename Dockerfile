FROM --platform=$BUILDPLATFORM mcr.microsoft.com/dotnet/sdk:11.0.101@sha256:6a14ece77c00a311b43289dd63ba7ae5aec70242374648fb9c32e629a1434f7d AS builder

WORKDIR /src

COPY .editorconfig global.json Directory.Build.props Directory.Packages.props ./
COPY src/Neti.Abstractions/*.csproj src/Neti.Abstractions/packages.lock.json src/Neti.Abstractions/
COPY src/Neti.Web/*.csproj src/Neti.Web/packages.lock.json src/Neti.Web/
COPY src/Modules/Neti.Modules.Access/*.csproj src/Modules/Neti.Modules.Access/packages.lock.json src/Modules/Neti.Modules.Access/
COPY src/Modules/Neti.Modules.Access.Contracts/*.csproj src/Modules/Neti.Modules.Access.Contracts/packages.lock.json src/Modules/Neti.Modules.Access.Contracts/
COPY src/Modules/Neti.Modules.Approvals/*.csproj src/Modules/Neti.Modules.Approvals/packages.lock.json src/Modules/Neti.Modules.Approvals/
COPY src/Modules/Neti.Modules.Approvals.Contracts/*.csproj src/Modules/Neti.Modules.Approvals.Contracts/packages.lock.json src/Modules/Neti.Modules.Approvals.Contracts/
COPY src/Modules/Neti.Modules.Audit/*.csproj src/Modules/Neti.Modules.Audit/packages.lock.json src/Modules/Neti.Modules.Audit/
COPY src/Modules/Neti.Modules.Auth/*.csproj src/Modules/Neti.Modules.Auth/packages.lock.json src/Modules/Neti.Modules.Auth/
COPY src/Modules/Neti.Modules.Auth.Contracts/*.csproj src/Modules/Neti.Modules.Auth.Contracts/packages.lock.json src/Modules/Neti.Modules.Auth.Contracts/
COPY src/Modules/Neti.Modules.Connections/*.csproj src/Modules/Neti.Modules.Connections/packages.lock.json src/Modules/Neti.Modules.Connections/
COPY src/Modules/Neti.Modules.Connections.Contracts/*.csproj src/Modules/Neti.Modules.Connections.Contracts/packages.lock.json src/Modules/Neti.Modules.Connections.Contracts/
COPY src/Modules/Neti.Modules.PromptSecurity/*.csproj src/Modules/Neti.Modules.PromptSecurity/packages.lock.json src/Modules/Neti.Modules.PromptSecurity/
COPY src/Modules/Neti.Modules.PromptSecurity.Contracts/*.csproj src/Modules/Neti.Modules.PromptSecurity.Contracts/packages.lock.json src/Modules/Neti.Modules.PromptSecurity.Contracts/
COPY src/Modules/Neti.Modules.Gateway.Contracts/*.csproj src/Modules/Neti.Modules.Gateway.Contracts/packages.lock.json src/Modules/Neti.Modules.Gateway.Contracts/
COPY src/Modules/Neti.Modules.Gateway/*.csproj src/Modules/Neti.Modules.Gateway/packages.lock.json src/Modules/Neti.Modules.Gateway/
COPY src/Neti.Persistence/*.csproj src/Neti.Persistence/packages.lock.json src/Neti.Persistence/
COPY src/Modules/Neti.Modules.Admin/*.csproj src/Modules/Neti.Modules.Admin/packages.lock.json src/Modules/Neti.Modules.Admin/
COPY src/Modules/Neti.Modules.Audit.Contracts/*.csproj src/Modules/Neti.Modules.Audit.Contracts/packages.lock.json src/Modules/Neti.Modules.Audit.Contracts/
COPY src/Modules/Neti.Modules.Registry/*.csproj src/Modules/Neti.Modules.Registry/packages.lock.json src/Modules/Neti.Modules.Registry/
COPY src/Modules/Neti.Modules.Registry.Contracts/*.csproj src/Modules/Neti.Modules.Registry.Contracts/packages.lock.json src/Modules/Neti.Modules.Registry.Contracts/
COPY src/Neti.Host/*.csproj src/Neti.Host/packages.lock.json src/Neti.Host/
RUN dotnet restore src/Neti.Host/Neti.Host.csproj --locked-mode

COPY src/ src/

# The output has no runtime identifier, so one build serves every target platform.
ARG VERSION=0.0.0-dev
RUN v="$VERSION"; case "$v" in [0-9]*.[0-9]*.[0-9]*) ;; *) v=0.0.0-dev ;; esac; \
    dotnet publish src/Neti.Host/Neti.Host.csproj -c Release -o /app --no-restore -p:Version="$v"

FROM mcr.microsoft.com/dotnet/aspnet:11.0-alpine@sha256:2ed709f1f77e0d3fd033bbf28d8b183ad636e0fe7aae11eb6a58c78b5d5ea11c

RUN apk upgrade --no-cache && apk add --no-cache tzdata \
    && addgroup -g 1001 -S neti && adduser -S -u 1001 -G neti neti

WORKDIR /app
COPY --from=builder /app ./
COPY LICENSE NOTICE ./

USER neti
ENV LOG_FORMAT=json \
    ASPNETCORE_HTTP_PORTS=8080
EXPOSE 8080

ENTRYPOINT ["dotnet", "Neti.dll"]
