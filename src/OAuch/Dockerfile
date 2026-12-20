#
#  Dockerfile for OAuch. The same file builds for the local platform and for multiple CPU architectures.
#    => see https://devblogs.microsoft.com/dotnet/improving-multiplatform-container-support/
#
#  Build for the local platform:
#     docker build -t oauch-image .
#
#  Build for multiple platforms and push to a repository:
#     docker buildx build --pull --push -t <username>/oauch-image --platform linux/amd64,linux/arm64,linux/arm .
#
#  The build stage always runs on the build machine (no emulation). The published output is
#  platform-independent; only the runtime image below is selected per target platform.
#

FROM --platform=$BUILDPLATFORM mcr.microsoft.com/dotnet/sdk:11.0 AS build-env
WORKDIR /OAuch

# Copy everything
COPY . ./
# Restore as distinct layers
RUN dotnet restore
# Build and publish a release
RUN dotnet publish -c Release -o docker-build

# Build runtime image
FROM mcr.microsoft.com/dotnet/aspnet:11.0
WORKDIR /OAuch
COPY --from=build-env /OAuch/docker-build .
# SQLite needs a writable directory even without a mounted volume or a generated certificate.
RUN mkdir -p /db

# HTTPS by default. Set OAUCH_HTTP_ONLY=true at runtime to listen only on HTTP port 8080.
# OAuch configures Kestrel endpoints explicitly, so clear the base image's HTTP port setting.
ENV ASPNETCORE_HTTP_PORTS=""
EXPOSE 443 8080

# HTTPS certificate: by default OAuch generates a self-signed certificate (kept in /db, so it survives restarts).
# To use your own certificate, mount it and set one of these (standard Kestrel settings):
#   PFX: -e Kestrel__Certificates__Default__Path=/certs/cert.pfx -e Kestrel__Certificates__Default__Password=<password>
#   PEM: -e Kestrel__Certificates__Default__Path=/certs/cert.pem -e Kestrel__Certificates__Default__KeyPath=/certs/key.pem

# Start OAuch
ENV DOTNET_ENVIRONMENT=Docker
ENTRYPOINT ["dotnet", "OAuch.dll"]
