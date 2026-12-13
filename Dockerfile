# The login app. Multi-arch, the shape of odin-core's Dockerfile-identity-host. odin-core is cloned
# at the commit in odin-core.ref, because the app references two of its projects (see
# Directory.Build.props). Build:
#   docker build --build-arg ODIN_CORE_SHA=$(cat odin-core.ref) -t odin-oidc-login .
# Plain `docker build` leaves TARGETARCH empty and publishes for the host; `docker buildx build
# --platform linux/arm64` sets it, and the build stage then runs emulated (publish.yml builds amd64 only).
FROM mcr.microsoft.com/dotnet/sdk:10.0@sha256:aff8e56307cc2389d1b07d60a2d9512402361d445be6e24630e1edf89ae50bcd AS build
ARG TARGETARCH
ARG ODIN_CORE_SHA
ARG ODIN_CORE_REPO=https://github.com/homebase-id/odin-core.git
RUN test -n "$ODIN_CORE_SHA" || (echo "ODIN_CORE_SHA build arg is required (cat odin-core.ref)" && exit 1)

WORKDIR /build
RUN git clone --filter=blob:none --no-checkout "$ODIN_CORE_REPO" odin-core \
 && git -C odin-core checkout --quiet "$ODIN_CORE_SHA"

COPY . odin-oidc
WORKDIR /build/odin-oidc
RUN dotnet publish src/Odin.Oidc.Login/Odin.Oidc.Login.csproj \
      --configuration Release --warnaserror ${TARGETARCH:+-a $TARGETARCH} -o /out

# This digest is the runtime's security patch level: NuGetAudit does not see framework packages on net10.0.
FROM mcr.microsoft.com/dotnet/aspnet:10.0@sha256:e4f02c02f087efd118ac2d279306df7ef2c686945dd9e42e53a5666564830cd7
WORKDIR /app
COPY --from=build /out .
# Behind a TLS-terminating proxy: plain http on the image's default port 8080, Kestrel's own
# certificate config unused. Runs as the image's unprivileged `app` user; /keys is the Data
# Protection key ring, the one thing written.
RUN mkdir /keys && chown app:app /keys
USER app
ENV Broker__KeyRingPath=/keys
VOLUME /keys
EXPOSE 8080
ENTRYPOINT ["dotnet", "Odin.Oidc.Login.dll"]
