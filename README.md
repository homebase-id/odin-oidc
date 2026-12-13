# odin-oidc

An OpenID Connect broker for Homebase identities: any software that speaks OIDC can offer
"Sign in with Homebase". The issuer is [Ory Hydra](https://github.com/ory/hydra), unmodified;
the login-and-consent app in `src/Odin.Oidc.Login` is ours, and it proves who the user is with
the YouAuth flow against the user's own identity server. The OIDC subject is the identity's
domain. The identity must run odin-core v0.1.996 or later, the first with YouAuth's V2 routes; on
an older one the sign-in stops at a 404 on the identity. See `docs/flow.md` for the sequence and for what is stored where, and `docs/production.md` for running it.

## Running locally

Prerequisites: Docker with compose, the .NET 10 SDK 10.0.405 or later (`global.json`: a local run uses
its runtime, and 10.0.405's is the one with the current security fixes), and a sibling checkout of
[odin-core](https://github.com/homebase-id/odin-core) at `../odin-core` (the login app references
its `Odin.Core` and `Odin.Core.Cryptography` projects; `odin-core.ref` names the commit CI builds
against).

### 1. Hydra

```bash
cp docker/.env.example docker/.env      # then set HYDRA_SECRETS_SYSTEM to 32+ random characters
cd docker && docker compose up -d       # .env's COMPOSE_FILE adds compose.dev.yml: --dev, ports, debug
curl http://127.0.0.1:14444/.well-known/openid-configuration
```

Hydra's public port is 14444 and its admin port 14445 on the host (odin-core's dev host owns
4444); only the dev override publishes them. `docker/compose.yml` alone is the production shape:
no ports, hardened containers, a TLS proxy on the `oidc` network. See `docs/production.md`.
Register the demo relying party and run it:

```bash
scripts/create-test-client.sh > docker/demo-client.json     # prints client_id and client_secret
scripts/run-demo-rp.sh <client_id> <client_secret>          # http://127.0.0.1:5555
```

Opening http://127.0.0.1:5555 and clicking the authorize link makes Hydra send the browser to
`${LOGIN_APP_URL}/login?login_challenge=...`, which is where the login app takes over.

### 2. The login app

The identity must reach the app over https, and it compares the redirect host to the client id
without the port, so in development the app runs on 8443 under one of odin-core's dev certificates
(the identity host owns 443 on the same machine):

```bash
scripts/dev-cert.sh                                          # copies collab.dotyou.cloud's cert from ../odin-core
ASPNETCORE_ENVIRONMENT=Development dotnet run --project src/Odin.Oidc.Login
curl https://collab.dotyou.cloud:8443/.well-known/youauth-client.json
```

`appsettings.Development.json` sets `Broker:PublicOrigin` to `https://collab.dotyou.cloud:8443` and
Kestrel's endpoint to that port and certificate; `LOGIN_APP_URL` in `docker/.env` must match. With odin-core's dev identity host (v0.1.996 or later) and the
odin-js owner app running as its README describes, the whole flow runs locally: open
http://127.0.0.1:5555, click the authorize link, type `frodo.dotyou.cloud`, sign in and approve at
frodo, and the demo relying party shows an id_token whose `sub` is `frodo.dotyou.cloud`.

Until `oidc.dotyou.cloud` has a certificate on the dev certbot host, the owner's consent page names
the broker as collab, and collab itself cannot sign in through it.

### 3. A public relying party with PKCE

The way a browser or native app signs in: no client secret, PKCE required. `scripts/demo-rp.mjs`
is one in eighty lines with no dependencies (Node 18+):

```bash
scripts/create-public-client.sh > docker/demo-public-client.json   # prints the client id
node scripts/demo-rp.mjs <client_id>                              # http://127.0.0.1:5556
```

It prints the id_token's claims and the userinfo answer; `docs/flow.md` lists what they carry.
The consent page shows the relying party's domain large and its name small, and lists that; Allow
is remembered for a month on that browser, and "Keep me signed in" on the login page does the
same for the login, so the next relying party skips both. `prompt=login` from a relying party
still asks. A first-party relying party can skip the broker's consent page altogether: register
it with `--skip-consent`.

### 4. A relying party with no registration at all

A site's client id can be its own https URL, with a small JSON document there as its
registration (`docs/relying-parties.md`); the login app sits in front of Hydra's authorize
endpoint and registers such a client on first sight. To exercise it locally, the issuer must be
the app's origin, since the app relays Hydra's public API (`HYDRA_ISSUER=https://collab.dotyou.cloud:8443/`
in `docker/.env`, then `docker compose up -d`), and the demo relying party runs as ATProto's
`http://localhost` development client, which the development settings accept without a document:

```bash
HYDRA_ISSUER=https://collab.dotyou.cloud:8443/ node scripts/demo-rp.mjs --url-client
```

Open http://127.0.0.1:5556: no client id was created by hand, and Hydra's client list
(`curl http://127.0.0.1:14445/admin/clients`) shows the one the app registered.

The broker also carries its own relying party at `/try`: this app signing in through itself as a
URL client whose document is `/try/client.json`, PKCE, nothing registered. Open
https://collab.dotyou.cloud:8443/try (or `/try` on a deployed broker) and sign in; the page shows
the id_token's claims and userinfo's answer, which is what a site receives.

## Tests, image, CI

`dotnet build tests/Odin.Oidc.Login.Tests -c Release --warnaserror` and `dotnet test
tests/Odin.Oidc.Login.Tests -c Release --no-build`, as CI runs them (the test project rather than the
`.sln`, whose build would compile odin-core's two projects in Debug); the fakes are described
in `tests/Odin.Oidc.Login.Tests/BrokerApp.cs`. The `Dockerfile` header says how the image is built
against the pinned odin-core commit (`scripts/bump-odin-core.sh` moves the pin); `.github/workflows/ci.yml`
does the same on every push and proves the image runs unprivileged and read-only and that the
production compose publishes nothing. A `v*` tag publishes the image to GHCR
(`.github/workflows/publish.yml`), with the digest to pin in the job summary.
