# SecureTunnel

Self-hosted, identity-aware tunnels for managed service providers, an alternative to Cloudflare Tunnel, Pangolin and the NetBird reverse proxy. A connector inside a private network dials out to a public edge, and the edge publishes HTTP(S), WebSocket, TCP and UDP services through that tunnel. A control plane manages organizations, sites, resources and machine identities, and pushes config to edges and connectors.

Status: the proof of concept is done; the **MVP control plane** is in progress (see below).

```
Browser ──HTTPS──▶ EDGE (public)  ◀══ QUIC / TLS over TCP 443 ══  CONNECTOR (private network) ──▶ app:8080
                   TLS, routing,     connector dials out;          dials only allowlisted targets
                   stream dialer     one stream per connection
```

## What the PoC does

- **One binary**, `st`, with `edge`, `connector` and `pki` subcommands.
- **Tunnel transport:** QUIC first; if QUIC fails within `quic_timeout` (3 s by default), the connector falls back to TLS 1.3 over TCP with smux multiplexing on the same port as HTTPS. The edge tells connectors and browsers apart by ALPN (`st-tunnel/1`). A connector on TCP tries QUIC again after a minute, then at growing intervals up to half an hour, and moves over without cutting off anything that is open.
- **Clean restarts:** an edge or connector that is asked to stop takes nothing new and finishes the requests under way, for at most 5 seconds. It does not wait for WebSockets, TCP streams and live updates. A connector says that it stops, so with a second one at the site visitors do not notice. After an edge restart, connectors try every second to get back.
- **Post-quantum key exchange:** tunnels, and the traffic of connectors and edges with the control plane, use a hybrid of P-384 and ML-KEM-1024 (`SecP384r1MLKEM1024`, RFC 10024), with no fallback to anything weaker. Traffic recorded today therefore stays secret unless both are broken, also by a future quantum computer. Visitors, admins and apps get a post-quantum key exchange when their side supports it, except apps with `insecure_skip_verify`. Certificates and signatures are not post-quantum yet: those only matter once someone has such a computer.
- **Connector identity:** mutual TLS. The edge only accepts certificates from its connector CA, and reads the site and connector name from the certificate.
- **Connector allowlist:** a connector dials only the `host:port` targets listed in its own config, whatever the edge asks for.
- **HTTP proxying:** HTTP/1.1 and HTTP/2 to the edge, WebSockets and other upgrades, `X-Forwarded-*` headers, and the original `Host` passed to the app. `X-St-*` headers from clients are stripped. With `scheme: https`, TLS runs inside the tunnel all the way to the target. `insecure_skip_verify` accepts a self-signed certificate and the older encryption of older devices; `server_name` sets the TLS server name when a target asks for a particular one.
- **TCP routes:** a public port forwarded to a private `host:port` (SSH, RDP, databases).
- **UDP routes:** the same for UDP (VPNs, phone systems, game servers). Packets travel as QUIC datagrams, so a lost one holds up nothing; those that are too large for that, and all of them over the TCP fallback, travel in a stream. A client that goes quiet is forgotten after 2 minutes, or 30 seconds if nothing ever came back.
- **Certificates:** ACME (Let's Encrypt or any ACME CA, HTTP-01 and TLS-ALPN-01) through certmagic, or certificate files.
- **Failover:** each connector keeps one tunnel and reconnects with jittered exponential backoff. Run a second connector in the site for redundancy: the edge round-robins new streams across the live tunnels of a site, tries the next one when a connector cannot reach the target, and closes tunnels that stop answering.

## What the MVP control plane adds so far

- **`st server`:** the control plane, optionally with an edge in the same process for single-server installs. State lives in SQLite (pure Go, no cgo); the CA, the config signing key and a bootstrap admin token are created on first start.
- **Multi-tenancy:** organizations own sites, connectors and resources. Every tenant query is scoped by organization, connector identities carry their organization (`securetunnel://connector/<org>/<site>/<name>`), and the edge keys tunnels by organization and site, so one tenant's connector can never serve another's route.
- **Admin API** (JSON over HTTPS, bearer token) and **`st admin`**, a thin client for it. Organizations, sites, resources (HTTP, TCP and UDP), connectors, edges, enrollment tokens and an audit log.
- **Admin roles and console sign-in:** MSP staff sign in with the MSP's own identity provider and act in every organization; customer admins sign in with their organization's provider and see only that organization. Roles are viewer, operator and admin, and API tokens carry a scope and a role. Every action is audited under the person's name, so customers see what MSP staff changed. `st admin login` signs the CLI in through the browser.
- **Web console** on the console host: a guided route from connecting a network to a working service, organizations, resources, sites and connector enrollment, domains with their TXT records, who can open what (Simple: sign-in, people and addresses; Advanced: groups, service tokens and Cedar policies with a dry run), users, sign-in setup, admins, API tokens, edges and the audit log, each shown or offered according to the person's role. It is a React app built with Vite, embedded in the binary and served under a strict Content Security Policy with Trusted Types; there is no Node server.
- **Setup in the browser:** with one domain (`domain` in `server.yaml`, or `ST_DOMAIN` without a file) every address has a default. `st server setup-link` prints a one-time link to a wizard that connects the identity provider and makes the first person who signs in a staff admin. The same command repairs staff sign-in later. A tour and a checklist help with the first network and app. See [the pilot guide](docs/pilot.md#quick-setup) and `deploy/install.sh`.
- **Reset:** `st server reset`, or General in the console, takes the server back to its first start within seconds, in the same process: a new database, CA and keys, and a new setup link. `POST /v1/reset` needs a signed-in staff admin, never an API token. The server's own certificates stay, and a copy of the old database is kept unless you say otherwise. A connector started with a token and CA pin from another control plane, or from this one after a reset, enrolls again by itself.
- **Enrollment:** a one-time token (1 hour by default) plus the control plane's CA pin. The connector or edge generates its key locally and sends only a certificate request; the pin protects the first contact. A connector can also enroll on its first start (`st connector -state-dir DIR` with `ST_ENROLL_TOKEN`), so one `docker run` both enrolls and runs it; the console offers that command and a Compose file.
- **Short-lived certificates:** 24 hours by default, renewed at two thirds of their lifetime over mutual TLS, and hot-swapped without dropping tunnels.
- **Live config:** edges and connectors long-poll the control plane. Resources added, changed or removed take effect in about a second, TCP listeners open and close, and nothing restarts. The last config is cached on disk, so edges and connectors keep working while the control plane is down.
- **Signed allowlists:** each connector's allowlist is derived from its site's resources and signed with the control plane's Ed25519 key; the connector rejects anything unsigned, for another site, or older than what it has.
- **Revocation:** revoking a connector or edge refuses its renewal and pushes its certificate serials to edges, which drop its tunnels at once.
- **Editing and cleaning up:** resources are edited in place (target, site, hostname or port, access rules) and take effect without an outage; their name and type stay fixed, because policies name resources. An organization's display name can change; its short name cannot. Empty sites can be deleted. Provider admins can delete an organization with everything in it: its connectors' certificates are revoked and its users' sessions stay refused, so nothing of it works again, even if a new organization takes the same short name. Its audit history is kept.
- **Alerts and monitoring:** connectors offline or without a tunnel, edges down, rejected configs, certificates that did not renew, identity provider secrets about to expire and domains that are no longer verified. Alerts open and resolve on their own, show in the console, and notify Microsoft Teams (Workflows), Slack, signed JSON webhooks or email, once each way. Provider channels hear every organization; organizations can add their own, which may only reach public https addresses. An optional Prometheus endpoint exposes the same state and per-resource request counts.
- **Access log:** per organization, who used which resource and from which address, who was refused by which rule, and why a resource did not answer. The same thing in the same minute is one row with a count, and only the path is kept, never the query. Kept for `access_log_days` (30 by default, `-1` for none), and at most 200,000 rows per organization.
- **Rate limits:** each visitor may make 6,000 requests a minute to a resource by default, or as many as its `rate_limit` says (`-1` for no limit). A visitor is a signed-in user, a service token or, without either, an address, so people in one office do not count for each other once they are signed in. Signing in is limited per address (`sign_in_limit` in the edge config, 600 requests a minute by default), and so are wrong service tokens (30 different ones a minute). Over a limit, visitors get a 429 with `Retry-After`, and the access log shows it. Each edge counts for itself.
- **Several edges:** a second edge on another server (`st edge -state-dir DIR` with `ST_ENROLL_TOKEN`) serves everything the first does. Connectors get a signed list of edges and keep a tunnel to each; edges share certificates through the control plane and keep a copy, so either can answer the authority's challenge and both go on without the control plane. The console says when a new edge is ready for visitors, and which DNS records send them there. Signing in still needs the control plane's server.
- **Single sign-on (OIDC):** HTTP resources default to `access: sso`. Each organization brings its own OpenID Connect provider (Entra ID, Google, Okta, Keycloak, authentik, ...). Users sign in once on a central login host and are let into every app of that organization they are allowed to use; rules are any of `allow_emails`, `allow_domains` and `allow_groups` (empty means every signed-in user of the organization).
- **Guests:** people without an account at the organization's identity provider, such as a supplier, sign in with a code sent to their email address. A resource lists them in `allow_guests`, as addresses or domains; it needs `smtp` in the server config. A code only proves access to a mailbox, so guests never get into a resource that does not list them, whatever the policies permit, and being in `allow_emails` does not let anyone sign in with a code. Codes have 8 digits and work for 10 minutes, for five tries, once, and only in the browser that asked; an address gets at most ten an hour.
- **PIN:** a resource can have a PIN, for people without an account. Whoever enters it gets into that resource and no other. A PIN has 8 to 64 digits or letters and is stored as a hash. An address gets 20 wrong ones an hour and a resource 100; past that nobody can enter the PIN for a while, but whoever already did stays in. A new PIN signs out everyone who used the old one.
- **Verified hostnames:** an organization can only publish hostnames under a domain it proved it controls with a DNS TXT record, or under its own `<org>.<default_domain>`. No two organizations can hold overlapping domains.
- **Client addresses behind load balancers:** edges can trust `X-Forwarded-For` from listed proxies, or read PROXY protocol headers from L4 load balancers, so policies and logs see the real client.
- **Access policies (Cedar):** each organization can add [Cedar](https://www.cedarpolicy.com) policies on top of the resources' allow lists, using the user, their groups, the resource, its site, and the request's method, path, client address and time. Edges evaluate them on every request, without asking the control plane.
- **Policy templates:** the provider writes a rule once, such as no guests or only from certain addresses, and applies it to all organizations or to those it chooses. Organizations see it and cannot change it; it can only forbid.
- **TCP behind sign-in:** SSH, RDP and databases get a hostname instead of an open port. Users run `st access tcp <hostname>`, which signs them in through the browser once and carries each connection over the edges' HTTPS port; it works as an SSH `ProxyCommand` or as a local port. Policies and service tokens apply as for HTTP, and open connections close within a second when access is withdrawn. Public TCP ports remain, as an explicit choice, and can be limited to client addresses.
- **Service tokens:** scripts, monitoring and other machines use SSO resources with a per-organization token instead of a browser sign-in. Edges check tokens offline against hashes, a token gets in only where a resource or a policy allows it, and deleting one takes effect within a second. The console shows when each was last used.
- **Pilot operations:** edges and connectors report the config version they applied, why they rejected a newer one, and their software version; the console shows which are up to date, behind or failing. `/v1/health` (API) and `/.st/health` (any edge hostname) answer health checks, and `st server backup` and `st server restore` copy and restore the database while keeping the replaced one. Releases are tagged builds for Linux, Windows and macOS with checksums, plus a multi-platform image on ghcr.io. See the [pilot guide](docs/pilot.md).
- **Identity for apps:** every proxied request carries `X-St-Identity`, an ES256 JWT (60 s) signed with a per-organization key, published at `<auth_url>/o/<org>/jwks.json`. Apps that verify it can trust who the user is without their own login.

**Not yet** (rest of the MVP and later, see the design doc): expiring share links, Postgres, a gRPC/Connect API, HTTP/3 to browsers, SAML, admin MFA enforcement and group-based admin roles.

### How sign-in works

1. A browser asks for an SSO resource without a session; the edge redirects it to the login host (`auth_url`, served by every edge) with the URL it wanted.
2. The control plane sends it to the organization's identity provider: authorization code flow with PKCE, state and nonce, the state bound to that browser by a cookie (no login CSRF).
3. On return, it verifies the ID token (signature from the provider's JWKS, issuer, audience, expiry, nonce; RS256, ES256 or EdDSA only), records the user and starts a session (12 hours by default). An email the provider marks unverified is ignored.
4. If the resource's rules allow the user, it hands the app host a one-time code (60 seconds, single use, valid for that host only); the edge redeems it for a `__Host-` session cookie that browsers keep to that exact hostname.
5. The edge checks the cookie on every request, strips it before proxying, and adds `X-St-Identity`. Signing out, or an admin revoking a user's sessions, reaches all edges within a second.
6. **Sign out everywhere** (Users in the console) ends every session of a user, and everything open with them: requests under way, WebSockets, TCP streams and, for an admin of the organization, the console. The next sign-in then asks the identity provider for a new one (`prompt=login`), so that its own session does not let the user straight back in. If ID tokens carry `auth_time`, that is checked too. The edge also has the browser forget the app's cookies for that hostname, its storage and its cache.

The login host only redirects back to hostnames of SSO resources, and the app callback only to paths on its own host, so neither is an open redirector. The OIDC and JWT code uses only Go's standard library.

## Build and test

Requires Go 1.26 or newer.

```powershell
go build -o st.exe ./cmd/st
```

`st version` prints `dev` with the commit for such builds; release builds print their tag (see [Releases](#releases)).

```powershell
go test ./...
```

The end-to-end tests in `internal/e2e` run a real edge and connectors over loopback: HTTP over both transports, QUIC-to-TCP fallback and back, restarts under load, HTTPS upstreams, WebSocket-style upgrades, TCP routes, allowlist refusal, rejected rogue connectors and multi-connector routing. The control plane tests cover enrollment (single-use tokens, CA pinning), live resource changes, organization isolation, renewal, revocation, audit events and an enrolled remote edge. The sign-in tests run the whole flow against a fake OIDC provider, on an embedded and a remote edge: single sign-on across apps, group and domain rules, TCP behind sign-in with `st access` (the code and its verifier, streams, service tokens, and open streams closed by policy changes, revocation and sign-out), the identity header checked against the published JWKS, host-bound and single-use codes, login CSRF, open-redirect attempts, cookies replayed on other hosts or across organizations, sign-out and admin revocation. The policy tests cover forbids, method, path, address and time conditions, `policy_only`, schema validation, quoting of names in generated rules, dry runs with drafts, per-organization isolation, and failing closed. The admin tests sign staff and customer admins in to the console and check scopes, roles, cross-scope identity providers, subject binding, the console's CSRF header, scoped tokens, removal and sign-out, and the CLI login, also through a remote edge, plus the console page's security headers and assets. To look at the console by hand with sample data, see [The web console](#the-web-console). The cleanup tests edit resources live (target, site, hostname, TCP port), refuse renames and type changes, delete only empty sites, and delete an organization so that its old connector and session cookies stay refused when a new organization takes the same names. The domain tests cover default names, TXT verification, overlap between organizations and deletion; the edge tests cover `X-Forwarded-For` walking and PROXY protocol v1 and v2.

An opt-in test signs in through a real Keycloak in Docker, with its own login form, keys and group mapper:

```powershell
$env:ST_KEYCLOAK_IMAGE = "quay.io/keycloak/keycloak:26.7.4-0"; go test ./internal/e2e -run Keycloak -v
```

### Releases

A release is a version tag on a commit of `main`. Tag it and push the tag:

```powershell
git tag v0.1.0
```

```powershell
git push origin v0.1.0
```

The push runs `.github/workflows/release.yml`. It runs the tests and the [vulnerability check](#vulnerability-checks), then publishes a GitHub release with binaries for Linux, Windows and macOS (amd64 and arm64), a list of the components in them (an SBOM, in SPDX format) and their `SHA256SUMS`, and pushes a multi-platform image to `ghcr.io/<owner>/securetunnel`, tagged `0.1.0` and `0.1`. Tags follow semantic versioning: `v0.1.1` for fixes, `v0.2.0` for new features, and `v0.2.0-rc.1` for a release candidate, which gets no `0.2` image tag. A tag that is already pushed should not be moved; fix forward with a new version.

The version comes from the tag: the workflow builds with `-ldflags "-X github.com/THeuker/securetunnel/internal/version.Version=<tag>"`, and the Dockerfile does the same from its `VERSION` build argument. GitHub makes the image private on its first push; make it public under the repository's Packages settings, or log in to ghcr.io where it is pulled.

From v0.1.20 on, the files and the image are signed: GitHub attests that this repository's release workflow built them, without a key of ours that could leak. To verify a download, use the [GitHub CLI](https://cli.github.com), signed in to any GitHub account:

```powershell
gh attestation verify st-v0.1.20-linux-amd64 --repo THeuker/securetunnel
```

```powershell
gh attestation verify oci://ghcr.io/theuker/securetunnel:0.1.20 --repo THeuker/securetunnel
```

Add `--predicate-type https://spdx.dev/Document/v2.3` to check the signed list of components instead.

### Vulnerability checks

`.github/workflows/vulnerabilities.yml` runs `govulncheck` on the Go code, including Go's standard library, and `npm audit` on the packages in the console. It runs on every push, before every release, and daily on the latest release. GitHub mails a failed daily run to whoever last changed its schedule. The answer is a new release:

- For a finding in the standard library, raise the Go version in `go.mod` (`toolchain`) and in the `Dockerfile`, with the new image digest. `go test ./internal/version` checks that they are the same.
- For a dependency, update it with `go get` or `npm`, and rebuild the console after the latter.

GitHub stops scheduled runs in a public repository after 60 days without activity, and mails you about that. Dependabot proposes updates of the Go dependencies, the build tools and the base image weekly.

To run the check yourself:

```powershell
go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...
```

### The web console

The console's source is in `web/`: React and TypeScript, Tailwind CSS and shadcn/ui components, built with Vite. The build goes to `internal/controlplane/web` and is committed, so `go build` needs no Node. After changing anything in `web/`, rebuild and commit the result; `go test ./...` fails while the build is older than its sources.

```powershell
cd web; npm ci; npm run build
```

`web/src/api/types.gen.ts` is generated from `internal/api`; `go test ./...` fails when it is out of date. Regenerate it after changing those types:

```powershell
go test ./internal/api -run TypeScript -update
```

To look at the console with sample data, start the preview server, then open `http://127.0.0.1:8700` (provider staff), `:8701` (an organization admin) or `:8702` (an organization viewer). `:8704` to `:8706` are new servers to set up; `/preview/link` on them gives a setup link and what to enter:

```powershell
$env:ST_CONSOLE_PREVIEW = "8700"; go test ./internal/e2e -run ConsolePreview -timeout 0 -v
```

With the preview running, `npm run dev` in `web/` serves the console at `http://localhost:5173` with hot reload, signed in as provider staff.

`npm run typecheck` and `npm test` (Vitest) check the code. `npm run e2e` (Playwright) builds nothing: it starts its own preview server on port 8710 and drives the built console in the installed Edge (`$env:ST_E2E_BROWSER = "chrome"` for Chrome). It fails on any script error, console error, or blocked Content Security Policy or Trusted Types action. Continuous integration (`.github/workflows/ci.yml`) runs all of these, and checks that a fresh build matches the committed one.

## Try the control plane locally

This runs the control plane with an embedded edge that uses development certificates from the internal CA. Save as `server.yaml`:

```yaml
data_dir: data
listen: "127.0.0.1:9443"
hostnames: [localhost, 127.0.0.1]
edge_address: "localhost:8443"
default_domain: localhost       # organization acme may use *.acme.localhost
edge:
  listen:
    https: "127.0.0.1:8443"
    tcp_host: "127.0.0.1"
  tls:
    mode: internal
```

1. Start it. The first start prints the CA pin and writes the admin token to `data\admin-token`:

   ```powershell
   .\st.exe server -config server.yaml
   ```

2. In a second terminal, point `st admin` at it (use the pin it printed), and create an organization, a site and a resource for a web server on port 8000:

   ```powershell
   $env:ST_SERVER = "https://127.0.0.1:9443"; $env:ST_TOKEN_FILE = "data\admin-token"; $env:ST_CA_SHA256 = "<pin>"
   ```

   ```powershell
   .\st.exe admin POST /v1/orgs '{"slug":"acme","name":"Acme"}'
   ```

   ```powershell
   .\st.exe admin POST /v1/orgs/acme/sites '{"name":"office"}'
   ```

   ```powershell
   .\st.exe admin POST /v1/orgs/acme/resources '{"name":"app","hostname":"app.acme.localhost","site":"office","target":"127.0.0.1:8000"}'
   ```

3. Create an enrollment token, then enroll and run a connector with it:

   ```powershell
   .\st.exe admin POST /v1/orgs/acme/sites/office/enrollment-tokens '{"name":"nuc"}'
   ```

   ```powershell
   .\st.exe connector enroll -server https://localhost:9443 -token <token> -ca-sha256 <pin> -dir conn-state
   ```

   ```powershell
   .\st.exe connector -state-dir conn-state
   ```

4. Request the app through the edge, then revoke the connector and watch the edge drop it:

   ```powershell
   curl.exe --ssl-no-revoke --cacert conn-state\ca.pem --resolve app.acme.localhost:8443:127.0.0.1 https://app.acme.localhost:8443/
   ```

   ```powershell
   .\st.exe admin DELETE /v1/orgs/acme/sites/office/connectors/nuc
   ```

The JSON quoting above is for PowerShell 7; in Git Bash, set `MSYS_NO_PATHCONV=1` first, or it rewrites `/v1/...` into a Windows path. For production, see the [pilot guide](docs/pilot.md), `examples/server.yaml` (control plane with an ACME edge) and `examples/edge-enrolled.yaml` (an extra edge).

### Admin API

| Method and path | Does |
| --- | --- |
| `GET /v1/settings` | Redirect URIs to register, the enroll address and the default domain |
| `GET /v1/me`, `POST /v1/me/tokens` | Who the caller is; a personal token for a signed-in admin (`name`, `ttl` up to `720h`) |
| `GET/POST /v1/orgs` | List organizations (customer admins see only theirs) or create one |
| `PATCH /v1/orgs/{org}` | Change the display name (`name`) |
| `GET /v1/orgs/{org}/contents` | How many sites, active connectors, resources, users and admins it has |
| `DELETE /v1/orgs/{org}` | Delete an organization and everything in it (provider admins) |
| `GET/POST /v1/orgs/{org}/sites`, `DELETE .../sites/{site}` | List or create sites; delete one with no active connectors and no resources |
| `POST /v1/orgs/{org}/sites/{site}/enrollment-tokens` | One-time connector token (`name`) |
| `GET /v1/orgs/{org}/sites/{site}/connectors` | Connectors with certificate expiry and last contact |
| `DELETE /v1/orgs/{org}/sites/{site}/connectors/{name}` | Revoke a connector |
| `GET/POST /v1/orgs/{org}/resources`, `PUT/DELETE .../{name}` | HTTP (`hostname`) or TCP (`type: tcp`, with a `hostname` behind sign-in or a public `listen_port`) or UDP (`type: udp`, `access: public` and a `listen_port`) resources; `PUT` replaces all but the name and type |
| `GET/POST /v1/orgs/{org}/domains`, `POST .../domains/{name}/verify`, `DELETE .../domains/{name}` | Domains for resource hostnames, verified by DNS TXT record |
| `GET /v1/orgs/{org}/access-log` | Who used what, newest first (`?limit=`, `?resource=`, `?outcome=opened\|refused\|failed`, `?q=`) |
| `GET /v1/orgs/{org}/audit`, `GET /v1/audit` | Audit log, newest first (`?limit=`) |
| `GET /v1/edges`, `POST /v1/edges/enrollment-tokens`, `PATCH/DELETE /v1/edges/{name}` | Edges: whether each is ready and which connectors it misses; a token for a new one (`name`, and `address`, the server's public IP); change the address, or revoke it |
| `GET /v1/edges/dns` | Which edges DNS leads visitors to |
| `GET/PUT/DELETE /v1/orgs/{org}/identity-provider` | The organization's OIDC provider (`issuer`, `client_id`, `client_secret`, optional `scopes`, `groups_claim`, `secret_expires` as YYYY-MM-DD); reads return the `redirect_uri` to register and never the secret |
| `GET /v1/orgs/{org}/users` | Users who have signed in |
| `DELETE /v1/orgs/{org}/users/{id}/sessions` | Sign a user out everywhere; they have to sign in again at the identity provider |
| `GET /v1/policy-schema` | The Cedar schema policies are checked against |
| `GET /v1/orgs/{org}/policies`, `GET/PUT/DELETE .../policies/{name}` | Cedar policies (`text`, optional `description`, `disabled`) |
| `POST /v1/orgs/{org}/policies/test` | Dry run: would this user get in? (`resource`, `email`, `groups`, `method`, `path`, `ip`, `time`, optional drafts `with_policies` and `with_template`) |
| `GET /v1/policy-templates`, `GET/PUT/DELETE .../{name}` | Policies for several organizations: `kind` is `cedar` (with `text`), `no_guests` or `addresses` (with `allow_ips`, `office_ips: true` for each organization's own, or both); `all_orgs`, or `orgs` with short names; optional `label`, `description`, `disabled` |
| `GET /v1/orgs/{org}/policy-templates` | The templates for an organization, with its addresses filled in; `missing` ones do not apply, because it has no office addresses |
| `PUT /v1/orgs/{org}/office-ips` | An organization's office addresses (`office_ips`), for provider admins |
| `GET/POST /v1/admins`, `PATCH/DELETE /v1/admins/{id}` | Provider staff (`email`, `role`) |
| `GET/POST /v1/orgs/{org}/admins`, `PATCH/DELETE .../admins/{id}` | An organization's admins |
| `GET/POST /v1/tokens`, `DELETE /v1/tokens/{id}` | Provider-wide API tokens (`name`, `role`, optional `ttl`) |
| `GET/POST /v1/orgs/{org}/tokens`, `DELETE .../tokens/{id}` | An organization's API tokens |
| `GET/PUT/DELETE /v1/provider/identity-provider` | The MSP's own identity provider, for staff sign-in |
| `GET /v1/alerts`, `GET /v1/orgs/{org}/alerts` | Alerts, open first (`?limit=`); the provider's include every organization's |
| `GET/POST /v1/channels`, `DELETE /v1/channels/{id}`, `POST .../{id}/test` | Provider notification channels (`name`, `type`: `teams`, `slack`, `webhook` or `email`, `target`, optional `kinds`); a webhook's signing `secret` is returned once |
| `GET/POST /v1/orgs/{org}/channels`, `DELETE .../channels/{id}`, `POST .../{id}/test` | An organization's channels; webhooks must be public https |

Each route needs a scope and a least role:

| | Viewer | Operator | Admin |
| --- | --- | --- | --- |
| **Organization** (provider staff, or that organization's admins) | read everything, dry-run policies | the display name, sites, connector tokens and revocation, resources, domains, policies, signing users out | the identity provider, admins, API tokens |
| **Provider** (staff only) | the global audit log, edges, policy templates | | create and delete organizations, edges, policy templates, staff, provider tokens, the provider's identity provider |

Anything in another organization answers 404, as if it did not exist. Admins cannot change or remove their own account.

Resources have a `name`, which is fixed because policies refer to it, and an optional `label`: what people call it, and what the console shows. A `PUT` without `label` removes it. Resources take `access`: `sso`, the default, or `public`. With `sso` they take the optional lists `allow_emails`, `allow_domains`, `allow_groups`, `allow_guests` and `allow_service_tokens`, or `policy_only`. `pin` sets a PIN and never comes back in an answer: `pin_id` tells that there is one, and a `PUT` keeps the PIN when it sends that ID along, replaces it with a new `pin`, and removes it without either. Either way they take `allow_ips`, the only client addresses or CIDRs let in (empty lets in every address). With `sso` people still sign in as well, and no policy can let in another address: the control plane sends these limits to the edges as generated policies named `addresses/<resource>`, which edges older than v0.1.6 enforce too. `rate_limit` is how many requests, or connections to a TCP resource, each visitor may make in a minute: 10 to 1,000,000, `0` for the default of 6,000 or `-1` for no limit. `POST /v1/orgs/{org}/resources/{name}/check` tries the target through the built-in edge and says whether it answers. A TCP resource with `sso` has a `hostname`; a public one has a `listen_port` on every edge instead, and needs `"access": "public"` said outright.

In the API, each visitor of a web service gets connections of their own to it unless you set `share_connections`, which the console does for new services. It sends everyone's requests over the same ones, which is lighter for a very busy service, but only safe for one that looks at a cookie or token in every request.

### Adding single sign-on

1. Set `auth_url` in `server.yaml` to a hostname that points at your edges, such as `https://auth.example.com`, and restart.
2. Register an OIDC web application at your provider with the redirect URI `https://auth.example.com/auth/callback`, and give the organization its details:

   ```powershell
   .\st.exe admin PUT /v1/orgs/acme/identity-provider '{"issuer":"https://login.microsoftonline.com/<tenant>/v2.0","client_id":"<id>","client_secret":"<secret>"}'
   ```

3. Create HTTP resources without `"access":"public"`, optionally limited, for example `"allow_groups":["engineering"]` (with Entra ID, group claims are object IDs unless you configure otherwise).

The control plane refuses an organization's identity provider on a private or local address, unless `allow_private_identity_providers: true` is set. The provider's own (staff sign-in) may be private.

An organization without its own identity provider can use staff sign-in: `PUT /v1/orgs/{org}/staff-sign-in` with `{"enabled":true}`, for provider admins. Setup does this for the provider's own organization. Never do it for a customer: everyone who can sign in as staff can then sign in there.

### Admins, the console and roles

Admin accounts are added by email, then their owners sign in on the console host:

1. Set `console_url` in `server.yaml`, such as `https://console.example.com`, point its DNS at your edges and restart. Edges serve it like the login host.
2. Register an OIDC application for MSP staff with the redirect URI `https://console.example.com/callback`, and save it:

   ```powershell
   .\st.exe admin PUT /v1/provider/identity-provider '{"issuer":"https://login.microsoftonline.com/<tenant>/v2.0","client_id":"<id>","client_secret":"<secret>"}'
   ```

3. Add staff with `POST /v1/admins` and `{"email":"sam@msp.example","role":"admin"}`, and customer admins with `POST /v1/orgs/acme/admins`. Customer admins sign in with the organization's own identity provider, so also register `https://console.example.com/callback` there (`GET /v1/orgs/acme/identity-provider` shows both redirect URIs).
4. Staff open `https://console.example.com/login`; customer admins open `https://console.example.com/login?org=acme`.

The first sign-in binds the account to the identity provider's subject; after that, the email alone is not enough. A customer's identity provider can only sign in that customer's admins, never staff. Removing an admin ends their sessions and personal tokens at once, and a role change applies on their next request.

The console itself is at `https://console.example.com/`: provider staff pick an organization or the Provider section, customer admins land in their own organization. Viewers see everything and change nothing; operators also manage sites, connectors, resources, domains and policies; admins also manage sign-in, admins and API tokens.

From a terminal, sign in through the browser and use the console's API from then on, with no CA pin or token file:

```powershell
.\st.exe admin login -console https://console.example.com            # staff
.\st.exe admin login -console https://console.example.com -org acme  # a customer admin
.\st.exe admin GET /v1/me
```

The CLI waits on a loopback port, and the console sends a one-time code back to it; only the waiting command holds the PKCE verifier that turns the code into a personal token, valid for `session_lifetime`. `st admin logout` forgets it.

The bootstrap token in `data\admin-token` is a provider-wide admin token. Once staff can sign in, delete it with `DELETE /v1/tokens/{id}` (see `GET /v1/tokens`).

### Hostnames and domains

A resource's hostname must be under a domain its organization controls. Two kinds count:

- **The organization's default names,** anything under `<org>.<default_domain>` when `default_domain` is set in `server.yaml`. Point a wildcard DNS record, such as `*.acme.tunnel.example.com`, at your edges.
- **Verified domains.** Add one with `POST /v1/orgs/acme/domains` and `{"name":"acme.com"}`. The answer has the TXT record to create, `_securetunnel-challenge.acme.com` with a `securetunnel-domain-verification=...` value. Once it is in DNS, `POST /v1/orgs/acme/domains/acme.com/verify`. A verified domain covers itself and every name under it. Its names must also lead to your edges: create a wildcard record, `*.acme.com`, as a CNAME to the edge hostname. `GET /v1/orgs/acme/domains/acme.com/dns` says whether they do, and what is in DNS instead.

Another organization cannot verify the same domain, a parent of it or a name under it, so one customer cannot take over another's hostnames or get certificates for them. A domain cannot be deleted while a resource still needs it. The TXT record has to stay: the server checks it again at every start. When it is gone, the domain is no longer verified, the edges stop serving the hostnames under it, and an alert opens; once it is back, they return within about five minutes. A failed DNS lookup turns nothing off.

For an install with a single organization, `allow_unverified_hostnames: true` turns these checks off. Resources created before this check existed keep working; it applies to new resources.

### Behind a load balancer

By default the edge takes the client's address from the TCP connection. Behind a load balancer, that is the balancer. List the balancers in the edge config, `edge:` in `server.yaml` or `edge.yaml`:

```yaml
trusted_proxies: ["10.0.0.0/8"]  # addresses or CIDRs of your load balancers
proxy_protocol: true             # only for L4 balancers that send PROXY protocol
```

- **L7 proxies** that terminate TLS and add `X-Forwarded-For`: set only `trusted_proxies`. The edge walks the header from the right, skipping trusted hops, and takes the first address that is not one of them. Anyone else's `X-Forwarded-For` is ignored.
- **L4 balancers** that pass TLS through (AWS NLB, HAProxy in TCP mode): enable PROXY protocol v1 or v2 on the balancer and set `proxy_protocol: true`. It applies to the HTTPS, HTTP and TCP resource ports. Connections from trusted addresses must then start with the header; other addresses connect directly.

The client address is used by policies (`context.ip`), the logs, `X-Forwarded-For` to apps, and the control plane's sign-in checks.

### Access policies

Access to an SSO resource is decided by Cedar, from two sources:

- **The resource's built-in rule.** Its `allow_emails`, `allow_domains` and `allow_groups` become a generated `permit` named `resource/<name>`; with all three empty it permits every signed-in user of the organization. Its `allow_service_tokens` adds the service tokens it lets in; tokens are never let in otherwise. Set `"policy_only": true` to have no built-in rule.
- **The organization's policies,** written in Cedar and checked against the schema (`GET /v1/policy-schema`) when saved, so a typo such as `principal.emial` is refused rather than silently never matching.

Cedar's rule applies: a request needs at least one matching `permit` and no matching `forbid`. In policies, `principal` is either a `User` (with `email`, `email_domain`, `name`, `subject`, and `guest`, true for someone who signed in with a code by email or a PIN; with a PIN, `email` is empty) that is `in` its `Group`s, or a `ServiceToken` (with only a `name`). A policy that reads user attributes must check `principal is User` first, or it is refused when saved; a policy saved before service tokens existed that does not is reported in the console and the log, and its organization's SSO resources are refused until it is fixed. `resource` is a `Resource` (with `name`, `hostname`, `site`) that is `in` its `Site`, the action is `Action::"access"`, and `context` has `method`, `path`, `ip` and `now` (for TCP resources, `CONNECT` and `/`). Some examples:

```cedar
// Only from the office network.
forbid (principal, action, resource == Resource::"payroll")
unless { context.ip.isInRange(ip("192.0.2.0/24")) };

// Contractors may read, not write, anywhere.
forbid (principal in Group::"contractors", action, resource)
when { context.method != "GET" && context.method != "HEAD" };

// A policy_only admin panel: staff, and only under /admin/.
permit (principal in Group::"staff", action == Action::"access", resource == Resource::"admin")
when { context.path like "/admin/*" };

// Only people from acme.example; service tokens are let through.
forbid (principal, action, resource)
unless { principal is ServiceToken || principal.email_domain == "acme.example" };

// The uptime monitor may call /health, nothing else.
permit (principal == ServiceToken::"uptime-monitor", action, resource == Resource::"app")
when { context.path == "/health" };
```

Save one with `PUT /v1/orgs/acme/policies/office-only` and `{"text": "..."}`. Edges apply changes within a second. Before saving, `POST /v1/orgs/acme/policies/test` shows how a request would be decided and which policies decided it, with your drafts in `with_policies`. A request that the rules refuse whoever signs in, for example from the wrong address, gets the 403 page at once instead of the sign-in page; it is logged at the edge and counted in the metrics, not audited, because it has no user. When it depends on who the user is, they sign in first. A denial is logged at the edge with the deciding policies and audited at sign-in. If an organization's policies ever fail to compile on an edge, its SSO resources are refused rather than opened.

A policy template counts as a policy of every organization it applies to, under the name `provider/<name>`. It holds only `forbid` statements, so no policy of the organization can undo it, and it lets nobody in. Like other policies it covers resources behind sign-in, not public ones. A `PUT` replaces the whole template, with its list of organizations. One with `office_ips` does not apply to an organization without office addresses, and the last of those cannot be removed while such a template is on.

### Service tokens

A script or machine that calls an SSO resource uses a service token instead of signing in. Create one in the console (Service tokens) or with `POST /v1/orgs/acme/service-tokens` and `{"name": "uptime-monitor", "ttl": "8760h"}` (leave out `ttl` for a token that never expires). The response holds the secret once; only its SHA-256 is stored and sent to edges. Then let it in: list it in a resource's `allow_service_tokens`, or name `ServiceToken::"uptime-monitor"` in a policy. The caller sends it either way:

```powershell
curl.exe -H "X-St-Service-Token: sts_..." https://app.example.com/health
curl.exe -H "Authorization: Bearer sts_..." https://app.example.com/health
```

The edge removes the token before the request reaches the app. A bearer token without the `sts_` prefix is left alone, so apps keep their own bearer tokens. A wrong, expired or deleted token, or one of another organization, gets `401` and never a sign-in redirect; a valid token that no rule lets in gets `403`. `X-St-Identity` then carries `service_token` (the name) and `sub` (the token's ID) instead of a user's email and groups. Edges report use about once a minute, so the console shows when each token was last used. `POST .../policies/test` takes `service_token` in place of `email`. To rotate a token, create a new one, let it in, switch the caller over, and delete the old one.

### UDP

A UDP resource has a port on every edge, and forwards packets to a target behind the connector:

```json
{"name": "vpn", "type": "udp", "access": "public", "listen_port": 51820, "site": "office", "target": "10.0.0.5:51820", "allow_ips": ["198.51.100.0/24"]}
```

- UDP has no sign-in, so `access` must be `public`, and policies do not apply. Limit who can reach it with `allow_ips`, and publish only services that check their clients themselves. Source addresses of UDP packets can be made up, so `allow_ips` does not replace that check, and a service that answers small packets with large ones can be abused to flood others.
- The target sees the connector's address, not the client's.
- `rate_limit` counts new clients (an address and port) per address. A resource carries at most 1000 clients at once per edge.
- Port 443 is for the connectors' tunnels. A TCP and a UDP resource can use the same number.
- PROXY protocol does not apply. Behind a UDP load balancer, the edge sees the balancer's address unless it keeps the client's.
- Edges and connectors must be v0.1.13 or later. Older edges leave UDP resources out and older connectors refuse them; the rest keeps working.
- In a static connector config, a UDP target on the `allow` list is written `udp/10.0.0.5:51820`.

### TCP behind sign-in

A TCP resource with `access: sso` (the default) has a hostname under a verified domain instead of a port:

```powershell
.\st.exe admin POST /v1/orgs/acme/resources '{"name":"ssh","type":"tcp","hostname":"ssh.acme.example.com","site":"office","target":"10.0.0.22:22","allow_groups":["ops"]}'
```

Users connect with the `st` binary. The first connection opens the browser to sign in, and the session token is saved in the user's config directory (`securetunnel/access.json`) until the session ends:

```powershell
ssh -o ProxyCommand="st access tcp %h" admin@ssh.acme.example.com
st access tcp rdp.acme.example.com -listen 127.0.0.1:13389
st access login ssh.acme.example.com
st access logout ssh.acme.example.com
```

The second form forwards a local port, for RDP clients and databases. Scripts pass `-service-token` (or set `ST_SERVICE_TOKEN`) instead of signing in.

How it works: `st access login` waits on a loopback port and opens `https://<hostname>/.st/auth/cli`, which goes through the usual sign-in. If the resource's rules let the user in, the login host sends a one-time code to `http://127.0.0.1:<port>/callback`; the command redeems it at the edge with a PKCE verifier only it knows, for a session token valid on that hostname only. `st access tcp` then sends one HTTP/1.1 request per connection to the edge's HTTPS port, with `Upgrade: securetunnel-tcp` and the token, and after `101 Switching Protocols` the connection carries the TCP stream through a connector to the target. Policies see the method `CONNECT` and the path `/`. Every open stream is checked again whenever the edge applies a config, and once a minute: revoking a user's sessions, signing out, deleting a service token, or a policy that no longer allows it closes the connection within a second. A browser that opens the hostname gets a page that says how to connect. HTTP load balancers in front of the edges must pass `Upgrade` requests through.

To trust `X-St-Identity` in an app, verify it against `https://auth.example.com/o/acme/jwks.json` and check `iss` (`https://auth.example.com/o/acme`), `aud` (the app's hostname) and `exp`. Signed-in users can sign out at `/.st/auth/logout` on any app.

## Try the PoC setup locally (static config)

Everything below runs on one machine, with `app.localhost` served by a local web server on port 8000.

1. Create a development CA, an edge certificate and a connector certificate:

   ```powershell
   .\st.exe pki init -dir pki
   ```

   ```powershell
   .\st.exe pki server -dir pki -host localhost -host app.localhost
   ```

   ```powershell
   .\st.exe pki connector -dir pki -site home -name laptop
   ```

2. Write `edge.yaml`:

   ```yaml
   listen:
     https: "127.0.0.1:8443"
   tls:
     mode: files
     cert_file: pki/server.crt
     key_file: pki/server.key
   connector_ca: pki/ca.crt
   routes:
     - name: app
       hostname: app.localhost
       site: home
       target: 127.0.0.1:8000
   ```

3. Write `connector.yaml`:

   ```yaml
   edge: 127.0.0.1:8443
   server_name: localhost
   ca_file: pki/ca.crt
   cert_file: pki/connector-home-laptop.crt
   key_file: pki/connector-home-laptop.key
   allow:
     - 127.0.0.1:8000
   ```

4. Start a web server, the edge and the connector, each in its own terminal:

   ```powershell
   python -m http.server 8000 --bind 127.0.0.1
   ```

   ```powershell
   .\st.exe edge -config edge.yaml
   ```

   ```powershell
   .\st.exe connector -config connector.yaml
   ```

5. Request the app through the edge:

   ```powershell
   curl.exe --ssl-no-revoke --cacert pki/ca.crt --resolve app.localhost:8443:127.0.0.1 https://app.localhost:8443/
   ```

   `--ssl-no-revoke` is needed with Windows' built-in curl because the development CA publishes no revocation list.

For a real deployment, see `examples/edge.yaml` (ACME on a public VPS) and `examples/connector.yaml`.

## Layout

| Path | Contents |
| --- | --- |
| `cmd/st` | CLI entry point |
| `internal/tunnel` | Stream header protocol, QUIC and smux sessions, byte pipe |
| `internal/edge` | Edge: TLS and ACME, connector registry, HTTP and TCP proxying, client addresses behind proxies |
| `internal/connector` | Connector: dialing, fallback, reconnects, allowlist |
| `internal/controlplane` | Control plane: admin and machine API, enrollment, config snapshots |
| `web` | The web console's source: React, TypeScript, Vite |
| `internal/controlplane/web` | The built web console, embedded in the binary |
| `internal/store` | SQLite schema and queries |
| `internal/remoteedge` | An enrolled edge on a server of its own |
| `internal/agent` | Control plane client for edges and connectors: enroll, renew, long-poll, sign-in proxy |
| `internal/policy` | Cedar schema, built-in resource rules and the policy engine |
| `internal/adminlogin` | Browser sign-in for `st admin login` |
| `internal/access` | `st access`: browser sign-in and TCP streams for TCP resources behind sign-in |
| `internal/oidc` | OIDC relying party, JWT signing and verification, and a fake provider for tests |
| `internal/api` | JSON types shared by the API, CLI and agents; allowlist signing |
| `internal/pki` | CA, identities, certificate requests |
| `internal/notify` | Alert notifications: Teams, Slack, signed webhooks, email; the guard that keeps organization webhooks off private addresses |
| `internal/e2e` | End-to-end tests |
| `internal/version` | The build's version |
| `examples` | Example configs |
| `deploy` | Docker Compose for the server and for a connector, a pilot `server.yaml` and systemd units |
| `docs` | The [pilot guide](docs/pilot.md) |

## License

SecureTunnel is free software under the [GNU Affero General Public License, version 3 only](LICENSE) (`AGPL-3.0-only`). You may run, study, change and share it. If you run a changed version as a network service, you must offer its users the source code of that version (section 13 of the license).
