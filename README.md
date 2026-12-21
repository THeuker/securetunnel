# SecureTunnel

Self-hosted, identity-aware tunnels for managed service providers, an alternative to Cloudflare Tunnel, Pangolin and the NetBird reverse proxy. A connector inside a private network dials out to a public edge, and the edge publishes HTTP(S), WebSocket and TCP services through that tunnel. A control plane manages organizations, sites, resources and machine identities, and pushes config to edges and connectors.

Status: the proof of concept is done; the **MVP control plane** is in progress (see below).

```
Browser ──HTTPS──▶ EDGE (public)  ◀══ QUIC / TLS over TCP 443 ══  CONNECTOR (private network) ──▶ app:8080
                   TLS, routing,     connector dials out;          dials only allowlisted targets
                   stream dialer     one stream per connection
```

## What the PoC does

- **One binary**, `st`, with `edge`, `connector` and `pki` subcommands.
- **Tunnel transport:** QUIC first; if QUIC fails within `quic_timeout` (3 s by default), the connector falls back to TLS 1.3 over TCP with smux multiplexing on the same port as HTTPS. The edge tells connectors and browsers apart by ALPN (`st-tunnel/1`).
- **Connector identity:** mutual TLS. The edge only accepts certificates from its connector CA, and reads the site and connector name from the certificate.
- **Connector allowlist:** a connector dials only the `host:port` targets listed in its own config, whatever the edge asks for.
- **HTTP proxying:** HTTP/1.1 and HTTP/2 to the edge, WebSockets and other upgrades, `X-Forwarded-*` headers, and the original `Host` passed to the app. `X-St-*` headers from clients are stripped. With `scheme: https`, TLS runs inside the tunnel all the way to the target.
- **TCP routes:** a public port forwarded to a private `host:port` (SSH, RDP, databases).
- **Certificates:** ACME (Let's Encrypt or any ACME CA, HTTP-01 and TLS-ALPN-01) through certmagic, or certificate files.
- **Failover:** each connector keeps `connections` tunnels (2 by default), reconnects with jittered exponential backoff, and the edge round-robins new streams across all live tunnels of a site.

## What the MVP control plane adds so far

- **`st server`:** the control plane, optionally with an edge in the same process for single-server installs. State lives in SQLite (pure Go, no cgo); the CA, the config signing key and a bootstrap admin token are created on first start.
- **Multi-tenancy:** organizations own sites, connectors and resources. Every tenant query is scoped by organization, connector identities carry their organization (`securetunnel://connector/<org>/<site>/<name>`), and the edge keys tunnels by organization and site, so one tenant's connector can never serve another's route.
- **Admin API** (JSON over HTTPS, bearer token) and **`st admin`**, a thin client for it. Organizations, sites, resources (HTTP and TCP), connectors, edges, enrollment tokens and an audit log.
- **Enrollment:** a one-time token (1 hour by default) plus the control plane's CA pin. The connector or edge generates its key locally and sends only a certificate request; the pin protects the first contact.
- **Short-lived certificates:** 24 hours by default, renewed at two thirds of their lifetime over mutual TLS, and hot-swapped without dropping tunnels.
- **Live config:** edges and connectors long-poll the control plane. Resources added or removed take effect in about a second, TCP listeners open and close, and nothing restarts. The last config is cached on disk, so edges and connectors keep working while the control plane is down.
- **Signed allowlists:** each connector's allowlist is derived from its site's resources and signed with the control plane's Ed25519 key; the connector rejects anything unsigned, for another site, or older than what it has.
- **Revocation:** revoking a connector or edge refuses its renewal and pushes its certificate serials to edges, which drop its tunnels at once.
- **Remote edges:** `st edge enroll` and `state_dir` run more edges against one control plane.

**Not yet** (rest of the MVP and later, see the design doc): the web UI, OIDC SSO, PIN and email code, Cedar policies, the X-ST-Identity header, UDP resources, Postgres, a gRPC/Connect API, HTTP/3 to browsers and per-organization admins (the admin token is instance-wide today).

## Build and test

Requires Go 1.26 or newer.

```powershell
go build -o st.exe ./cmd/st
```

```powershell
go test ./...
```

The end-to-end tests in `internal/e2e` run a real edge and connectors over loopback: HTTP over both transports, QUIC-to-TCP fallback, HTTPS upstreams, WebSocket-style upgrades, TCP routes, allowlist refusal, rejected rogue connectors and multi-connector routing. The control plane tests cover enrollment (single-use tokens, CA pinning), live resource changes, organization isolation, renewal, revocation, audit events and an enrolled remote edge.

## Try the control plane locally

This runs the control plane with an embedded edge that uses development certificates from the internal CA. Save as `server.yaml`:

```yaml
data_dir: data
listen: "127.0.0.1:9443"
hostnames: [localhost, 127.0.0.1]
edge_address: "localhost:8443"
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

The JSON quoting above is for PowerShell 7; in Git Bash, set `MSYS_NO_PATHCONV=1` first, or it rewrites `/v1/...` into a Windows path. For production, see `examples/server.yaml` (control plane with an ACME edge) and `examples/edge-enrolled.yaml` (an extra edge).

### Admin API

| Method and path | Does |
| --- | --- |
| `GET/POST /v1/orgs` | List or create organizations (`slug`, `name`) |
| `GET/POST /v1/orgs/{org}/sites` | List or create sites |
| `POST /v1/orgs/{org}/sites/{site}/enrollment-tokens` | One-time connector token (`name`) |
| `GET /v1/orgs/{org}/sites/{site}/connectors` | Connectors with certificate expiry and last contact |
| `DELETE /v1/orgs/{org}/sites/{site}/connectors/{name}` | Revoke a connector |
| `GET/POST /v1/orgs/{org}/resources`, `DELETE .../{name}` | HTTP (`hostname`) or TCP (`type: tcp`, `listen_port`) resources |
| `GET /v1/orgs/{org}/audit`, `GET /v1/audit` | Audit log, newest first (`?limit=`) |
| `GET /v1/edges`, `POST /v1/edges/enrollment-tokens`, `DELETE /v1/edges/{name}` | Edges |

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
| `internal/edge` | Edge: TLS and ACME, connector registry, HTTP and TCP proxying |
| `internal/connector` | Connector: dialing, fallback, reconnects, allowlist |
| `internal/controlplane` | Control plane: admin and machine API, enrollment, config snapshots |
| `internal/store` | SQLite schema and queries |
| `internal/agent` | Control plane client for edges and connectors: enroll, renew, long-poll |
| `internal/api` | JSON types shared by the API, CLI and agents; allowlist signing |
| `internal/pki` | CA, identities, certificate requests |
| `internal/e2e` | End-to-end tests |
| `examples` | Example configs |

## License

AGPL-3.0 for the Community Edition (license file to be added before the first public release).
