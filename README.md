# SecureTunnel (proof of concept)

Self-hosted, identity-aware tunnels for managed service providers, an alternative to Cloudflare Tunnel, Pangolin and the NetBird reverse proxy. This repository holds the **proof of concept** described in the design doc's roadmap: a connector inside a private network dials out to a public edge, and the edge publishes HTTP(S), WebSocket and TCP services through that tunnel.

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

**Not in the PoC** (MVP and later, see the design doc): the control plane and UI, SSO and policies, signed allowlists pushed from the control plane, short-lived connector certificates with renewal, multiple organizations, UDP routes, HTTP/3 to browsers, and multiple edges.

## Build and test

Requires Go 1.26 or newer.

```powershell
go build -o st.exe ./cmd/st
```

```powershell
go test ./...
```

The end-to-end tests in `internal/e2e` run a real edge and connectors over loopback: HTTP over both transports, QUIC-to-TCP fallback, HTTPS upstreams, WebSocket-style upgrades, TCP routes, allowlist refusal, rejected rogue connectors and multi-connector routing.

## Try it locally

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
| `internal/pki` | Development CA for connector and server certificates |
| `internal/e2e` | End-to-end tests |
| `examples` | Example configs |

## License

AGPL-3.0 for the Community Edition (license file to be added before the first public release).
