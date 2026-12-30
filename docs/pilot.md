# Pilot guide

This puts SecureTunnel on one Linux server: the control plane with an embedded edge, in Docker. Connectors run on machines in your customers' networks and only dial out to it. There are two ways to set it up, with the same result:

- [Quick setup](#quick-setup): one DNS record, one script, and the rest in the browser.
- [By hand](#what-you-need): your own Compose file, `server.yaml` and commands. The steps use `example.com`; use your own domain throughout.

You can mix them: setup in the browser saves the same settings as the commands.

## Quick setup

You need a Linux server with a public address, Docker Engine 24 or later with the Compose plugin, and a domain. Open ports 443 (TCP and UDP), 80 and 9443.

1. Create one DNS record that points at the server, for a domain of its own such as `st.example.com`:

   | Name | Type | Value |
   | --- | --- | --- |
   | `*.st.example.com` | A (and AAAA with IPv6) | The server's address |

   It covers everything: `console`, `auth`, `edge` and `api` under it, and apps such as `wiki.acme.st.example.com`.

2. On the server, run the installer. It asks for the domain, checks the DNS, writes `/opt/securetunnel` and starts:

   ```bash
   curl -fsSL https://raw.githubusercontent.com/THeuker/securetunnel/main/deploy/install.sh -o install.sh
   sudo sh install.sh
   ```

3. Open the link it prints. It works once, for 24 hours. Setup asks who the server is for and how people sign in: Microsoft, Google or another identity provider. For Microsoft, it shows the same app registration steps as under [Microsoft Entra ID](#microsoft-entra-id), with your server's redirect addresses to copy. Then you sign in. You are now the first staff admin, with an organization of your own, and the bootstrap token is gone.
4. **Publish your first service** follows. Run the one command it shows on a machine in your network, say where the service is, such as `192.168.1.10:8080`, and choose who can open it. The page notices the connector by itself, and tells you whether the service really answers.

The later sections use the names from the manual setup. With quick setup, read them as:

| In this guide | With `st.example.com` |
| --- | --- |
| `cp.example.com` | `api.st.example.com` |
| `edge.example.com`, `auth.example.com`, `console.example.com` | `edge.st.example.com`, `auth.st.example.com`, `console.st.example.com` |
| `app.acme.tunnel.example.com` | `app.acme.st.example.com` |

Commands with `-config /etc/securetunnel/server.yaml` also work without that file.

Then set up [backups](#8-backups). For a customer, continue at [A first customer](#6-a-first-customer).

To change a setting that is not in the console, add a `server.yaml` with only that setting, mounted as in `deploy/docker-compose.yml`. Addresses you leave out keep following from the domain.

For a new setup link, or when staff can no longer sign in, for example because the client secret expired, run this on the server. Whoever signs in through the link becomes a staff admin, and the audit log records it:

```bash
cd /opt/securetunnel && docker compose exec securetunnel st server setup-link
```

With a `server.yaml`, add `-config /etc/securetunnel/server.yaml`. The server never writes the link itself to its log.

## What you need

- A Linux VPS with a public IPv4 address (IPv6 is optional), Docker Engine 24 or later, and the Compose plugin. 1 vCPU and 1 GB of memory are plenty for a pilot.
- A domain whose DNS you control.
- An OIDC application for your own staff, such as Microsoft Entra ID, Google Workspace or Keycloak. You can add it after the first start.
- Access to the image: `ghcr.io/theuker/securetunnel`. GitHub makes a new package private. Either make it public under the repository's Packages settings, or run `docker login ghcr.io` on the VPS with a token that can read packages.

## 1. DNS

Point these at the VPS (A records, plus AAAA records if it has IPv6):

| Name | What it is |
| --- | --- |
| `edge.example.com` | The edge that connectors dial (`edge_address`) |
| `cp.example.com` | The API, where connectors and edges enroll and fetch their config |
| `auth.example.com` | Where users sign in to resources (`auth_url`) |
| `console.example.com` | The web console (`console_url`) |
| `*.tunnel.example.com` | Resource hostnames under `default_domain`, such as `app.acme.tunnel.example.com` |

One wildcard record covers every organization: `*.tunnel.example.com` also matches `app.acme.tunnel.example.com`. Customers can bring [their own domain](#a-customers-own-domain) later. Check each name with `dig +short` before you go on, because Let's Encrypt needs them.

## 2. Firewall

Open these to the internet, on the VPS and at your provider:

| Port | For |
| --- | --- |
| 443/tcp | Browsers, TLS tunnels from connectors, and `st access` |
| 443/udp | QUIC tunnels from connectors (they fall back to TCP without it, and return to QUIC by themselves) |
| 80/tcp | Redirects to HTTPS, and Let's Encrypt's HTTP-01 challenges |
| 9443/tcp | The API: connectors and edges reach it all the time for config |

Public TCP resources (`"access":"public"`) listen on their own port; open each one, and add it to `ports` in the Compose file. TCP resources behind sign-in use 443 and need nothing extra. UDP resources always have a port of their own, to open and to add as `"51820:51820/udp"`.

The networks where connectors run need outbound rules only: see [Firewall rules for a connector](#firewall-rules-for-a-connector).

## 3. Configure

```bash
sudo mkdir -p /opt/securetunnel && cd /opt/securetunnel
# copy deploy/docker-compose.yml and deploy/server.yaml from the repository here
sudo install -d -o 65532 -g 65532 -m 700 backups
```

In `server.yaml`, replace `example.com` everywhere and set `acme.email` to an address that should get Let's Encrypt's expiry warnings. Leave the staging `ca:` line in for the first start.

## 4. First start

```bash
docker compose up -d
docker compose logs -f
```

Look for these lines:

- `Admin API token written to /data/admin-token`, and the `ca_sha256` pin next to it. The server logs the pin again on every start, as `control plane CA`. Note it down.
- `embedded edge listening`.
- certificates obtained for `edge.example.com`, `auth.example.com` and `console.example.com`. With the staging CA, browsers warn about them; that is expected.

Check health from the VPS:

```bash
docker compose ps                  # STATUS shows (healthy) after about 30 seconds
curl -k https://cp.example.com:9443/v1/health
curl -k https://edge.example.com/.st/health
```

Once all three certificates come through, switch to real ones: remove the `ca:` line from `server.yaml`, then run:

```bash
docker compose restart securetunnel
```

Certificates are stored per CA, so the real ones are requested fresh. If browsers still show a staging certificate after a few minutes, look for ACME errors in the logs.

## 5. The first admin

Do this once the real certificates are in, because the browser has to reach the console.

### In the browser (recommended)

```bash
docker compose exec securetunnel st server setup-link -config /etc/securetunnel/server.yaml
```

Open the link it prints. It keeps your `server.yaml` and asks for the rest: who the server is for, the identity provider with its redirect addresses to copy, and your own sign-in. You also get an organization of your own and a checklist in the console. On a server without organizations it deletes the bootstrap token too; otherwise, delete `bootstrap-admin` under Provider, API tokens.

Then go on at [Staff admins](#staff-admins).

### With commands

This gives the same staff sign-in, without an organization of your own or the checklist. The bootstrap token is a provider-wide admin token. Use it once, inside the container, to set up staff sign-in. Replace `<pin>` with the `ca_sha256` from the logs:

```bash
sta() { docker compose exec -T -e ST_SERVER=https://127.0.0.1:9443 -e ST_TOKEN_FILE=/data/admin-token -e ST_CA_SHA256=<pin> securetunnel st admin "$@"; }
sta GET /v1/me
```

1. Register an OIDC application for your staff with the redirect URI `https://console.example.com/callback` (for Microsoft Entra ID, see [the steps below](#microsoft-entra-id)), then save it:

   ```bash
   sta PUT /v1/provider/identity-provider '{"issuer":"https://login.microsoftonline.com/<tenant>/v2.0","client_id":"<id>","client_secret":"<secret>"}'
   ```

2. Add yourself as a staff admin:

   ```bash
   sta POST /v1/admins '{"email":"you@example.com","role":"admin"}'
   ```

3. Sign in at `https://console.example.com/login`. Then go to Provider, API tokens, and delete `bootstrap-admin`. From then on, use the console, or `st admin login -console https://console.example.com` from your own machine.

### Microsoft Entra ID

In Entra, the OIDC application is an app registration. Registering one also creates an enterprise application, which is the same app as it appears in your tenant: you go there only to limit who may sign in.

1. In the Entra admin center, go to App registrations, New registration:
   - Name: for example `SecureTunnel console`.
   - Supported account types: accounts in this organizational directory only.
   - Redirect URI: platform Web, `https://console.example.com/callback`. It must match `console_url` in `server.yaml`.
2. On the Overview page, copy the Application (client) ID and the Directory (tenant) ID. The issuer is `https://login.microsoftonline.com/<tenant-id>/v2.0`.
3. Under Certificates & secrets, create a client secret and copy its Value, not its Secret ID. Entra shows it only once.
4. Under Token configuration, add the optional claim `email` to the ID token. Without it, Entra does not always send the address that `/v1/admins` matches on.
5. Optional: under Enterprise applications, open the same app, set Assignment required to Yes, and assign only your staff.

The default `User.Read` permission is enough. A client secret expires after 24 months at most: note the date, and when it nears, create a new secret and save it with the same `sta PUT` command, or on the console's Staff sign-in page.

### Staff admins

A staff admin's email must be the address the identity provider sends in the `email` claim; in Entra, the user's Email field. On the first sign-in, SecureTunnel binds the admin to that account's subject and matches on the subject from then on, so a later change of address in the identity provider does not lock anyone out.

Add more staff under Provider, Staff, or with `sta POST /v1/admins`. Roles: viewer sees everything and changes nothing; operator also manages sites, connectors, resources, domains and policies; admin also manages sign-in, admins and API tokens. Keep two admins, so one can't lock everyone out.

Getting in takes both checks:

| Allowed by the identity provider | Staff admin in SecureTunnel | Result |
|---|---|---|
| Yes | Yes | Signed in, with their role |
| Yes | No | "No admin access"; recorded as `admin.login.denied` in the audit log |
| No | Either | Refused by the identity provider |

To remove someone, delete them under Staff, which ends their sessions, and remove their assignment in the identity provider.

SecureTunnel has no passwords of its own, so require multi-factor authentication (MFA) at your identity provider. That you are asked for it does not mean everyone always is. In Entra, a Conditional Access policy that requires MFA for this app makes sure of it (Entra ID P1 or P2); security defaults ask regular users only when Microsoft thinks it is needed.

## 6. A first customer

In the console:

1. Create an organization, such as `acme`. It may use hostnames under `acme.tunnel.example.com` without verifying a domain.
2. If you want people to sign in, set up the organization's identity provider first, on its Sign-in page. If the customer uses Entra, they register an app in their own tenant as in [Microsoft Entra ID](#microsoft-entra-id), with two Web redirect URIs: `https://auth.example.com/auth/callback` for their users, and `https://console.example.com/callback` for their admins. The page lists both.
3. Under Resources, choose **Publish a service**. For a network without a connector it starts with that: name the place, such as `office`, and run the command it shows on a machine there, either:
   - with Docker, as `docker run` or with Compose; see [Connector in Docker](#connector-in-docker);
   - or with `st`: on Linux, install the binary from the GitHub release (check it against `SHA256SUMS`, or [its signature](../README.md#releases)), enroll it, and run it as a service with `deploy/systemd/securetunnel-connector.service`. On Windows or a Mac, enroll it the same way and run `st connector -state-dir DIR`.
4. Say what to publish, where it is in that network, and who can open it; see [Who can open a service](#who-can-open-a-service). The first part of its public address follows the name you give it; choose the domain next to it, either the included one, as in `app.acme.tunnel.example.com`, or one you verified under **Domains**. You can change the name and the address later. The page then checks through the connector whether it answers. If not, it says why, and fixes a wrong protocol or a self-signed certificate with one click.
5. On the Edges page and under Sites and connectors, the Config column should say Up to date. Behind means an edge or connector has not picked up the latest change; Rejected the latest shows why it refused it.

### A customer's own domain

Without this, services use the included names, such as `app.acme.tunnel.example.com`. For names such as `app.apps.acme.com`, add `apps.acme.com` under **Domains**. The page shows two records to create at the customer's DNS provider:

| Type | Name | Value | For |
| --- | --- | --- | --- |
| TXT | `_securetunnel-challenge.apps.acme.com` | As shown on the page | Proves that the domain is theirs. Keep it; see below |
| CNAME | `*.apps.acme.com` | `edge.example.com` | Leads every name under it to the edge. Keep it; without it, nothing under the domain opens |

The page checks both every few seconds while it is open, verifies the domain as soon as the TXT record is there, and says where a name leads if that is not the edge. Good to know:

- **Keep the TXT record.** Whenever the server starts, it checks the TXT record of every verified domain again. If the record is gone, the domain is no longer verified and the services under it stop opening, an alert opens, and the Domains and Resources pages say so. Put the record back, and they return by themselves within about five minutes, or at once when someone who may edit has the Domains page open. If DNS cannot be reached, nothing is turned off; the server keeps trying.
- Versions up to v0.1.16 said that the TXT record could go. Before you update from one of those, check that every domain still has it: `dig +short TXT _securetunnel-challenge.apps.acme.com`.
- The names must lead straight to the edge. At Cloudflare, set the record to **DNS only** (the gray cloud).
- `*.apps.acme.com` does not include `apps.acme.com` itself. If a service uses that name, it needs a record of its own. Many providers refuse a CNAME on a domain itself, such as `acme.com`; use an A record to the edge's address there, plus an AAAA record if it has IPv6.
- A CAA record on the domain must allow `letsencrypt.org`.
- The edge gets a certificate for each name once it leads there, usually within a minute. If a name was published long before its DNS record existed, open the Domains page: it has the control plane's own edge try again, at once or after a few minutes.

### Who can open a service

The Access page lists every service with who can open it. **Simple**, the default, has two switches that work alone or together:

- **Ask people to sign in**, on for every new service: everyone in the organization, or only the email addresses and domains you list.
- **Only allow certain addresses**, such as the office. From anywhere else people get "No access - 403 forbidden" at once, without being asked to sign in. Use public addresses, because that is what the edge sees; Add mine fills in yours.

With both off, anyone on the internet can open it, and the console says so.

**Advanced** adds groups, service tokens and Cedar policies for the whole organization. Simple keeps such settings and says that they are there. No policy can let in an address that the service itself does not allow.

### One rule for several customers

Under Provider, **Policy templates** holds rules that you write once. Choose what it does, **No guests or PINs**, **Only from certain addresses** or your own rule in Cedar, and which organizations it is for: some, or all of them, also new ones. A change applies everywhere within a second.

- A template can only keep people out, never let them in. An organization sees it on its Access page and cannot change it or turn it off.
- Try it before you save: below the form, choose an organization and a service. A wrong address list locks everyone out of their services at every organization it is for. The console stays open, so you can turn the template off there.
- **Only from certain addresses** can also use each organization's own office addresses, which you fill in next to its name. Where they are missing the template does not apply, and the console says so. You cannot empty them while a template uses them. They need to be fixed public addresses; people at home are kept out too, unless they use a VPN through the office. Add your own office as well, or you cannot open the services yourself.
- It covers services with sign-in. A public service is not covered, and an organization's operators can make a service public.
- Services, groups and tokens have other names at every organization, so a rule that names one does nothing for the others.

### Signing someone out

**Sign out everywhere**, under Users, ends everything a person has open within a second: pages, downloads, remote desktops and other live connections in any tab, `st access` connections, and the console if they are an admin of that organization. A page that is already on their screen stays there until they click something. When they come back:

- They have to sign in at the identity provider again, also if they still have a session there. This holds for each browser they use.
- The app no longer knows them in that browser: its cookies, storage and cache for that address are gone. Cookies that an app sets for a whole domain, such as `.acme.com`, stay, because other websites use those too.

Good to know:

- To keep someone out, also block their account at the identity provider. Signing out does not stop a person who knows their password.
- Google does not let other services ask for the password again. It shows its list of accounts, and may let someone pick theirs without a password.
- In Entra, add the optional claim `auth_time` to the ID token (App registrations, your app, Token configuration). SecureTunnel then also checks that Microsoft really asked, and refuses the sign-in if not.

### PIN

For a service that many people without an account may open, such as a menu or a notice board, set a **PIN** where you choose who can open it. The sign-in page then asks for it, next to signing in with an account.

- Everyone with the PIN gets in, and you cannot see who they are: the Users page and the access log show "PIN visitor", with their address in the log. For a few people you know, use guests instead.
- It opens only that service. Let **Generate PIN** choose it, and note it down, because it is not shown again.
- After 20 wrong PINs an hour from one address, or 100 for the service, nobody there can enter the PIN until an hour has passed. The organization's Audit log shows them as `user.login.failed`.
- Change the PIN when someone should no longer have it. Everyone who used the old one is signed out within seconds.
- To keep PINs and guests out of a whole organization, add this policy under Advanced: `forbid (principal is User, action, resource) when { principal.guest };`

### UDP services

Choose **A UDP service** under Publish for a VPN, a phone system or a game server. UDP has no sign-in: the service gets an open port on every edge, and you can only limit it to certain addresses. So publish only services that check their clients themselves, as WireGuard does.

1. Publish it with its address in the network and the port on the edges, such as `51820`.
2. Add the port to `ports` in the Compose file on the server, as `"51820:51820/udp"`, and run `docker compose up -d`. This interrupts your services for a moment.
3. Open the port for UDP in the server's firewall, and at your VPS provider if it has a firewall too.
4. Try it with the program itself. The console cannot tell whether a UDP service answers, only that the connector is ready to send to it.

Update the connector first: before v0.1.13 it does not know UDP.

### Guests

To let in someone without an account at the customer, such as a supplier, enter their email address under **Guests** when you publish or edit the service. A domain, such as `supplier.com`, lets in everyone with an address there. They choose **Get a code by email** on the sign-in page and enter the code they get.

- This needs a mail server: set up `smtp:` in `server.yaml` (see the comments there) and restart. Without it, the console does not offer guests.
- Guests get only into the services that list them. Take someone off the list, and they are out within seconds.
- A code replaces your identity provider's checks, such as MFA. Give employees an account instead, and list guests only on services where that is fine.
- No code arrived? The organization's Audit log shows `user.code.sent` or `user.code.failed` with the reason. If it shows neither, the address is not on the list of that service.
- Upgrade remote edges first. Edges before this version do not let guests in.

### Connector in Docker

The image that runs the control plane also runs connectors. The console's enroll panel gives one `docker run` command, or a `compose.yaml` (also in `deploy/connector-compose.yml`), with the token, the server and the CA pin filled in and the image of the control plane's version. On its first start the connector enrolls and keeps what that gives it in the volume; every later start, the same command, only runs it, and the spent token is ignored. `docker ps` shows it healthy while it has a tunnel to the edge.

What it can reach, the targets of its resources:

- Machines on the network, such as `192.168.1.10:443`, from Docker's default network.
- Other containers: put the connector on their Docker network and use the container name, such as `app:8080`.
- Services on the Docker host itself: `127.0.0.1` is the container, not the host. Use the host's own address, such as `192.168.1.10:8080`, and let the service listen on it; on Docker Desktop, `host.docker.internal` works too.

The connector only dials out, so it needs no published ports; see the next section for what the network must let through. Each connector on a host needs its own name and volume. To upgrade, pull the new image and recreate the container (`docker compose pull && docker compose up -d`); the volume keeps it enrolled. To enroll it again after you removed it in the console, add it there again, remove the old container and run the new command; the volume may stay. The volume holds the connector's private key: anyone who copies it can act as that connector until you revoke it in the console.

### Firewall rules for a connector

A connector only makes outgoing connections: no inbound rules, no port forwarding. Many networks allow all outgoing traffic and need nothing; otherwise allow:

| From the connector to | Port | For |
| --- | --- | --- |
| The edge (`edge.example.com`) | 443/udp | The tunnels, over QUIC |
| The edge | 443/tcp | The tunnels, when UDP does not get through |
| Every other edge, by the address on the Edges page | 443/udp and 443/tcp | The same, if you run [a second edge](#a-second-edge) |
| The API (`cp.example.com`, or `api.` under your domain after the quick setup) | 9443/tcp | Enrolling, configuration and certificate renewal, all the time |
| `ghcr.io` and `pkg-containers.githubusercontent.com` | 443/tcp | Downloading the Docker image |

It also needs DNS, the right time (usually NTP, 123/udp), and access to the services it publishes when those are in another VLAN or have their own firewall. IPv4 is enough, as long as the server's names have an A record.

Turn off TLS inspection for the edge and the API. The connector trusts only your own server's CA, so it refuses a connection that a firewall decrypts and signs again. These connections also always use post-quantum key exchange (ML-KEM-1024), which some firewalls cannot inspect: FortiGate, for example, can break them with flow-based inspection. Exclude both addresses from inspection there.

Each connector keeps one tunnel to each edge, so one tunnel with a single edge. When it drops, the connector sets it up again by itself, and requests wait up to 5 seconds for it. For redundancy, add a second connector on another machine in the same site: the edge then uses both, and passes over one that cannot reach a service.

### Larger UDP buffers

QUIC asks for UDP buffers of 7 MiB, and Linux usually allows much less. The log then says `failed to sufficiently increase receive buffer size`. The tunnel works, but large or fast transfers can be slower. To raise the limit for good, run this on the connector's machine and on the server, not in a container; in an LXC container, do it on its host:

```bash
sudo tee /etc/sysctl.d/99-securetunnel.conf <<'CONF'
net.core.rmem_max=7500000
net.core.wmem_max=7500000
CONF
sudo sysctl --system
sysctl net.core.rmem_max net.core.wmem_max   # shows the new values
```

Then restart what runs there, because the buffers are set when it starts: `docker restart st-office-connector` for a connector, and `docker compose restart securetunnel` in `/opt/securetunnel` on the server, which interrupts your services for a moment. Only QUIC (443/udp) uses these buffers.

### A second edge

With one server, everything is away when that server is. A second edge on a server of its own, preferably at another provider or location, keeps published services reachable. Each connector then keeps a tunnel to both edges, and both have all certificates and settings.

What it covers, and what not:

| The server that is down | What goes on | What does not |
| --- | --- | --- |
| The second edge | Everything, through the first | Open WebSockets, SSH sessions and downloads that went through it break and have to start again |
| The first server | Services without sign-in, and people who are already signed in to a service, through the second | Signing in, PINs, guest codes, the console, changes, and new certificates. They run on the first server only |

Both edges are in DNS at the same time and share the work. When one is down, browsers go on to the other address by themselves, mostly within seconds. Some other programs try only one address, and fail until they look the name up again.

You need:

- A public Linux server with a fixed IP address and Docker. It holds the private keys of all your certificates, so protect it like the first.
- Its firewall lets in 443/tcp, 443/udp and 80/tcp, and the port of each public TCP and UDP service. The first server lets it in on 9443/tcp.
- Customers' networks that limit outgoing traffic allow the new address too: see [Firewall rules for a connector](#firewall-rules-for-a-connector).
- The control plane, and then all connectors, on version 0.1.19 or later. Older connectors know only the first edge, so half of the visitors would find their services unavailable.

Then:

1. On the **Edges** page choose **New edge** and give a name and the public IP address of the new server.
2. Save the Compose file it shows as `compose.yaml` on the new server and run `docker compose up -d`. The file is also in `deploy/edge-compose.yml`. Without Docker, use the commands on the second tab and `deploy/systemd/securetunnel-edge.service`.
3. Wait until the edge says **Ready**: it runs, it has the certificates, and every connector that is online has a tunnel to it. The page names the connectors that do not. **Do not change DNS before that.**
4. Under **DNS**, the page then shows the records to add. First, if `*.st.example.com` covers the API, give `api.st.example.com` a record of its own with only the first server's address: connectors and edges get their settings there, and the second edge cannot answer. Then add the new address next to the existing one, so `*.st.example.com` has two A records. The same goes for the edge, sign-in and console names if they have records of their own.
5. Customers' own domains need nothing if they have the CNAME to `edge.st.example.com`. Where a customer used an A record, add the second address there.

A record with a TTL of 5 minutes or less lets you take a server out quickly.

Good to know:

- Try it: stop the second edge and open a service, then start it, wait for Ready, and stop the first server for a moment.
- Limits per visitor count at each edge separately.
- When you publish a TCP or UDP service on a port of its own, open that port in both Compose files and firewalls.
- When the second edge or a connector's tunnel to it is away for 5 minutes, you get an [alert](#7-alerts).
- To remove an edge, take its address out of DNS, wait for the TTL, and choose **Revoke** on the Edges page. When a server gets another address, change it there with **Address**.
- If your first server uses its own certificate files instead of Let's Encrypt, they are not shared. Give the second edge an `edge.yaml` with `tls.mode: files` and the same certificates; `examples/edge-enrolled.yaml` is a start.

### Changing and removing

- **A resource:** Edit on its row changes the target, site, hostname or port, and who gets in, within a second and without an outage. After a hostname change, users sign in again on the new one. The name and the type (HTTP, TCP or UDP) stay; for another, add a new resource.
- **An organization's name:** Rename next to its heading changes the display name. The short name stays: it is in hostnames and connector certificates.
- **A site:** Delete site appears once it has no active connectors and no resources. Revoke its connectors and delete or move its resources first.
- **An organization:** Delete next to its heading, for provider admins, after typing its short name. It removes everything in it, stops its connectors at once and signs its users out. Its audit history stays. It cannot be undone, so make a backup first (see below). Removing its admins' assignments in Entra is up to you or the customer.

### Who opened what

An organization's **Access log** shows who opened which service and from where, who was refused and by which rule, and what failed and why. New visits show within seconds. Requests for the same thing in the same minute are one row with a count.

The log holds personal data: email addresses, IP addresses and the paths people opened, but never the part of an address after the question mark. It is kept for 30 days. Set `access_log_days` in `server.yaml` to keep it for longer or shorter, or `-1` to keep none. A backup of the database includes it.

### Limits

Each visitor may make 6,000 requests a minute to a service, far above normal use. Signed-in users count per person, others per address. To change it, edit the service and choose another **Limit per visitor** under **Connection settings**. Signing in is limited too: 600 requests a minute from one address, enough for some 200 people at once. If more people than that start at the same moment behind one address, set `sign_in_limit` under `edge` in `server.yaml`.

### Reused connections

A new web service that you publish in the console has **Reuse connections** on: the requests of all visitors go to it over the same few connections. That suits a service that checks a cookie with every request, as most do.

Some services remember who signed in on a connection instead, such as FortiPAM. They then log people out, or into each other's accounts. Turn **Reuse connections** off for those, under **Connection settings** when you publish or edit the service. Every visitor then gets connections of their own, which costs a very busy service more. Services from before this was on by default keep the setting they had.

With it off, this goes by who signed in or used a PIN. For a service that is open to everyone, it goes by the browser's connection and address. So if a proxy or load balancer in front of the edge sends several people's requests over one connection from one address, they count as one visitor there. If the service has its own sign-in that depends on the connection, put it behind sign-in here too.

If people still end up in each other's accounts with **Reuse connections** off, the service probably tells them apart by IP address: it sees everyone come from the connector. Look for a setting to use the `X-Forwarded-For` header instead, which holds the visitor's own address, and let it trust that header only from the connector.

An HTTP load balancer in front of the edge may send several people's requests over one connection. Signed-in people are still kept apart, but visitors of a service without sign-in only by address.

## 7. Alerts

The control plane checks every minute for:

- a connector without contact for 5 minutes, or one that keeps in touch but has no tunnel to the edge, or to one of the edges (outbound 443 blocked);
- an edge without contact, or the built-in edge failing 3 health checks in a row;
- a connector that rejected its config;
- a certificate within 6 hours of expiry that has not renewed;
- an identity provider's client secret within 30 days of the date in **Secret expires** on the Sign-in page. Entra shows that date under Certificates & secrets; fill it in when you create or renew the secret.

Open alerts are on the Alerts tab of the organization and of Provider, and as a count on the Organizations overview. Each alert notifies once when it opens and once when it resolves.

Add channels under **Notifications**. Provider channels get every organization's alerts; an organization's admins can add their own channels, which get only theirs and must be public https addresses. **Send test** checks a channel; its last result is shown.

- **Microsoft Teams:** in the Teams channel, open Workflows, choose **Post to a channel when a webhook request is received**, and paste the URL it gives. Alerts arrive as cards with a link to the console.
- **Slack:** an incoming webhook URL.
- **Webhook:** JSON to your PSA or tooling: `{"event":"alert.opened","alert":{...}}`, `alert.resolved` or `alert.test`. It is signed: `X-St-Signature` is `sha256=` and the hex HMAC-SHA256, keyed with the secret shown once when you add the channel, of `X-St-Timestamp`, a dot and the body.
- **Email:** set up `smtp:` in `server.yaml` first (see the comments there); put the password in a file and mount it, or set `ST_SMTP_PASSWORD`.

For Prometheus, set `metrics_listen: "127.0.0.1:9100"` (or a private address your Prometheus reaches) and scrape `/metrics`: organizations, connectors and edges by state, open alerts by kind, certificate expiry, and requests and denials per resource on the built-in edge. It has no authentication, so never expose it.

## 8. Backups

The database holds everything, including the CA and signing keys. A backup is a consistent copy, taken while the server runs:

```bash
docker compose exec -T securetunnel st server backup -config /etc/securetunnel/server.yaml -out /backups/securetunnel-$(date +%F).db
```

Run it daily from cron (write `\%` for each `%` in a crontab), delete old copies with `find /opt/securetunnel/backups -name '*.db' -mtime +14 -delete`, and copy them off the VPS encrypted, for example with restic or age. Whoever holds a backup can impersonate the control plane and issue certificates, so store it like a private key.

To restore one, stop the server first:

```bash
docker compose stop securetunnel
docker compose run --rm securetunnel server restore -config /etc/securetunnel/server.yaml -from /backups/securetunnel-2026-01-31.db
docker compose up -d
```

`restore` checks the backup and moves the current database aside (`securetunnel.db.before-restore-...`) instead of deleting it. ACME certificates are not in the backup; the edge requests them again.

### Starting over

A reset takes the server back to where it was right after installing: no organizations, connectors, services, users, admins, settings or audit log, a new CA with new keys, and setup waiting in the browser. It takes a few seconds and stays in the same container. There are two ways:

- **In the console:** Provider (or Settings), General, **Reset this server**. Only a staff admin who is signed in can do it, not an API token, and must type the console's hostname. Setup then opens by itself.
- **On the server**, also when nobody can sign in anymore. It asks the same and prints a new setup link:

  ```bash
  cd /opt/securetunnel && docker compose exec securetunnel st server reset
  ```

  With a `server.yaml`, add `-config /etc/securetunnel/server.yaml`.

These stay: the domain, `.env` and `server.yaml`, your own backups, and the certificates of the server's own names, because Let's Encrypt issues only a few a week for the same name.

By default a copy of the old database stays in the data volume. To undo the reset, put it back:

```bash
docker compose stop securetunnel
docker compose run --rm securetunnel server restore -from /data/securetunnel-before-reset-<date>.db
docker compose up -d
```

The copy holds every secret. When you hand the server to someone else, clear **Keep a copy on the server** (`-no-copy` in the terminal): then the reset also deletes the copies of earlier resets and restores. Delete your own files in `backups` yourself.

Afterwards:

- **Connectors** have to be enrolled again. On each machine, remove the old container first, for example `docker rm -f st-office-connector`, and run the new command from the console. The old volume may stay.
- **Other edges** stop serving your services at once. Enroll them again too.
- **Microsoft Entra or another identity provider** keeps the app registration. Use the same one again; you only need a client secret whose Value you still know, or a new one.

To remove SecureTunnel altogether, run `docker compose down -v` in `/opt/securetunnel`, which deletes the data and certificates for good, and then delete the folder.

## 9. Upgrades

1. Read the release notes, and take a backup.
2. From 0.1.6 on, the control plane refuses an organization's identity provider on a private address, such as a customer's Keycloak on your own network: an organization's admin could otherwise make it connect to machines there. If you use one, set `allow_private_identity_providers: true` in `server.yaml` first. Without it, that organization cannot sign in, and the log names it at start. Your own staff sign-in may always be private.
3. Set the new version, for example `ST_VERSION=0.2` in a `.env` file next to `docker-compose.yml`, then run `docker compose pull && docker compose up -d`.
4. Check `docker compose logs` for the new version, `/v1/health`, and the Config column in the console.

With [a second edge](#a-second-edge), upgrade the first server, then the second, waiting for Ready in between. Services are away for the few seconds it takes to restart the server; with two edges, most visitors go through the other. Requests under way get 5 seconds to finish first, but WebSockets, SSH sessions and other long connections break. Connectors come back by themselves within seconds. Updating a connector goes unnoticed if its site has a second one that is online, apart from long connections: update them one at a time.

The database schema only migrates forward. To go back to an older release, restore the backup you took before upgrading. Connectors and remote edges keep working across a control plane upgrade; upgrade them afterwards, also when a release only brings a newer Go, by replacing the binary and restarting the service, or for a connector in Docker, by changing the image tag and recreating the container. Ones too old to report their config show Not reported.

## 10. When something is wrong

| Symptom | Where to look |
| --- | --- |
| The container is unhealthy | `docker compose logs`: the database, or the API port |
| No certificate | Port 80 is closed, DNS points elsewhere, or Let's Encrypt's rate limit (use the staging CA while you test) |
| A connector does not connect | Its logs; port 9443 for config, 443 for tunnels; the clock on its machine |
| A connector container is unhealthy or restarting | `docker logs` of it: no tunnel to the edge (443 out), or it could not enroll because the token was used or expired (1 hour), or the server or pin is wrong. Add the connector in the console again and start it with the new token |
| A connector logs "was removed or revoked in the console" | It runs with an identity the server no longer accepts. Add it in the console again, remove the old container and run the new command. Connectors before 0.1.15 log "connector is not active" and also need their volume removed |
| A connector is Behind | It cannot reach `cp.example.com:9443`, or it is stopped |
| An edge stays at Getting ready | The Edges page says what is missing. Connectors: their network does not allow the new address, or they are older than 0.1.19. Certificates: open that server's logs |
| Connector without a tunnel | It reaches the control plane but not the edge: outbound 443 (TCP and UDP) is blocked or inspected, or `edge.example.com` resolves wrong; see [Firewall rules for a connector](#firewall-rules-for-a-connector) |
| "Too many requests - 429" | The Access log shows who and for which service. If it is normal use of a busy app, edit the service and raise its limit per visitor. If the log shows one address, such as `172.17.0.1`, for everyone, the edge does not see real addresses, and visitors without sign-in share one limit |
| Sometimes 502 bad gateway | The organization's Access log, with Show set to Failed: each row names the service and the reason |
| A service on HTTPS gives 502, or the console says the secure connection fails | The connector reaches it, but TLS with it fails. Accept a self-signed certificate, which also allows the older encryption of older devices. If the server wants a particular name, set Server name in the service's settings |
| Large transfers are slow, or the log mentions the receive buffer size | See [Larger UDP buffers](#larger-udp-buffers) |
| A notification channel failed | Its last error is under Notifications. Teams: the workflow was deleted or turned off. Organization channels refuse private addresses and redirects |
| A connector Rejected the latest | The reason is in the console; usually a target outside its allowlist or a bad address |
| Staff cannot sign in | Make a link with `st server setup-link` ([Quick setup](#quick-setup)) and enter the identity provider's settings again |
| Sign-in loops or fails | The redirect URI at the identity provider, and `auth_url` / `console_url` matching DNS |

Run with `-debug` for more detail: add it to `command` in `docker-compose.yml`.

## Pilot checklist

- [ ] DNS for the edge, API, auth, console and wildcard names points at the VPS
- [ ] 443/tcp, 443/udp, 80/tcp and 9443/tcp are open
- [ ] Real Let's Encrypt certificates (staging `ca:` removed)
- [ ] Staff sign in through your identity provider; `bootstrap-admin` token deleted
- [ ] Your identity provider requires MFA of all staff
- [ ] At least one organization, site, connector and resource working end to end
- [ ] Every edge and connector shows Up to date
- [ ] Daily backups, copied off the VPS encrypted; one restore tried
- [ ] The release version is pinned in `.env`, and the upgrade steps were read
