#!/bin/sh
# Installs SecureTunnel on this server with Docker Compose, then prints a
# one-time link to set it up in the browser:
#
#   curl -fsSL https://raw.githubusercontent.com/THeuker/securetunnel/main/deploy/install.sh -o install.sh
#   sudo sh install.sh
#
# It asks for one thing, your domain. To skip the questions, set ST_DOMAIN,
# and ST_YES=1 to go on despite warnings. ST_DIR changes the folder
# (/opt/securetunnel) and ST_VERSION the image version. It installs no
# other software and changes nothing outside its folder and Docker.
set -eu

dir=${ST_DIR:-/opt/securetunnel}
domain=${ST_DOMAIN:-}
version=${ST_VERSION:-0.1}

say() { printf '%s\n' "$*"; }
fail() { printf '\nStopped: %s\n' "$*" >&2; exit 1; }

# ask reads from the terminal, also when the script itself comes from a pipe.
ask() {
	printf '%s' "$1" >&2
	{ read -r answer </dev/tty; } 2>/dev/null || fail "there is no terminal to answer on; set ST_DOMAIN, and ST_YES=1 to skip the warnings"
	printf '%s' "$answer"
}
go_on() {
	[ "${ST_YES:-}" = 1 ] && return 0
	case $(ask 'Go on anyway? [y/N] ') in y | Y | yes) ;; *) fail 'nothing was changed' ;; esac
}

[ "$(id -u)" = 0 ] || fail 'run this as root: sudo sh install.sh'
command -v docker >/dev/null || fail 'Docker is not installed. See https://docs.docker.com/engine/install/ and run this again'
docker compose version >/dev/null 2>&1 || fail 'the Docker Compose plugin is missing. See https://docs.docker.com/compose/install/linux/'
docker info >/dev/null 2>&1 || fail 'Docker is not running'
for f in docker-compose.yml compose.yaml server.yaml .env; do
	[ ! -e "$dir/$f" ] || fail "$dir/$f exists, so SecureTunnel is installed here already. To update it: cd $dir && docker compose pull && docker compose up -d"
done

if command -v ss >/dev/null; then
	for port in 80 443 9443; do
		[ -z "$(ss -ltnH "sport = :$port" 2>/dev/null)" ] || fail "port $port is in use by another program (see: ss -ltnp)"
	done
fi

if [ -z "$domain" ]; then
	say 'SecureTunnel puts everything under one domain, such as st.example.com.'
	say 'Create one DNS record for it first, pointing at this server:'
	say
	say '  *.st.example.com   A   <the address of this server>'
	say
	domain=$(ask 'Your domain, without the *: ')
fi
domain=$(printf '%s' "$domain" | tr 'A-Z' 'a-z' | sed 's/^\*\.//; s/\.$//')
printf '%s' "$domain" | grep -Eq '^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]*[a-z0-9])?$' || fail "\"$domain\" is not a domain name"

# Certificates only work once the names lead here, and Let's Encrypt limits
# failed attempts, so check before the first start.
say "Checking the DNS of $domain"
here=$(ip -o addr show scope global 2>/dev/null | awk '{ sub("/.*", "", $4); print $4 }')
warned=
for name in console auth edge api app.example; do
	addrs=$(getent ahosts "$name.$domain" 2>/dev/null | awk '{ print $1 }' | sort -u)
	[ -n "$addrs" ] || fail "$name.$domain has no address yet. Create the record *.$domain, wait a few minutes and run this again"
	[ -n "$here" ] || continue
	for a in $addrs; do
		printf '%s\n' "$here" | grep -Fqx "$a" || warned="$name.$domain is at $a, which is not an address of this server"
	done
done
if [ -n "$warned" ]; then
	say "Note: $warned."
	say 'That is fine when your hosting provider maps a public address to this server. Otherwise, correct the record first.'
	go_on
fi

mkdir -p "$dir"
cd "$dir"
install -d -o 65532 -g 65532 -m 700 backups
cat >.env <<END
# Every address follows from this: console, auth, edge and api under it,
# and <organization>.$domain for apps.
ST_DOMAIN=$domain
ST_VERSION=$version
# Optional: where Let's Encrypt can write about problems.
ST_ACME_EMAIL=${ST_ACME_EMAIL:-}
END
cat >docker-compose.yml <<'END'
# SecureTunnel: the control plane with a built-in edge, set up from .env.
# For settings beyond that, add a server.yaml (docs/pilot.md).
services:
  securetunnel:
    image: ghcr.io/theuker/securetunnel:${ST_VERSION:-0.1}
    restart: unless-stopped
    environment:
      ST_DOMAIN: ${ST_DOMAIN:?set it in .env}
      ST_ACME_EMAIL: ${ST_ACME_EMAIL:-}
    ports:
      - "443:443/tcp"
      - "443:443/udp"          # QUIC from connectors
      - "80:80/tcp"
      - "9443:9443/tcp"        # API: connectors and edges enroll here
      # Public TCP resources listen on their own port: add each one here.
    volumes:
      - data:/data
      - ./backups:/backups
    read_only: true
    tmpfs: [/tmp]
    security_opt: ["no-new-privileges:true"]
    cap_drop: [ALL]
    cap_add: [NET_BIND_SERVICE]
    logging:
      driver: json-file
      options: { max-size: "20m", max-file: "5" }

volumes:
  data:
END

say 'Starting SecureTunnel'
docker compose pull -q || fail "the image could not be downloaded. The files are in $dir; try again there with: docker compose up -d"
docker compose up -d
n=0
until docker compose exec -T securetunnel st health >/dev/null 2>&1; do
	n=$((n + 1))
	[ "$n" -lt 30 ] || fail "it did not start. See: cd $dir && docker compose logs"
	sleep 2
done

if command -v curl >/dev/null; then
	say 'Waiting for the certificate of the console'
	n=0
	until curl -fsS -o /dev/null --max-time 5 "https://console.$domain/setup" 2>/dev/null; do
		n=$((n + 1))
		if [ "$n" -ge 30 ]; then
			say "It is not there yet. If the link below does not open in a few minutes, check that ports 80 and 443 are open, and see: cd $dir && docker compose logs"
			break
		fi
		sleep 2
	done
fi
say
docker compose exec -T securetunnel st server setup-link
