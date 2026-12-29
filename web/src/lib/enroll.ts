import type { EnrollmentToken } from '@/api/types.gen'

export const IMAGE = 'ghcr.io/theuker/securetunnel'

// imageTag is the image that matches the control plane: "v0.1.2" is
// "0.1.2". A development build has no released image, so it gets latest.
export function imageTag(version?: string): string {
  const m = /^v(\d+\.\d+\.\d+)$/.exec(version ?? '')
  return m ? m[1] : 'latest'
}

function server(tok: EnrollmentToken, fallback?: string) {
  return tok.server || fallback || 'https://<control plane>:9443'
}

// enrollCommands are what to run on the new machine without Docker.
export function enrollCommands(kind: 'connector' | 'edge', tok: EnrollmentToken, fallback?: string): string[] {
  const dir = tok.name + '-state'
  return [
    `st ${kind} enroll -server ${server(tok, fallback)} -token ${tok.token} -ca-sha256 ${tok.ca_sha256} -dir ${dir}`,
    `st ${kind} -state-dir ${dir}`,
  ]
}

// containerName names a connector's container and volume: one per
// connector, so several fit on one host.
export function containerName(site: string, tok: EnrollmentToken) {
  return `st-${site}-${tok.name}`
}

// dockerRun enrolls the connector on its first start and runs it from then
// on; the volume keeps its identity, and the spent token is ignored after.
export function dockerRun(site: string, tok: EnrollmentToken, fallback?: string, version?: string): string {
  const n = containerName(site, tok)
  return (
    `docker run -d --name ${n} --restart unless-stopped -v ${n}:/data -e ST_ENROLL_TOKEN=${tok.token} ` +
    `${IMAGE}:${imageTag(version)} connector -state-dir /data -server ${server(tok, fallback)} -ca-sha256 ${tok.ca_sha256}`
  )
}

// composeFile is the same connector as a Compose service, hardened: the
// connector needs no privileges and writes only to its volume.
export function composeFile(site: string, tok: EnrollmentToken, fallback?: string, version?: string): string {
  return `services:
  ${containerName(site, tok)}:
    image: ${IMAGE}:${imageTag(version)}
    command: ["connector", "-state-dir", "/data"]
    environment:
      ST_SERVER: ${server(tok, fallback)}
      ST_CA_SHA256: ${tok.ca_sha256}
      ST_ENROLL_TOKEN: ${tok.token}
    volumes:
      - state:/data
    restart: unless-stopped
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    logging:
      driver: json-file
      options: { max-size: 10m, max-file: "3" }
volumes:
  state:`
}

// edgeComposeFile is an edge on a server of its own. Like the connector it
// enrolls on its first start; its config and certificates come from the
// control plane. It opens the ports of public TCP and UDP services too.
export function edgeComposeFile(tok: EnrollmentToken, fallback?: string, version?: string): string {
  const https = /:(\d+)$/.exec(tok.address ?? '')?.[1] ?? '443'
  const ports = [`${https}:443/tcp`, `${https}:443/udp`, '80:80/tcp', ...(tok.ports ?? []).map((p) => `${p.split('/')[0]}:${p}`)]
  return `services:
  edge:
    image: ${IMAGE}:${imageTag(version)}
    command: ["edge", "-state-dir", "/data"]
    environment:
      ST_SERVER: ${server(tok, fallback)}
      ST_CA_SHA256: ${tok.ca_sha256}
      ST_ENROLL_TOKEN: ${tok.token}
    ports:
${ports.map((p) => `      - "${p}"`).join('\n')}
    volumes:
      - state:/data
    restart: unless-stopped
    read_only: true
    cap_drop: [ALL]
    cap_add: [NET_BIND_SERVICE]
    security_opt: ["no-new-privileges:true"]
    logging:
      driver: json-file
      options: { max-size: 20m, max-file: "5" }
volumes:
  state:`
}
