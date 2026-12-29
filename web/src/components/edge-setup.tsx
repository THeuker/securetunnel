import { Circle, CircleCheck, Loader2 } from 'lucide-react'
import type { Edge, EdgesDNS, EnrollmentToken } from '@/api/types.gen'
import { RecordToAdd } from '@/components/domain-dns'
import { SecretPanel } from '@/components/common'
import { useGet } from '@/lib/api'
import { readiness, recordsFor } from '@/lib/edges'
import { edgeComposeFile, enrollCommands } from '@/lib/enroll'
import { absolute } from '@/lib/format'
import { useSession } from '@/lib/session'

// EdgeEnrollPanel shows how to run a new edge, and follows it until visitors
// may be sent to it.
export function EdgeEnrollPanel({ token, edge, onDone }: { token: EnrollmentToken; edge?: Edge; onDone: () => void }) {
  const { settings } = useSession()
  const extra = token.ports?.length ? `, and ${token.ports.join(', ')} for your public TCP and UDP services` : ''
  return (
    <SecretPanel
      title={`Run ${token.name} on its own server`}
      description={`Its firewall must let in 443 (TCP and UDP) and 80${extra}, and the server must reach this one on port 9443. This works once, until ${absolute(token.expires_at)}. Do not change DNS yet.`}
      variants={[
        { label: 'Docker Compose', note: 'Save it as compose.yaml on the new server and run docker compose up -d.', lines: [edgeComposeFile(token, settings.server, settings.version)] },
        { label: 'Without Docker', note: 'Install st from the GitHub release, then run both commands. The pilot guide shows how to keep it running as a service.', lines: enrollCommands('edge', token, settings.server) },
      ]}
      status={
        <ul role="status" className="space-y-1.5 text-sm">
          {readiness(edge).map((s, i) => (
            <li key={i} className="flex items-start gap-2">
              {s.done ? <CircleCheck aria-label="Done" className="mt-0.5 size-4 shrink-0 text-graphite-code" /> : <Loader2 aria-label="Waiting" className="mt-0.5 size-4 shrink-0 animate-spin text-graphite-muted" />}
              <span className="min-w-0">{s.text}</span>
            </li>
          ))}
          {edge?.ready && <li className="pt-1">{token.name} is ready. Add it to DNS as shown at the bottom of this page.</li>}
        </ul>
      }
      onDone={onDone}
    />
  )
}

const inWords = { in: 'gets visitors', partly: 'gets visitors for some names', out: 'gets no visitors yet' } as Record<string, string>

// EdgesInDNS says which edges visitors reach, and what to add for those that
// are ready.
export function EdgesInDNS({ edges }: { edges: Edge[] }) {
  const several = edges.some((e) => !e.builtin && e.status === 'active' && e.address)
  const dns = useGet<EdgesDNS>(several ? '/edges/dns' : null, { refetchInterval: 10_000 })
  if (!several || !dns.data) return null
  const d = dns.data
  const byName = new Map(edges.map((e) => [e.name, e]))
  const todo = d.edges.filter((e) => e.state !== 'in')
  const ready = todo.filter((e) => byName.get(e.name)?.ready)
  return (
    <section aria-labelledby="edges-dns" className="mt-10 max-w-3xl">
      <h2 id="edges-dns" className="text-lg font-semibold">
        DNS
      </h2>
      <p className="mt-1 text-sm text-muted-foreground">A name with the addresses of several edges leads to all of them. When one is down, browsers go on to the next.</p>
      <ul className="mt-4 space-y-1.5 text-sm">
        {d.edges.map((e) => (
          <li key={e.name} className="flex items-start gap-2">
            {e.state === 'in' ? <CircleCheck aria-hidden className="mt-0.5 size-4 shrink-0 text-primary" /> : <Circle aria-hidden className="mt-0.5 size-4 shrink-0 text-muted-foreground" />}
            <span>
              {e.name} {inWords[e.state]}.{e.state !== 'in' && !byName.get(e.name)?.ready && ' Wait until it is ready before you add it.'}
            </span>
          </li>
        ))}
      </ul>
      {d.api_exposed && (
        <p role="alert" className="mt-4 text-sm text-destructive">
          {d.api} also leads to another edge. Connectors enroll and get their settings there, and only the first server can answer. Give it a record of its own, as below.
        </p>
      )}
      {d.api && (d.api_exposed || ready.length > 0) && (
        <div className="mt-6 space-y-3 text-sm">
          <p>
            <span className="font-medium">First keep the API on the first server.</span> Skip this if {d.api} already has a record of its own.
          </p>
          <RecordToAdd record={{ type: d.api_address?.includes(':') ? 'AAAA' : 'A', name: d.api, value: d.api_address ?? '' }} />
        </div>
      )}
      {ready.map((e) => (
        <div key={e.name} className="mt-6 space-y-3 text-sm">
          <p>
            <span className="font-medium">Then send visitors to {e.name} too.</span> Add these next to the records that are there; do not replace those.
          </p>
          {recordsFor(d, e).map((r) => (
            <RecordToAdd key={r.name + r.value} record={r} />
          ))}
        </div>
      ))}
    </section>
  )
}
