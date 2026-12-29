import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { CircleCheck, ExternalLink, Loader2, TriangleAlert } from 'lucide-react'
import type { Resource, ResourceCheck } from '@/api/types.gen'
import type { Scope } from '@/App'
import { ActionError, CopyButton, Mono } from '@/components/common'
import { AddressNotice, useAddress } from '@/components/domain-dns'
import { Button } from '@/components/ui/button'
import { describeAccess } from '@/lib/access'
import { labelOf } from '@/lib/services'
import { api, enc, useChange } from '@/lib/api'
import { isLoopback } from '@/lib/target'

export interface Advice {
  title: string
  text: string
  fix?: { label: string; change: Partial<Resource> }
}

export function advice(r: Resource, c: ResourceCheck): Advice {
  switch (c.result) {
    case 'certificate':
      return {
        title: 'It answers, but its certificate is not trusted',
        text: 'That is normal for devices with a self-signed certificate. If you accept it, traffic stays encrypted, but nothing checks that it really is this device.',
        fix: { label: 'Accept its certificate', change: { insecure_skip_verify: true } },
      }
    case 'wants_https':
      return { title: 'It wants HTTPS', text: 'Your service answers, but only over HTTPS.', fix: { label: 'Use HTTPS', change: { scheme: 'https' } } }
    case 'wants_http':
      return { title: 'It does not speak HTTPS', text: 'Your service answers with plain HTTP. The public address keeps its HTTPS.', fix: { label: 'Use HTTP', change: { scheme: 'http' } } }
    case 'tls': {
      const title = 'The connector reaches it, but the secure connection fails'
      const detail = c.detail ?? ''
      if (/parse certificate/i.test(detail)) return { title, text: 'Its certificate is damaged or not made to the standard. Create a new one on the device.' }
      if (/handshake failure|protocol version/i.test(detail))
        return r.insecure_skip_verify
          ? { title, text: 'It has no encryption in common with us, even with the older kinds allowed. Look for a firmware update, or for a TLS setting on the device.' }
          : {
              title,
              text: 'It seems to support only older encryption, as some devices do. If you allow it, we no longer check its certificate either, so nothing proves that it really is this device.',
              fix: { label: 'Allow older encryption', change: { insecure_skip_verify: true } },
            }
      if (/deadline|timeout/i.test(detail)) return { title, text: 'It accepts the connection, but does not answer. Check that the service on this port is healthy.' }
      return { title, text: 'It breaks off the TLS handshake. It may expect a particular server name: the one in the address you use for it in your network. Set that under Change the settings.' }
    }
    case 'no_answer':
      return { title: 'The connector reaches it, but it does not answer', text: 'It accepts the connection, but sends no web page back. Check the port, and that the service is healthy.' }
    case 'old_connector':
      return { title: 'The connector is too old for UDP', text: `Update the connector in ${r.site}. Your service starts working as soon as it is back.` }
    case 'no_connector':
      return { title: `No connector is online in ${r.site}`, text: 'Your service is published, and starts working as soon as the connector there is back.' }
    default:
      return {
        title: `The connector cannot reach ${r.target}`,
        text: isLoopback(r.target)
          ? 'If the connector runs in Docker, this address means the container itself. Use the machine’s own address, such as 192.168.1.10.'
          : /refused/i.test(c.detail ?? '')
            ? 'The machine is there, but nothing listens on that port. Check the port, and that the service accepts connections from other machines.'
            : 'Check the address, that the service runs, and that no firewall is between it and the connector.',
      }
  }
}

// Results after which there is nothing more to find out.
const SETTLED = ['ok', 'udp', 'unavailable']

// ServiceCheck tells whether a service that was just saved really answers,
// through its connector, and fixes the common mistakes with one click.
export function ServiceCheck({ scope, resource: r, onEdit, onChanged }: { scope: Scope; resource: Resource; onEdit: () => void; onChanged: (r: Resource) => void }) {
  const path = `${scope.base}/resources/${enc(r.name)}`
  const [since] = useState(() => Date.now())
  const q = useQuery({
    queryKey: ['check', path, r.target, r.scheme, r.site, r.insecure_skip_verify, r.server_name],
    queryFn: () => api<ResourceCheck>('POST', `${path}/check`),
    staleTime: 0,
    refetchInterval: (s) => (s.state.data && SETTLED.includes(s.state.data.result) ? false : s.state.data?.result === 'pending' ? 1000 : 4000),
  })
  const fix = useChange((change: Partial<Resource>) => api<Resource>('PUT', path, { ...r, ...change }), [`${scope.base}/resources`])
  const c = q.data
  const address = useAddress(scope, r)
  const waiting = q.isPending || (c?.result === 'pending' && q.dataUpdatedAt - since < 20_000)
  const bad = !waiting && !!c && !SETTLED.includes(c.result)
  const a = bad ? advice(r, c) : null
  const { who, from } = describeAccess(r)
  const lost = !waiting && !bad && !q.isError && address.problem
  const tcp = r.type === 'tcp'
  const port = r.target.slice(r.target.lastIndexOf(':') + 1)
  const commands = !tcp || !r.hostname ? [] : port === '22' ? [`ssh -o ProxyCommand="st access tcp %h" USER@${r.hostname}`] : [`st access tcp ${r.hostname} -listen 127.0.0.1:1${port.padStart(4, '0').slice(-4)}`]
  return (
    <section aria-label={`Is ${labelOf(r)} working?`} className="rounded-lg border bg-card p-5">
      <div role="status" className="flex items-start gap-3">
        {waiting ? <Loader2 aria-hidden className="mt-0.5 size-5 shrink-0 animate-spin text-muted-foreground" /> : a || q.isError || lost ? <TriangleAlert aria-hidden className="mt-0.5 size-5 shrink-0 text-warning" /> : <CircleCheck aria-hidden className="mt-0.5 size-5 shrink-0 text-success" />}
        <div className="min-w-0">
          <p className="font-semibold">{waiting ? `Checking whether ${labelOf(r)} answers` : a ? a.title : q.isError ? 'The check did not work' : lost ? `${labelOf(r)} answers, but its public address does not work yet` : c?.result !== 'ok' ? `${labelOf(r)} is published` : `${labelOf(r)} is working`}</p>
          <p className="mt-1 text-sm text-muted-foreground">
            {waiting ? 'We reach for it through your connector.' : a ? a.text : q.isError ? q.error.message : c?.result === 'unavailable' ? 'Open it to see whether it answers.' : c?.result === 'udp' ? 'Your connector is ready to send to it. UDP does not tell whether anything answers, so try it with your program.' : 'We reached it through your connector.'}
          </p>
          {a && c?.detail && <p className="mt-2 font-mono text-xs break-words text-muted-foreground">{c.detail}</p>}
        </div>
      </div>
      <ActionError error={fix.error} />
      <AddressNotice scope={scope} address={address} />
      {bad && (
        <div className="mt-4 flex flex-wrap gap-2 pl-8">
          {a?.fix && (
            <Button size="sm" disabled={fix.isPending} onClick={() => fix.mutate(a.fix!.change, { onSuccess: onChanged })}>
              {a.fix.label}
            </Button>
          )}
          <Button size="sm" variant="outline" onClick={onEdit}>
            Change the settings
          </Button>
        </div>
      )}
      <dl className="mt-5 grid grid-cols-[max-content_minmax(0,1fr)] gap-x-6 gap-y-2 border-t pt-5 text-sm">
        <dt className="text-muted-foreground">Address</dt>
        <dd className="flex flex-wrap items-center gap-2">
          {r.hostname ? (
            tcp ? (
              <Mono>{r.hostname}</Mono>
            ) : (
              <a href={`https://${r.hostname}`} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1.5 font-mono text-[0.8125rem] break-all text-primary underline-offset-4 hover:underline">
                {r.hostname}
                <ExternalLink aria-hidden className="size-3.5 shrink-0" />
                <span className="sr-only">(opens in a new tab)</span>
              </a>
            )
          ) : (
            <span>
              {r.type === 'udp' ? 'UDP port' : 'Port'} {r.listen_port} on every edge
            </span>
          )}
          {r.hostname && <CopyButton text={tcp ? r.hostname : `https://${r.hostname}`} />}
        </dd>
        <dt className="text-muted-foreground">Who</dt>
        <dd>{who}</dd>
        <dt className="text-muted-foreground">From</dt>
        <dd>{from.replace(/^From /, '').replace(/^any/, 'Any')}</dd>
      </dl>
      {commands.length > 0 && (
        <div className="mt-5 border-t pt-5 text-sm">
          <p>
            People run this on their own computer, with <Mono>st</Mono> installed. It signs them in through the browser first.
            {port !== '22' && ' Then they connect their program to the local address in it.'}
          </p>
          {commands.map((l) => (
            <div key={l} className="mt-3 flex items-start gap-3 rounded-md bg-graphite px-3 py-2">
              <code className="min-w-0 flex-1 font-mono text-[0.8125rem] break-all whitespace-pre-wrap text-graphite-code">{l}</code>
              <CopyButton text={l} className="border-graphite-muted/40 bg-transparent text-graphite-foreground hover:bg-graphite-2 hover:text-graphite-foreground" />
            </div>
          ))}
        </div>
      )}
    </section>
  )
}
