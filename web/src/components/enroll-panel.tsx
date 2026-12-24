import { useEffect, useRef, useState } from 'react'
import { CircleCheck, Loader2 } from 'lucide-react'
import type { Connector, EnrollmentToken } from '@/api/types.gen'
import type { Scope } from '@/App'
import { SecretPanel } from '@/components/common'
import { enc, useGet } from '@/lib/api'
import { composeFile, dockerRun, enrollCommands } from '@/lib/enroll'
import { absolute } from '@/lib/format'
import { useSession } from '@/lib/session'

// EnrollPanel shows how to run a new connector and notices when it is
// there, so nobody has to go and look.
export function EnrollPanel({ scope, site, token, onDone, onConnected }: { scope: Scope; site: string; token: EnrollmentToken; onDone?: () => void; onConnected?: () => void }) {
  const { settings } = useSession()
  const [slow, setSlow] = useState(false)
  const conns = useGet<Connector[]>(`${scope.base}/sites/${enc(site)}/connectors`, { refetchInterval: 2000 })
  const c = conns.data?.find((x) => x.name === token.name)
  const online = c?.status === 'active' && !!c.tunnels
  const told = useRef(false)
  useEffect(() => {
    if (!online || told.current) return
    told.current = true
    onConnected?.()
  }, [online, onConnected])
  useEffect(() => {
    const t = setTimeout(() => setSlow(true), 90_000)
    return () => clearTimeout(t)
  }, [])
  return (
    <SecretPanel
      title="Run the connector"
      description={`On any machine in ${site} that can reach your services and stays on. The command works once, until ${absolute(token.expires_at)}.`}
      variants={[
        {
          label: 'Docker',
          note: 'One command, on Linux, Windows or a NAS. It keeps running, also after a restart.',
          lines: [dockerRun(site, token, settings.server, settings.version)],
        },
        {
          label: 'Docker Compose',
          note: 'Save it as compose.yaml and run docker compose up -d.',
          lines: [composeFile(site, token, settings.server, settings.version)],
        },
        {
          label: 'Without Docker',
          note: 'Install st from the GitHub release, then run both commands. The pilot guide shows how to keep it running as a service.',
          lines: enrollCommands('connector', token, settings.server),
        },
      ]}
      status={
        <div role="status" className="text-sm">
          <p className="flex items-center gap-2">
            {online ? <CircleCheck aria-hidden className="size-4 text-graphite-code" /> : <Loader2 aria-hidden className="size-4 animate-spin text-graphite-muted" />}
            {online ? `${token.name} is connected` : c ? `${token.name} has signed up, now opening its tunnel` : `Waiting for ${token.name}`}
          </p>
          {!online && slow && (
            <p className="mt-2 text-graphite-muted">Nothing yet? The machine must reach this server on ports 443 and 9443. The output of the command, or docker logs, says what is wrong.</p>
          )}
        </div>
      }
      onDone={onDone}
    />
  )
}
