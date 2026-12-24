import { useState, type ReactNode } from 'react'
import type { UseQueryResult } from '@tanstack/react-query'
import { AlertCircle, Check, Copy, Loader2 } from 'lucide-react'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import {
  AlertDialog,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
} from '@/components/ui/alert-dialog'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import { Table, TableBody, TableCell, TableRow } from '@/components/ui/table'
import { ApiError } from '@/lib/api'
import { absolute, never, relative } from '@/lib/format'
import { cn } from '@/lib/utils'

// ConfigState shows what an edge or connector last reported about its config.
export function ConfigState({ a }: { a: { version?: string; config_version?: number; config_current: boolean; config_error?: string } }) {
  const ver = a.version ? <Sub>st {a.version}</Sub> : null
  if (a.config_error)
    return (
      <>
        <span className="text-destructive">Rejected the latest</span>
        <Sub className="max-w-80 truncate" title={a.config_error}>
          {a.config_error}
        </Sub>
      </>
    )
  if (a.config_version === undefined)
    return (
      <>
        <span className="text-muted-foreground">Not reported</span>
        {ver ?? <Sub>Older version, or not connected yet</Sub>}
      </>
    )
  return (
    <>
      {a.config_current ? 'Up to date' : <span className="text-destructive">Behind</span>}
      {ver}
    </>
  )
}

export function Ago({ t, none = 'Never' }: { t?: string | null; none?: string }) {
  if (never(t)) return <span className="text-muted-foreground">{none}</span>
  return (
    <time dateTime={t} title={absolute(t)} className="whitespace-nowrap tabular-nums">
      {relative(t)}
    </time>
  )
}

export function When({ t }: { t?: string | null }) {
  if (never(t)) return <span className="text-muted-foreground">Never</span>
  return (
    <time dateTime={t} className="whitespace-nowrap tabular-nums">
      {absolute(t)}
    </time>
  )
}

export const Mono = ({ children, className }: { children: ReactNode; className?: string }) => (
  <span className={cn('font-mono text-[0.8125rem] break-all', className)}>{children}</span>
)

export const Sub = ({ children, className, title }: { children: ReactNode; className?: string; title?: string }) => (
  <span className={cn('block text-xs text-muted-foreground', className)} title={title}>
    {children}
  </span>
)

export function PageHeader({ title, description, children }: { title: string; description?: ReactNode; children?: ReactNode }) {
  return (
    <div className="mb-6 flex flex-wrap items-start justify-between gap-4">
      <div className="min-w-0 flex-1 basis-80">
        <h2 className="text-xl font-semibold tracking-tight">{title}</h2>
        {description && <p className="mt-1 max-w-prose text-sm text-muted-foreground">{description}</p>}
      </div>
      {children && <div className="flex flex-wrap items-center gap-2">{children}</div>}
    </div>
  )
}

export function EmptyState({ title, children, action }: { title: string; children?: ReactNode; action?: ReactNode }) {
  return (
    <div className="rounded-lg border border-dashed px-6 py-10 text-center">
      <p className="font-medium">{title}</p>
      {children && <p className="mx-auto mt-1 max-w-md text-sm text-muted-foreground">{children}</p>}
      {action && <div className="mt-4 flex justify-center">{action}</div>}
    </div>
  )
}

export function ErrorState({ error, retry }: { error: unknown; retry?: () => void }) {
  const status = error instanceof ApiError ? error.status : 0
  return (
    <Alert variant="destructive">
      <AlertCircle />
      <AlertTitle>{status === 403 ? 'You do not have access to this.' : 'This could not be loaded.'}</AlertTitle>
      <AlertDescription>
        <p>{error instanceof Error ? error.message : String(error)}</p>
        {retry && (
          <Button variant="outline" size="sm" className="mt-2" onClick={retry}>
            Try again
          </Button>
        )}
      </AlertDescription>
    </Alert>
  )
}

export function ActionError({ error }: { error: unknown }) {
  if (!error || (error instanceof ApiError && error.status === 401)) return null
  return (
    <Alert variant="destructive" className="mb-4" role="alert">
      <AlertCircle />
      <AlertDescription>{error instanceof Error ? error.message : String(error)}</AlertDescription>
    </Alert>
  )
}

export function TableSkeleton({ cols, rows = 3 }: { cols: number; rows?: number }) {
  return (
    <Table aria-busy="true" aria-label="Loading">
      <TableBody>
        {Array.from({ length: rows }, (_, r) => (
          <TableRow key={r}>
            {Array.from({ length: cols }, (_, c) => (
              <TableCell key={c}>
                <Skeleton className={cn('h-4', c === 0 ? 'w-24' : c % 2 ? 'w-40' : 'w-28')} />
              </TableCell>
            ))}
          </TableRow>
        ))}
      </TableBody>
    </Table>
  )
}

// Loadable shows a skeleton while loading, an error with a retry, or the data.
export function Loadable<T>({ query, cols = 4, children }: { query: UseQueryResult<T>; cols?: number; children: (data: T) => ReactNode }) {
  if (query.isPending) return <TableSkeleton cols={cols} />
  if (query.isError) return <ErrorState error={query.error} retry={() => void query.refetch()} />
  return <>{children(query.data)}</>
}

export function CopyButton({ text, label = 'Copy', className }: { text: string; label?: string; className?: string }) {
  const [done, setDone] = useState(false)
  return (
    <Button
      type="button"
      variant="outline"
      size="sm"
      className={className}
      aria-label={done ? 'Copied' : `${label}: ${text.length > 40 ? text.slice(0, 40) + '…' : text}`}
      onClick={async () => {
        try {
          await navigator.clipboard.writeText(text)
          setDone(true)
          setTimeout(() => setDone(false), 2000)
        } catch {
          /* the text stays selectable */
        }
      }}
    >
      {done ? <Check /> : <Copy />}
      {done ? 'Copied' : label}
    </Button>
  )
}

// SecretPanel shows a token or command that is not shown again, on graphite.
// SecretPanel shows commands with a secret in them, once. With variants it
// offers a choice of how to run them, such as with st or with Docker.
export function SecretPanel({
  title,
  description,
  lines,
  variants,
  status,
  onDone,
}: {
  title: string
  description: ReactNode
  status?: ReactNode // what came of it, under the commands
  lines?: string[]
  variants?: { label: string; note?: ReactNode; lines: string[] }[]
  onDone?: () => void
}) {
  const [pick, setPick] = useState(0)
  const shown = variants?.[pick] ?? { label: '', note: undefined, lines: lines ?? [] }
  return (
    <section aria-label={title} className="mb-6 rounded-lg bg-graphite p-5 text-graphite-foreground shadow-lg">
      <h3 className="font-semibold">{title}</h3>
      <p className="mt-1 text-sm text-graphite-muted">{description}</p>
      {variants && (
        <div role="group" aria-label="How to run it" className="mt-4 inline-flex flex-wrap gap-0.5 rounded-md bg-graphite-2 p-0.5">
          {variants.map((v, i) => (
            <button
              key={v.label}
              type="button"
              aria-pressed={i === pick}
              onClick={() => setPick(i)}
              className={cn(
                'rounded-[calc(var(--radius-md)-2px)] px-3 py-1 text-sm focus-visible:ring-[3px] focus-visible:ring-ring/50 focus-visible:outline-none',
                i === pick ? 'bg-graphite text-graphite-foreground' : 'text-graphite-muted hover:text-graphite-foreground',
              )}
            >
              {v.label}
            </button>
          ))}
        </div>
      )}
      {shown.note && <p className="mt-3 text-sm text-graphite-muted">{shown.note}</p>}
      <div className="mt-4 space-y-2">
        {shown.lines.map((l) => (
          <div key={l} className="flex items-start gap-3 rounded-md bg-graphite-2 px-3 py-2">
            <code className="min-w-0 flex-1 font-mono text-[0.8125rem] break-all whitespace-pre-wrap text-graphite-code">{l}</code>
            <CopyButton text={l} className="border-graphite-muted/40 bg-transparent text-graphite-foreground hover:bg-graphite hover:text-graphite-foreground" />
          </div>
        ))}
      </div>
      {status && <div className="mt-4">{status}</div>}
      {onDone && (
        <Button variant="outline" size="sm" className="mt-4 border-graphite-muted/40 bg-transparent text-graphite-foreground hover:bg-graphite-2 hover:text-graphite-foreground" onClick={onDone}>
          Done
        </Button>
      )}
    </section>
  )
}

export function Field({ id, label, help, children, className }: { id: string; label: string; help?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <div className={cn('grid min-w-0 content-start gap-1.5', className)}>
      <Label htmlFor={id}>{label}</Label>
      {children}
      {help && (
        <p id={id + '-help'} className="text-xs text-muted-foreground">
          {help}
        </p>
      )}
    </div>
  )
}

export function TextField({
  id,
  label,
  help,
  className,
  ...props
}: { id: string; label: string; help?: ReactNode; className?: string } & React.ComponentProps<typeof Input>) {
  return (
    <Field id={id} label={label} help={help} className={className}>
      <Input id={id} name={id} autoComplete="off" spellCheck={false} aria-describedby={help ? id + '-help' : undefined} {...props} />
    </Field>
  )
}

export function SelectField({
  id,
  label,
  value,
  onChange,
  options,
  help,
  className,
}: {
  id: string
  label: string
  value: string
  onChange: (v: string) => void
  options: [string, string][]
  help?: ReactNode
  className?: string
}) {
  return (
    <Field id={id} label={label} help={help} className={className}>
      <Select value={value} onValueChange={onChange}>
        <SelectTrigger id={id} className="w-full">
          <SelectValue />
        </SelectTrigger>
        <SelectContent>
          {options.map(([v, l]) => (
            <SelectItem key={v} value={v}>
              {l}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
    </Field>
  )
}

// FormPanel is an inline form on a tinted well with a submit and a cancel.
export function FormPanel({
  title,
  submit,
  pending,
  error,
  onSubmit,
  onCancel,
  children,
}: {
  title?: string
  submit: string
  pending: boolean
  error?: unknown
  onSubmit: () => void
  onCancel?: () => void
  children: ReactNode
}) {
  return (
    <form
      className="mb-6 rounded-lg bg-muted p-5"
      onSubmit={(e) => {
        e.preventDefault()
        onSubmit()
      }}
    >
      {title && <h3 className="mb-4 font-semibold">{title}</h3>}
      <div className="grid grid-cols-[repeat(auto-fill,minmax(min(100%,14rem),1fr))] gap-4">{children}</div>
      {error ? (
        <div className="mt-4">
          <ActionError error={error} />
        </div>
      ) : null}
      <div className="mt-4 flex flex-wrap items-center gap-2">
        <Button type="submit" disabled={pending}>
          {pending && <Loader2 className="animate-spin" />}
          {submit}
        </Button>
        {onCancel && (
          <Button type="button" variant="ghost" onClick={onCancel}>
            Cancel
          </Button>
        )}
      </div>
    </form>
  )
}

// Confirm asks before a change that cannot be undone; with typed, the
// person types the name first.
export function Confirm({
  title,
  description,
  confirm,
  typed,
  extra,
  onConfirm,
  children,
}: {
  title: string
  description: ReactNode
  confirm: string
  typed?: string
  extra?: ReactNode
  onConfirm: () => Promise<unknown>
  children: ReactNode
}) {
  const [open, setOpen] = useState(false)
  const [text, setText] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<unknown>(null)
  const ready = !typed || text.trim() === typed
  return (
    <AlertDialog
      open={open}
      onOpenChange={(o) => {
        setOpen(o)
        if (o) {
          setText('')
          setError(null)
        }
      }}
    >
      <AlertDialogTrigger asChild>{children}</AlertDialogTrigger>
      <AlertDialogContent>
        <form
          onSubmit={async (e) => {
            e.preventDefault()
            // The dialog is in a portal, but React still bubbles its submit
            // to a form the trigger sits in, such as the policy editor's,
            // which would save what is being deleted.
            e.stopPropagation()
            if (!ready) return
            setBusy(true)
            setError(null)
            try {
              await onConfirm()
              setOpen(false)
            } catch (err) {
              setError(err)
            } finally {
              setBusy(false)
            }
          }}
          className="grid gap-4"
        >
          <AlertDialogHeader>
            <AlertDialogTitle>{title}</AlertDialogTitle>
            <AlertDialogDescription>{description}</AlertDialogDescription>
          </AlertDialogHeader>
          {extra}
          {typed && <TextField id="confirm-typed" label={`Type ${typed} to confirm`} value={text} onChange={(e) => setText(e.target.value)} autoFocus />}
          <ActionError error={error} />
          <AlertDialogFooter>
            <AlertDialogCancel type="button">Cancel</AlertDialogCancel>
            <Button type="submit" variant="destructive" disabled={!ready || busy}>
              {busy && <Loader2 className="animate-spin" />}
              {confirm}
            </Button>
          </AlertDialogFooter>
        </form>
      </AlertDialogContent>
    </AlertDialog>
  )
}

export const NAME_PATTERN = '[a-z0-9]([a-z0-9\\-]*[a-z0-9])?'
export const NAME_HELP = 'Lowercase letters, digits and dashes.'
