const rtf = new Intl.RelativeTimeFormat('en', { numeric: 'auto' })
export const dtf = new Intl.DateTimeFormat('en', { dateStyle: 'medium', timeStyle: 'short' })

// never is true for a missing time, including Go's zero time.
export const never = (t?: string | null): t is undefined | null | '' => !t || t.startsWith('0001-')

// relative turns a time into "3 minutes ago" or "in 2 days"; past 45 days, a date.
export function relative(t: string, now = Date.now()): string {
  const d = new Date(t)
  const s = (d.getTime() - now) / 1000
  const a = Math.abs(s)
  if (a < 45) return s < 0 ? 'just now' : 'in a few seconds'
  if (a < 3600) return rtf.format(Math.round(s / 60), 'minute')
  if (a < 86400) return rtf.format(Math.round(s / 3600), 'hour')
  if (a < 86400 * 45) return rtf.format(Math.round(s / 86400), 'day')
  return dtf.format(d)
}

export const absolute = (t: string) => dtf.format(new Date(t))
