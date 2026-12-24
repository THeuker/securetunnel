import { cn } from '@/lib/utils'

// Choices is a question with a few answers, each a large radio button.
export function Choices<T extends string>({
  name,
  legend,
  options,
  value,
  onChange,
}: {
  name: string
  legend: string
  options: { id: T; title: string; text: string }[]
  value: T | ''
  onChange: (v: T) => void
}) {
  return (
    <fieldset>
      <legend className="sr-only">{legend}</legend>
      <div className="grid gap-3">
        {options.map((o) => (
          <label
            key={o.id}
            className={cn(
              'flex cursor-pointer items-start gap-3 rounded-lg border bg-card p-4 transition-colors hover:border-input has-focus-visible:ring-[3px] has-focus-visible:ring-ring/50',
              value === o.id && 'border-primary bg-accent hover:border-primary',
            )}
          >
            <input type="radio" name={name} value={o.id} checked={value === o.id} onChange={() => onChange(o.id)} className="mt-1 size-4 shrink-0 accent-primary outline-none" />
            <span className="min-w-0">
              <span className="block font-medium">{o.title}</span>
              <span className="mt-0.5 block text-sm text-muted-foreground">{o.text}</span>
            </span>
          </label>
        ))}
      </div>
    </fieldset>
  )
}
