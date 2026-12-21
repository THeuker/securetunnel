import { useEffect, useRef } from 'react'
import { defaultKeymap, history, historyKeymap, indentWithTab } from '@codemirror/commands'
import { HighlightStyle, StreamLanguage, bracketMatching, syntaxHighlighting } from '@codemirror/language'
import { EditorState } from '@codemirror/state'
import { EditorView, keymap, lineNumbers, placeholder as placeholderExt } from '@codemirror/view'
import { tags } from '@lezer/highlight'
import { cspNonce } from '@/lib/nonce'

const keywords = new Set(['permit', 'forbid', 'when', 'unless', 'principal', 'action', 'resource', 'context', 'in', 'has', 'like', 'is', 'if', 'then', 'else', 'true', 'false'])

// cedar is a small tokenizer for Cedar policies: enough to color keywords,
// entity types, strings, comments and operators.
const cedar = StreamLanguage.define<null>({
  name: 'cedar',
  token(stream) {
    if (stream.eatSpace()) return null
    if (stream.match('//')) {
      stream.skipToEnd()
      return 'comment'
    }
    if (stream.match(/^"(?:[^"\\]|\\.)*"?/)) return 'string'
    if (stream.match(/^\d+/)) return 'number'
    if (stream.match(/^[A-Z][A-Za-z0-9_]*(?=::)/)) return 'typeName'
    if (stream.match(/^[A-Za-z_][A-Za-z0-9_]*/)) {
      const w = stream.current()
      if (keywords.has(w)) return 'keyword'
      if (stream.peek() === '(') return 'function'
      return 'variableName'
    }
    if (stream.match(/^(==|!=|<=|>=|&&|\|\||::|[<>!+\-*])/)) return 'operator'
    stream.next()
    return 'punctuation'
  },
})

const highlight = HighlightStyle.define([
  { tag: tags.keyword, color: 'var(--primary)', fontWeight: '600' },
  { tag: tags.typeName, color: 'var(--chart-3)' },
  { tag: tags.string, color: 'var(--success)' },
  { tag: tags.number, color: 'var(--warning)' },
  { tag: tags.comment, color: 'var(--muted-foreground)', fontStyle: 'italic' },
  { tag: tags.function(tags.variableName), color: 'var(--chart-4)' },
  { tag: tags.operator, color: 'var(--secondary-foreground)' },
])

const theme = EditorView.theme({
  '&': { fontSize: '0.8125rem', backgroundColor: 'var(--background)', color: 'var(--foreground)', borderRadius: 'calc(var(--radius) - 2px)', border: '1px solid var(--input)' },
  '&.cm-focused': { outline: '2px solid var(--ring)', outlineOffset: '-1px' },
  '.cm-content': { fontFamily: 'var(--font-mono)', padding: '0.5rem 0', caretColor: 'var(--primary)' },
  '.cm-scroller': { fontFamily: 'var(--font-mono)', minHeight: '14rem', lineHeight: '1.6' },
  '.cm-gutters': { backgroundColor: 'var(--muted)', color: 'var(--muted-foreground)', border: 'none', borderTopLeftRadius: 'calc(var(--radius) - 2px)', borderBottomLeftRadius: 'calc(var(--radius) - 2px)' },
  '.cm-activeLine': { backgroundColor: 'transparent' },
  '&.cm-focused .cm-selectionBackground, .cm-selectionBackground': { backgroundColor: 'color-mix(in oklab, var(--primary) 22%, transparent)' },
  '.cm-cursor': { borderLeftColor: 'var(--primary)' },
})

export function CedarEditor({ id, value, onChange, readOnly, label }: { id: string; value: string; onChange: (v: string) => void; readOnly?: boolean; label: string }) {
  const host = useRef<HTMLDivElement>(null)
  const view = useRef<EditorView | null>(null)
  const change = useRef(onChange)
  change.current = onChange

  useEffect(() => {
    const v = new EditorView({
      parent: host.current!,
      state: EditorState.create({
        doc: value,
        extensions: [
          lineNumbers(),
          history(),
          bracketMatching(),
          keymap.of([...defaultKeymap, ...historyKeymap, indentWithTab]),
          cedar,
          syntaxHighlighting(highlight),
          theme,
          placeholderExt('permit (principal, action, resource);'),
          EditorView.cspNonce.of(cspNonce),
          EditorView.lineWrapping,
          EditorState.readOnly.of(!!readOnly),
          EditorView.editable.of(!readOnly),
          EditorView.contentAttributes.of({ 'aria-label': label, id }),
          EditorView.updateListener.of((u) => {
            if (u.docChanged) change.current(u.state.doc.toString())
          }),
        ],
      }),
    })
    view.current = v
    return () => v.destroy()
    // The editor owns its text after the first render.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [readOnly])

  return <div ref={host} />
}
