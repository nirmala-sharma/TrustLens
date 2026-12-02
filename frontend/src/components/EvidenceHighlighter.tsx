// Evidence highlighter — renders text with coloured spans over suspicious phrases.
// Uses character offsets returned by the backend.

import type { Highlight } from '../api/types'

const SEVERITY_WORDS: Record<string, string> = {
  high: 'Strong red flag', medium: 'Red flag', low: 'Weak signal',
}

const HIGHLIGHT_COLORS: Record<string, { bg: string; border: string; label: string }> = {
  high:   { bg: 'bg-red-500/20',    border: 'border-red-500/60',    label: 'text-red-300' },
  medium: { bg: 'bg-amber-500/20',  border: 'border-amber-500/60',  label: 'text-amber-300' },
  low:    { bg: 'bg-blue-500/20',   border: 'border-blue-500/60',   label: 'text-blue-300' },
}

interface Props {
  text: string
  highlights: Highlight[]
}

export default function EvidenceHighlighter({ text, highlights }: Props) {
  if (!highlights.length) {
    return (
      <pre className="whitespace-pre-wrap font-sans text-sm text-slate-300 leading-relaxed">
        {text}
      </pre>
    )
  }

  // Sort by start position, remove overlaps
  const sorted = [...highlights].sort((a, b) => a.start - b.start)
  const segments: Array<{ text: string; highlight?: Highlight }> = []
  let cursor = 0

  for (const h of sorted) {
    if (h.start < cursor) continue // skip overlapping
    if (h.start > cursor) {
      segments.push({ text: text.slice(cursor, h.start) })
    }
    segments.push({ text: text.slice(h.start, h.end), highlight: h })
    cursor = h.end
  }
  if (cursor < text.length) {
    segments.push({ text: text.slice(cursor) })
  }

  return (
    <p className="whitespace-pre-wrap font-sans text-sm text-slate-300 leading-relaxed">
      {segments.map((seg, i) => {
        if (!seg.highlight) return <span key={i}>{seg.text}</span>
        const colors = HIGHLIGHT_COLORS[seg.highlight.severity] ?? HIGHLIGHT_COLORS.low
        return (
          <span
            key={i}
            title={`${SEVERITY_WORDS[seg.highlight.severity] ?? 'Signal'}: ${seg.highlight.explanation}`}
            tabIndex={0}
            className={`${colors.bg} ${colors.border} border rounded px-0.5 cursor-help
                        underline decoration-dotted underline-offset-2`}
          >
            {seg.text}
          </span>
        )
      })}
    </p>
  )
}
