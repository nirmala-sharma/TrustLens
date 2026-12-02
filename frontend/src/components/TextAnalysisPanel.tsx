import { useState } from 'react'
import { Send, Lightbulb, ChevronRight } from 'lucide-react'
import { analyzeText } from '../api/client'
import type { AnalysisResponse } from '../api/types'
import AnalysisResultPanel from './AnalysisResultPanel'

// Scams that commonly target international students, plus one normal
// university message to show TrustLens doesn't flag everything.
const DEMO_EXAMPLES = [
  { label: 'Fake Immigration Officer', text: 'This is Officer Davis from US Immigration. Your SEVIS record shows a violation and your visa will be cancelled. To avoid deportation you must pay a $900 compliance fee today. Do not tell your university.' },
  { label: 'Fake Tuition Notice', text: 'Final notice from the Bursar: your tuition payment failed. Pay $2,400 within 24 hours via Zelle to keep your enrollment active.' },
  { label: 'Rental Scam', text: "Hi, the apartment near campus is still available, $650/month. I'm overseas so I can't show it, but send the deposit by Western Union and I will mail you the keys." },
  { label: 'Fake Check Job', text: 'Campus job: work from home as a personal assistant, $400 per week. I will send you a check, deposit it and send back the extra to my vendor.' },
  { label: 'Real University Email', text: 'Reminder from the International Student Office: please upload your updated I-20 to the student portal before December 15. Questions? Visit us in Room 204.' },
]

const STEPS = ['Extracting content', 'Identifying suspicious language', 'Checking URLs', 'Generating explanation']

export default function TextAnalysisPanel() {
  const [text, setText] = useState('')
  const [step, setStep] = useState(-1)
  const [result, setResult] = useState<AnalysisResponse | null>(null)
  const [error, setError] = useState<string | null>(null)

  const handleAnalyze = async () => {
    if (!text.trim()) return
    setResult(null); setError(null)
    let s = 0; setStep(s)
    const interval = setInterval(() => { s = Math.min(s + 1, STEPS.length - 1); setStep(s) }, 600)
    try {
      setResult(await analyzeText(text.trim()))
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : 'An unexpected error occurred.')
    } finally {
      clearInterval(interval); setStep(-1)
    }
  }

  if (result) {
    return <AnalysisResultPanel result={result} originalText={text} onReset={() => { setResult(null); setError(null) }} />
  }

  return (
    <div className="card">
      {/* Instruction */}
      <p className="text-sm mb-4" style={{ color: 'var(--text-muted)' }}>
        Paste the suspicious message below, then click <strong style={{ color: 'var(--text)' }}>Analyze Message</strong>.
      </p>

      {/* Demo examples */}
      <div className="mb-4">
        <div className="flex items-center gap-2 mb-2 section-label">
          <Lightbulb className="w-3.5 h-3.5" /> Try a demo example
        </div>
        <div className="flex flex-wrap gap-2">
          {DEMO_EXAMPLES.map(ex => (
            <button key={ex.label} onClick={() => { setText(ex.text); setError(null) }} className="demo-btn">
              <ChevronRight className="w-3 h-3" style={{ color: 'var(--accent)' }} />
              {ex.label}
            </button>
          ))}
        </div>
      </div>

      {/* Text input */}
      <textarea
        className="input-base resize-none font-mono text-sm"
        rows={6}
        placeholder="Paste suspicious message text here…"
        value={text}
        onChange={e => setText(e.target.value)}
        maxLength={5000}
      />
      <div className="flex items-center justify-between mt-2 mb-4">
        <span className="text-xs" style={{ color: 'var(--text-faint)' }}>{text.length} / 5000 characters</span>
        {text && (
          <button onClick={() => setText('')} className="text-xs transition-colors"
            style={{ color: 'var(--text-faint)' }}
            onMouseEnter={e => (e.currentTarget.style.color = 'var(--text)')}
            onMouseLeave={e => (e.currentTarget.style.color = 'var(--text-faint)')}>
            Clear
          </button>
        )}
      </div>

      {/* Loading steps */}
      {step >= 0 && (
        <div className="mb-4 space-y-1.5">
          {STEPS.map((s, i) => (
            <div key={s} className="flex items-center gap-2 text-sm transition-all duration-300"
              style={{ color: i <= step ? 'var(--accent)' : 'var(--text-faint)' }}>
              <span>{i < step ? '✓' : i === step ? '◎' : '○'}</span>
              <span>{s}</span>
            </div>
          ))}
        </div>
      )}

      {/* Error */}
      {error && (
        <div className="mb-4 text-sm rounded-xl px-4 py-3"
          style={{ color: '#f87171', background: 'rgba(239,68,68,0.1)', border: '1px solid rgba(239,68,68,0.3)' }}>
          {error}
        </div>
      )}

      {/* Analyze button */}
      <button onClick={handleAnalyze} disabled={!text.trim() || step >= 0} className="btn-primary w-full flex items-center justify-center gap-2">
        {step >= 0
          ? <><span className="w-4 h-4 border-2 border-white/30 border-t-white rounded-full animate-spin inline-block" /> Analyzing…</>
          : <><Send className="w-4 h-4" /> Analyze Message</>
        }
      </button>
    </div>
  )
}
