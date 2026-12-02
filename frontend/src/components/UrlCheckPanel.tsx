import { useState } from 'react'
import { Link, AlertCircle } from 'lucide-react'
import { analyzeUrl } from '../api/client'
import type { AnalysisResponse } from '../api/types'
import AnalysisResultPanel from './AnalysisResultPanel'

// People often paste links without "https://" (e.g. "paypa1.com/login") — add it for them
function normaliseUrl(raw: string): string {
  const t = raw.trim()
  return /^[a-z][a-z0-9+.-]*:\/\//i.test(t) ? t : `https://${t}`
}

function isValidUrl(raw: string): boolean {
  try {
    const u = new URL(raw)
    return (u.protocol === 'http:' || u.protocol === 'https:') && u.hostname.includes('.')
  }
  catch { return false }
}

const DEMO_URLS = [
  'https://uscis-visa-status.top/pay-fee',
  'http://paypa1-secure.com/login',
  'https://www.uscis.gov',
  'http://xn--pple-43d.com',
]
const STEPS = ['Parsing URL structure', 'Checking threat intelligence', 'Generating report']

export default function UrlCheckPanel() {
  const [url, setUrl]           = useState('')
  const [urlError, setUrlError] = useState<string | null>(null)
  const [step, setStep]         = useState(-1)
  const [result, setResult]     = useState<AnalysisResponse | null>(null)
  const [error, setError]       = useState<string | null>(null)

  const handleCheck = async () => {
    if (!url.trim()) return
    const target = normaliseUrl(url)
    if (!isValidUrl(target)) { setUrlError('Please enter a valid web address, like example.com or https://example.com.'); return }
    setUrlError(null); setResult(null); setError(null)
    let s = 0; setStep(s)
    const interval = setInterval(() => { s = Math.min(s + 1, STEPS.length - 1); setStep(s) }, 700)
    try {
      setResult(await analyzeUrl(target))
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : 'Analysis failed.')
    } finally { clearInterval(interval); setStep(-1) }
  }

  if (result) {
    return <AnalysisResultPanel result={result} onReset={() => { setResult(null); setError(null) }} />
  }

  const errorStyle = { color: '#f87171', background: 'rgba(239,68,68,0.1)', border: '1px solid rgba(239,68,68,0.3)' }

  return (
    <div className="card">
      <p className="text-sm mb-4" style={{ color: 'var(--text-muted)' }}>
        Enter a URL to inspect. It will <strong style={{ color: 'var(--text)' }}>not</strong> be automatically
        visited — analysis is based on structure and threat intelligence only.
      </p>

      {/* Demo URLs */}
      <div className="mb-4 flex flex-wrap gap-2">
        {DEMO_URLS.map(u => (
          <button key={u} onClick={() => { setUrl(u); setUrlError(null) }} className="demo-btn font-mono truncate max-w-xs">
            {u}
          </button>
        ))}
      </div>

      {/* URL input */}
      <div className="relative">
        <div className="absolute inset-y-0 left-0 flex items-center pl-3.5 pointer-events-none">
          <Link className="w-4 h-4" style={{ color: 'var(--text-faint)' }} />
        </div>
        <input type="url" className="input-base pl-10 font-mono text-sm"
          placeholder="https://suspicious-domain.example/page"
          value={url}
          onChange={e => { setUrl(e.target.value); if (urlError) setUrlError(null) }}
          onKeyDown={e => e.key === 'Enter' && handleCheck()}
          maxLength={2000}
        />
      </div>

      {urlError && (
        <div className="mt-2 flex items-center gap-2 text-sm" style={{ color: '#f87171' }}>
          <AlertCircle className="w-4 h-4 flex-shrink-0" /> {urlError}
        </div>
      )}

      {/* Disclaimer */}
      <div className="mt-3 p-3 rounded-xl text-xs flex items-start gap-2"
        style={{ background: 'rgba(245,158,11,0.08)', border: '1px solid rgba(245,158,11,0.25)', color: '#fbbf24' }}>
        <AlertCircle className="w-3.5 h-3.5 mt-0.5 flex-shrink-0" />
        A URL not on a threat list must not be assumed safe. Threat intelligence supplements, not replaces, good judgment.
      </div>

      {/* Loading steps */}
      {step >= 0 && (
        <div className="mt-4 space-y-1.5">
          {STEPS.map((s, i) => (
            <div key={s} className="flex items-center gap-2 text-sm"
              style={{ color: i <= step ? 'var(--accent)' : 'var(--text-faint)' }}>
              <span>{i < step ? '✓' : i === step ? '◎' : '○'}</span><span>{s}</span>
            </div>
          ))}
        </div>
      )}

      {error && <div className="mt-3 text-sm rounded-xl px-4 py-3" style={errorStyle}>{error}</div>}

      <button onClick={handleCheck} disabled={!url.trim() || step >= 0}
        className="btn-primary w-full mt-4 flex items-center justify-center gap-2">
        {step >= 0
          ? <><span className="w-4 h-4 border-2 border-white/30 border-t-white rounded-full animate-spin inline-block" /> Inspecting…</>
          : <><Link className="w-4 h-4" /> Inspect URL</>
        }
      </button>
    </div>
  )
}
