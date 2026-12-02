// Full analysis result dashboard — shown after any analysis completes.

import { ShieldAlert, ShieldCheck, ShieldQuestion, AlertTriangle,
         CheckCircle2, Info, ChevronDown, ChevronUp } from 'lucide-react'
import { useState } from 'react'
import type { AnalysisResponse, RiskLevel, Indicator, UrlResult } from '../api/types'
import EvidenceHighlighter from './EvidenceHighlighter'

// ---------------------------------------------------------------------------
// Risk level styling
// ---------------------------------------------------------------------------
const RISK_CONFIG: Record<RiskLevel, {
  label: string; color: string; bg: string; border: string;
  Icon: React.FC<{ className?: string }>
}> = {
  high: {
    label: 'High Risk',
    color: 'text-red-400',
    bg: 'bg-red-900/20',
    border: 'border-red-700/50',
    Icon: ({ className }) => <ShieldAlert className={className} />,
  },
  moderate: {
    label: 'Moderate Risk',
    color: 'text-amber-400',
    bg: 'bg-amber-900/20',
    border: 'border-amber-700/50',
    Icon: ({ className }) => <AlertTriangle className={className} />,
  },
  low: {
    label: 'Low Risk',
    color: 'text-green-400',
    bg: 'bg-green-900/20',
    border: 'border-green-700/50',
    Icon: ({ className }) => <ShieldCheck className={className} />,
  },
  insufficient_evidence: {
    label: 'Insufficient Evidence',
    color: 'text-slate-400',
    bg: 'bg-slate-800/40',
    border: 'border-slate-600/50',
    Icon: ({ className }) => <ShieldQuestion className={className} />,
  },
}

// Plain-language names for highlight colours (also used in the hover text)
const SEVERITY_KEY = [
  { severity: 'high',   label: 'Strong red flag', dot: 'bg-red-500' },
  { severity: 'medium', label: 'Red flag',        dot: 'bg-amber-500' },
  { severity: 'low',    label: 'Weak signal (often harmless)', dot: 'bg-blue-500' },
] as const

function confidenceNote(confidence: string, aiUnavailable: boolean): string {
  if (aiUnavailable) return 'Based on rule checks only, because the AI was unavailable. Double-check before acting.'
  switch (confidence.toLowerCase()) {
    case 'high':     return 'TrustLens is fairly sure about this result.'
    case 'moderate': return 'Some signs point different ways. Use your judgement.'
    default:         return 'TrustLens is not sure. Treat this result with care and double-check.'
  }
}

const SEVERITY_BADGE: Record<string, string> = {
  high:   'bg-red-900/50 text-red-300 border border-red-700/40',
  medium: 'bg-amber-900/50 text-amber-300 border border-amber-700/40',
  low:    'bg-blue-900/50 text-blue-300 border border-blue-700/40',
}

const CATEGORY_LABEL: Record<string, string> = {
  urgency:            '⏱ Urgency',
  credential_request: '🔑 Credential Request',
  payment_request:    '💳 Payment Request',
  impersonation:      '🎭 Impersonation',
  suspicious_url:     '🔗 Suspicious URL',
  threat:             '⚠️ Threat',
  job_scam:           '💼 Job Scam',
  prize_scam:         '🎰 Prize Scam',
  rental_scam:        '🏠 Rental Scam',
  unusual_sender:     '📨 Unusual Sender',
  other:              '• Other',
}

const REPUTATION_LABEL: Record<string, { label: string; color: string }> = {
  known_threat:      { label: '⚠️ Known threat',         color: 'text-red-400' },
  not_on_list:       { label: '✓ Not on threat list',    color: 'text-green-400' },
  not_checked:       { label: '— Not checked',           color: 'text-slate-500' },
  check_unavailable: { label: '— Check unavailable',     color: 'text-slate-500' },
}

// ---------------------------------------------------------------------------
// Sub-components
// ---------------------------------------------------------------------------

function RiskGauge({ score }: { score: number }) {
  const pct = Math.min(100, Math.max(0, score))
  const color = pct >= 60 ? '#ef4444' : pct >= 30 ? '#f59e0b' : '#22c55e'
  return (
    <div className="mt-3">
      <div className="flex justify-between text-xs text-slate-500 mb-1">
        <span>Risk score</span>
        <span className="font-mono">{pct}/100</span>
      </div>
      <div className="h-2 bg-navy-800 rounded-full overflow-hidden border border-navy-600">
        <div
          className="h-full rounded-full transition-all duration-700"
          style={{ width: `${pct}%`, background: color }}
        />
      </div>
      <p className="text-xs text-slate-600 mt-1">
        0–29 low · 30–59 moderate · 60+ high. A guide based on warning signs, not a guarantee.
      </p>
    </div>
  )
}

function IndicatorCard({ ind }: { ind: Indicator }) {
  const [open, setOpen] = useState(false)
  return (
    <div className="border border-navy-600 rounded-xl overflow-hidden">
      <button
        onClick={() => setOpen(o => !o)}
        className="w-full flex items-center justify-between gap-3 px-4 py-3 text-left hover:bg-navy-800/60 transition-colors"
      >
        <div className="flex items-center gap-2 flex-1 min-w-0">
          <span className={`text-xs font-semibold px-2 py-0.5 rounded-full ${SEVERITY_BADGE[ind.severity]}`}>
            {SEVERITY_KEY.find(k => k.severity === ind.severity)?.label.split(' (')[0] ?? ind.severity}
          </span>
          <span className="text-sm font-medium text-slate-200 truncate">
            {CATEGORY_LABEL[ind.category] ?? ind.category}
          </span>
        </div>
        {open ? <ChevronUp className="w-4 h-4 text-slate-500 flex-shrink-0" /> : <ChevronDown className="w-4 h-4 text-slate-500 flex-shrink-0" />}
      </button>
      {open && (
        <div className="px-4 pb-4 border-t border-navy-700 bg-navy-800/30">
          <p className="text-xs text-slate-500 mt-2 mb-1 uppercase tracking-wide">Evidence</p>
          <p className="text-sm text-amber-300 font-mono bg-amber-900/20 border border-amber-700/30 rounded px-3 py-2 mb-3">
            "{ind.evidence}"
          </p>
          <p className="text-xs text-slate-500 uppercase tracking-wide mb-1">Why suspicious</p>
          <p className="text-sm text-slate-300">{ind.explanation}</p>
        </div>
      )}
    </div>
  )
}

function UrlCard({ result }: { result: UrlResult }) {
  const rep = REPUTATION_LABEL[result.reputation_status] ?? REPUTATION_LABEL.not_checked
  return (
    <div className="border border-navy-600 rounded-xl p-4 bg-navy-800/30">
      <div className="flex items-start justify-between gap-2 mb-2">
        <p className="text-sm font-mono text-slate-300 break-all">{result.url}</p>
      </div>
      <p className={`text-xs font-semibold mb-2 ${rep.color}`}>{rep.label}</p>
      {result.structural_warnings.length > 0 && (
        <ul className="space-y-1">
          {result.structural_warnings.map((w, i) => (
            <li key={i} className="text-xs text-amber-400 flex items-start gap-1.5">
              <span className="mt-0.5">⚠</span>
              <span>{w}</span>
            </li>
          ))}
        </ul>
      )}
      {result.threat_types.length > 0 && (
        <div className="mt-2 flex flex-wrap gap-1">
          {result.threat_types.map(t => (
            <span key={t} className="text-xs bg-red-900/50 text-red-300 border border-red-700/40 px-2 py-0.5 rounded-full">
              {t.replace(/_/g, ' ')}
            </span>
          ))}
        </div>
      )}
    </div>
  )
}

// ---------------------------------------------------------------------------
// Main component
// ---------------------------------------------------------------------------

interface Props {
  result: AnalysisResponse
  originalText?: string
  onReset: () => void
}

export default function AnalysisResultPanel({ result, originalText, onReset }: Props) {
  const cfg = RISK_CONFIG[result.risk_level]
  const { Icon } = cfg
  const cardBase = 'card'
  // The backend says "pattern matching only" when the AI step could not run
  const aiNotice = result.limitations.find(l => l.toLowerCase().includes('pattern matching only'))

  return (
    <div className="space-y-5 mt-6">
      {aiNotice && (
        <div role="status"
          className="flex items-start gap-2 text-sm text-amber-400 bg-amber-900/20 border border-amber-700/40 rounded-xl px-4 py-3">
          <Info className="w-4 h-4 flex-shrink-0 mt-0.5" />
          <span>{aiNotice}</span>
        </div>
      )}

      {/* Risk Assessment Card */}
      <div className={`${cardBase} ${cfg.bg} border ${cfg.border}`}>
        <div className="flex items-start gap-4">
          <Icon className={`w-10 h-10 flex-shrink-0 ${cfg.color} mt-0.5`} />
          <div className="flex-1">
            <div className="flex items-center gap-3 mb-1">
              <h2 className={`text-xl font-bold font-heading ${cfg.color}`}>{cfg.label}</h2>
              <span className="text-xs text-slate-500 bg-navy-800 border border-navy-600 rounded-full px-2 py-0.5">
                Confidence: {result.confidence}
              </span>
            </div>
            <p className="text-xs text-slate-500 mb-2">{confidenceNote(result.confidence, Boolean(aiNotice))}</p>
            <p className="text-sm text-slate-300 leading-relaxed">{result.summary}</p>
            <RiskGauge score={result.risk_score} />
          </div>
        </div>
      </div>

      {/* Evidence Viewer */}
      {originalText && (
        <div className={cardBase}>
          <h3 className="text-sm font-semibold text-slate-400 uppercase tracking-wide mb-3 flex items-center gap-2">
            <span>📄</span> Original Message
            {result.highlights.length > 0 && (
              <span className="text-xs normal-case font-normal text-slate-500">
                (hover or tap a highlighted phrase to see why)
              </span>
            )}
          </h3>
          <div className="bg-navy-800/60 border border-navy-600 rounded-xl p-4">
            <EvidenceHighlighter text={originalText} highlights={result.highlights} />
          </div>
          {result.highlights.length > 0 && (
            <div className="mt-3 flex flex-wrap items-center gap-x-5 gap-y-1 text-xs text-slate-500">
              <span className="font-semibold">What the colors mean:</span>
              {SEVERITY_KEY
                .filter(k => result.highlights.some(h => h.severity === k.severity))
                .map(k => (
                  <span key={k.severity} className="flex items-center gap-1.5">
                    <span aria-hidden="true" className={`inline-block w-2.5 h-2.5 rounded-full ${k.dot}`} />
                    <span>{k.label}</span>
                  </span>
                ))}
            </div>
          )}
        </div>
      )}

      {/* Detected Indicators */}
      {result.indicators.length > 0 && (
        <div className={cardBase}>
          <h3 className="text-sm font-semibold text-slate-400 uppercase tracking-wide mb-3">
            🔍 Detected Indicators ({result.indicators.length})
          </h3>
          <div className="space-y-2">
            {result.indicators.map((ind, i) => (
              <IndicatorCard key={i} ind={ind} />
            ))}
          </div>
        </div>
      )}

      {/* URL Analysis */}
      {result.urls.length > 0 && (
        <div className={cardBase}>
          <h3 className="text-sm font-semibold text-slate-400 uppercase tracking-wide mb-3">
            🔗 URL Analysis ({result.urls.length})
          </h3>
          <div className="space-y-3">
            {result.urls.map((u, i) => <UrlCard key={i} result={u} />)}
          </div>
        </div>
      )}

      {/* Recommended Actions */}
      {result.recommended_actions.length > 0 && (
        <div className={cardBase} style={{ borderColor: 'var(--accent)', background: 'var(--accent-dim)' }}>
          <h3 className="text-sm font-semibold text-cyan-400 uppercase tracking-wide mb-3">
            ✅ Recommended Actions
          </h3>
          <ul className="space-y-2">
            {result.recommended_actions.map((action, i) => (
              <li key={i} className="flex items-start gap-2 text-sm text-slate-300">
                <CheckCircle2 className="w-4 h-4 text-cyan-500 flex-shrink-0 mt-0.5" />
                {action}
              </li>
            ))}
          </ul>
        </div>
      )}

      {/* Limitations */}
      {result.limitations.length > 0 && (
        <div className={cardBase}>
          <h3 className="text-sm font-semibold text-slate-500 uppercase tracking-wide mb-2">
            ℹ Limitations
          </h3>
          <ul className="space-y-1">
            {result.limitations.map((lim, i) => (
              <li key={i} className="flex items-start gap-2 text-xs text-slate-500">
                <Info className="w-3.5 h-3.5 flex-shrink-0 mt-0.5" />
                {lim}
              </li>
            ))}
          </ul>
        </div>
      )}

      {/* Disclaimer */}
      <div className="text-xs text-slate-600 border border-navy-700 rounded-xl p-3 leading-relaxed">
        <strong className="text-slate-500">Disclaimer:</strong> TrustLens AI provides information based on
        pattern analysis. It is not a guarantee of safety or malice. Always verify suspicious
        communications through official channels before taking action.
      </div>

      {/* Analyze another */}
      <div className="flex justify-center pt-2">
        <button
          onClick={() => {
            // The input screen is much shorter than the results, so without this
            // the browser stays scrolled down and shows an empty page.
            window.scrollTo({ top: 0, behavior: 'auto' })
            onReset()
          }}
          className="btn-secondary flex items-center gap-2"
        >
          ↩ Analyze another message
        </button>
      </div>
    </div>
  )
}
