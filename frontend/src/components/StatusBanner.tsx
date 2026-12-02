import { WifiOff, Loader2 } from 'lucide-react'

interface Props {
  status: 'checking' | 'ok' | 'error'
}

export default function StatusBanner({ status }: Props) {
  if (status === 'ok') return null // Don't clutter when all is well

  if (status === 'checking') {
    return (
      <div className="mb-4 flex items-center gap-2 text-sm text-slate-400 bg-navy-900/60 border border-navy-700 rounded-xl px-4 py-2.5">
        <Loader2 className="w-4 h-4 animate-spin text-cyan-500" />
        Connecting to analysis service…
      </div>
    )
  }

  return (
    <div className="mb-4 flex items-center gap-2 text-sm text-amber-400 bg-amber-900/20 border border-amber-700/40 rounded-xl px-4 py-2.5">
      <WifiOff className="w-4 h-4" />
      Backend service unavailable. Start the FastAPI server on port 8000 to enable analysis.
    </div>
  )
}
