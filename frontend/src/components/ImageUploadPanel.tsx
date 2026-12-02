import { useState, useRef, useCallback } from 'react'
import { Upload, Image as ImageIcon, X, FileText, Send } from 'lucide-react'
import { analyzeImage, analyzeText } from '../api/client'
import type { AnalysisResponse } from '../api/types'
import AnalysisResultPanel from './AnalysisResultPanel'

const ACCEPTED_TYPES = ['image/png', 'image/jpeg', 'image/webp']
const MAX_SIZE_BYTES = 5 * 1024 * 1024

const OCR_STEPS    = ['Uploading image', 'Running OCR', 'Extracting text', 'Done']
const ANALYZE_STEPS = ['Extracting content', 'Identifying suspicious language', 'Checking URLs', 'Generating explanation']

export default function ImageUploadPanel() {
  const [file, setFile]             = useState<File | null>(null)
  const [preview, setPreview]       = useState<string | null>(null)
  const [fileError, setFileError]   = useState<string | null>(null)
  const [isDragging, setIsDragging] = useState(false)

  // OCR state
  const [ocrStep, setOcrStep]       = useState(-1)
  const [extractedText, setExtracted] = useState('')
  const [editedText, setEdited]     = useState('')
  const [showEditor, setShowEditor] = useState(false)

  // Analysis state
  const [analyzeStep, setAnalyzeStep] = useState(-1)
  const [result, setResult]         = useState<AnalysisResponse | null>(null)
  const [error, setError]           = useState<string | null>(null)

  const inputRef = useRef<HTMLInputElement>(null)

  const validateAndSet = (f: File) => {
    setFileError(null); setResult(null); setError(null)
    setShowEditor(false); setExtracted(''); setEdited('')
    if (!ACCEPTED_TYPES.includes(f.type)) { setFileError('Unsupported file type. Please upload a PNG, JPG, or WEBP image.'); return }
    if (f.size > MAX_SIZE_BYTES)          { setFileError('File is too large. Maximum allowed size is 5 MB.'); return }
    setFile(f); setPreview(URL.createObjectURL(f))
  }

  const handleDrop = useCallback((e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault(); setIsDragging(false)
    const f = e.dataTransfer.files?.[0]; if (f) validateAndSet(f)
  }, [])

  const clearFile = () => {
    setFile(null); setPreview(null); setFileError(null)
    setResult(null); setError(null); setShowEditor(false)
    setExtracted(''); setEdited('')
    if (inputRef.current) inputRef.current.value = ''
  }

  // ── Step 1: Upload image → OCR → show editable text ──
  const handleExtract = async () => {
    if (!file) return
    setError(null); setResult(null); setShowEditor(false)
    let s = 0; setOcrStep(s)
    const interval = setInterval(() => { s = Math.min(s + 1, OCR_STEPS.length - 1); setOcrStep(s) }, 700)
    try {
      const res = await analyzeImage(file)
      setExtracted(res.extracted_text)
      setEdited(res.extracted_text)
      // Store the initial AI result too (from OCR text)
      setResult(res.analysis)
      setShowEditor(true)
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : 'Could not process this image.')
    } finally { clearInterval(interval); setOcrStep(-1) }
  }

  // ── Step 2: User confirms/edits text → re-analyse with final text ──
  const handleAnalyzeExtracted = async () => {
    if (!editedText.trim()) return
    setError(null)

    // If user didn't change the text, just show the result we already have
    if (editedText.trim() === extractedText.trim() && result) {
      setShowEditor(false)
      return
    }

    // User edited the text — re-analyse with corrected version
    let s = 0; setAnalyzeStep(s)
    const interval = setInterval(() => { s = Math.min(s + 1, ANALYZE_STEPS.length - 1); setAnalyzeStep(s) }, 600)
    try {
      const res = await analyzeText(editedText.trim())
      setResult(res)
      setShowEditor(false)
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : 'Analysis failed.')
    } finally { clearInterval(interval); setAnalyzeStep(-1) }
  }

  // Show result panel once editor is dismissed
  if (result && !showEditor) {
    return <AnalysisResultPanel result={result} originalText={editedText} onReset={clearFile} />
  }

  const errorStyle = { color: '#f87171', background: 'rgba(239,68,68,0.1)', border: '1px solid rgba(239,68,68,0.3)' }

  return (
    <div className="card">
      <p className="text-sm mb-4" style={{ color: 'var(--text-muted)' }}>
        Upload a screenshot of a suspicious email, SMS, or webpage. OCR will extract the text for analysis.
      </p>

      {/* Drop zone */}
      {!file && (
        <div
          onDragOver={e => { e.preventDefault(); setIsDragging(true) }}
          onDragLeave={() => setIsDragging(false)}
          onDrop={handleDrop}
          onClick={() => inputRef.current?.click()}
          className="border-2 border-dashed rounded-xl p-10 text-center cursor-pointer transition-all duration-200"
          style={{
            borderColor: isDragging ? 'var(--accent)' : 'var(--border)',
            background:  isDragging ? 'var(--accent-dim)' : 'var(--bg-input)',
          }}
        >
          <div className="flex flex-col items-center gap-3">
            <div className="p-3 rounded-xl" style={{ background: 'var(--bg-hover)' }}>
              <Upload className="w-7 h-7" style={{ color: isDragging ? 'var(--accent)' : 'var(--text-muted)' }} />
            </div>
            <div>
              <p className="font-medium" style={{ color: 'var(--text)' }}>
                {isDragging ? 'Drop to upload' : 'Drag & drop or click to upload'}
              </p>
              <p className="text-sm mt-1" style={{ color: 'var(--text-faint)' }}>PNG, JPG, WEBP · Max 5 MB</p>
            </div>
          </div>
        </div>
      )}

      <input ref={inputRef} type="file" className="hidden" accept={ACCEPTED_TYPES.join(',')}
        onChange={e => { const f = e.target.files?.[0]; if (f) validateAndSet(f) }} />

      {fileError && (
        <div className="mt-3 text-sm rounded-xl px-4 py-3 flex items-start gap-2" style={errorStyle}>
          <X className="w-4 h-4 mt-0.5 flex-shrink-0" />{fileError}
        </div>
      )}

      {/* File preview + actions */}
      {preview && (
        <div className="mt-4 space-y-4">

          {/* File info row */}
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2 text-sm" style={{ color: 'var(--text)' }}>
              <ImageIcon className="w-4 h-4" style={{ color: 'var(--accent)' }} />
              <span className="font-medium">{file?.name}</span>
              <span style={{ color: 'var(--text-faint)' }}>({(file!.size / 1024).toFixed(0)} KB)</span>
            </div>
            <button onClick={clearFile} className="p-1.5 rounded-lg transition-colors"
              style={{ color: 'var(--text-faint)' }}
              onMouseEnter={e => (e.currentTarget.style.color = '#f87171')}
              onMouseLeave={e => (e.currentTarget.style.color = 'var(--text-faint)')}>
              <X className="w-4 h-4" />
            </button>
          </div>

          {/* Image preview */}
          <div className="rounded-xl overflow-hidden border" style={{ borderColor: 'var(--border)', background: 'var(--bg-input)' }}>
            <img src={preview} alt="Upload preview" className="max-h-64 w-full object-contain" />
          </div>

          {/* OCR loading steps */}
          {ocrStep >= 0 && (
            <div className="space-y-1.5">
              {OCR_STEPS.map((s, i) => (
                <div key={s} className="flex items-center gap-2 text-sm"
                  style={{ color: i <= ocrStep ? 'var(--accent)' : 'var(--text-faint)' }}>
                  <span>{i < ocrStep ? '✓' : i === ocrStep ? '◎' : '○'}</span>
                  <span>{s}</span>
                </div>
              ))}
            </div>
          )}

          {/* Extract button — shown before OCR runs */}
          {!showEditor && ocrStep < 0 && (
            <button onClick={handleExtract} className="btn-primary w-full flex items-center justify-center gap-2">
              <FileText className="w-4 h-4" /> Extract & Analyze
            </button>
          )}

          {/* ── OCR Editor — shown after extraction ── */}
          {showEditor && (
            <div className="space-y-3">
              {/* Header */}
              <div className="flex items-center gap-2 p-3 rounded-xl"
                style={{ background: 'var(--accent-dim)', border: '1px solid var(--accent)' }}>
                <FileText className="w-4 h-4 flex-shrink-0" style={{ color: 'var(--accent)' }} />
                <div>
                  <p className="text-sm font-semibold" style={{ color: 'var(--accent)' }}>
                    ✓ Text extracted — {editedText.length} characters
                  </p>
                  <p className="text-xs" style={{ color: 'var(--text-muted)' }}>
                    Review and correct any OCR errors, then click Analyze.
                  </p>
                </div>
              </div>

              {/* Editable text */}
              <textarea
                className="input-base resize-none font-mono text-sm"
                rows={6}
                value={editedText}
                onChange={e => setEdited(e.target.value)}
                placeholder="Extracted text appears here…"
              />

              {/* Analyze loading steps */}
              {analyzeStep >= 0 && (
                <div className="space-y-1.5">
                  {ANALYZE_STEPS.map((s, i) => (
                    <div key={s} className="flex items-center gap-2 text-sm"
                      style={{ color: i <= analyzeStep ? 'var(--accent)' : 'var(--text-faint)' }}>
                      <span>{i < analyzeStep ? '✓' : i === analyzeStep ? '◎' : '○'}</span>
                      <span>{s}</span>
                    </div>
                  ))}
                </div>
              )}

              {/* Analyze button */}
              <button
                onClick={handleAnalyzeExtracted}
                disabled={!editedText.trim() || analyzeStep >= 0}
                className="btn-primary w-full flex items-center justify-center gap-2"
              >
                {analyzeStep >= 0
                  ? <><span className="w-4 h-4 border-2 border-white/30 border-t-white rounded-full animate-spin inline-block" /> Analyzing…</>
                  : <><Send className="w-4 h-4" /> Analyze extracted text</>
                }
              </button>
            </div>
          )}

          {/* Error */}
          {error && (
            <div className="text-sm rounded-xl px-4 py-3" style={errorStyle}>{error}</div>
          )}

        </div>
      )}
    </div>
  )
}
