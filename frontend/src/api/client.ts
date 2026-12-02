// API client — all fetch calls to the FastAPI backend go through here.

import type { AnalysisResponse, ImageAnalysisResult, HistoryItem } from './types'

const API_BASE = import.meta.env.VITE_API_BASE ?? 'http://127.0.0.1:8000'

async function handleResponse<T>(res: Response): Promise<T> {
  if (res.status === 413) throw new Error('File is too large. Maximum allowed size is 5 MB.')
  if (res.status === 400) {
    const body = await res.json().catch(() => ({}))
    throw new Error(body.detail ?? 'Bad request.')
  }
  if (res.status === 422) {
    const body = await res.json().catch(() => ({}))
    const msg = body.detail?.[0]?.msg ?? body.detail ?? 'Invalid input.'
    throw new Error(String(msg))
  }
  if (res.status === 429) throw new Error('Too many requests. Please wait a moment and try again.')
  if (res.status === 503) {
    const body = await res.json().catch(() => ({}))
    throw new Error(body.detail ?? 'Service temporarily unavailable.')
  }
  if (!res.ok) throw new Error(`Server error (${res.status}). Please try again.`)
  return res.json() as Promise<T>
}

export async function analyzeText(text: string): Promise<AnalysisResponse> {
  const res = await fetch(`${API_BASE}/api/analyze/text`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ text }),
  })
  return handleResponse<AnalysisResponse>(res)
}

export async function analyzeImage(file: File): Promise<ImageAnalysisResult> {
  const form = new FormData()
  form.append('file', file)
  const res = await fetch(`${API_BASE}/api/analyze/image`, {
    method: 'POST',
    body: form,
  })
  return handleResponse<ImageAnalysisResult>(res)
}

export async function analyzeUrl(url: string): Promise<AnalysisResponse> {
  const res = await fetch(`${API_BASE}/api/analyze/url`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url }),
  })
  return handleResponse<AnalysisResponse>(res)
}

export async function getHistory(): Promise<HistoryItem[]> {
  const sessionId = getSessionId()
  const res = await fetch(`${API_BASE}/api/history`, {
    headers: { 'X-Session-Id': sessionId },
  })
  return handleResponse<HistoryItem[]>(res)
}

export async function deleteHistory(id: number): Promise<void> {
  const sessionId = getSessionId()
  const res = await fetch(`${API_BASE}/api/history/${id}`, {
    method: 'DELETE',
    headers: { 'X-Session-Id': sessionId },
  })
  await handleResponse<unknown>(res)
}

// Simple session ID stored in localStorage
function getSessionId(): string {
  try {
    let id = localStorage.getItem('tl_session')
    if (!id) {
      id = crypto.randomUUID()
      localStorage.setItem('tl_session', id)
    }
    return id
  } catch {
    return 'anonymous'
  }
}
