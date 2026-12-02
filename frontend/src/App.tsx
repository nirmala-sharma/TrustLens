import { useState, useEffect } from 'react'
import Header from './components/Header'
import TabBar, { type Tab } from './components/TabBar'
import TextAnalysisPanel from './components/TextAnalysisPanel'
import ImageUploadPanel from './components/ImageUploadPanel'
import UrlCheckPanel from './components/UrlCheckPanel'
import StatusBanner from './components/StatusBanner'

const API_BASE = import.meta.env.VITE_API_BASE ?? 'http://127.0.0.1:8000'

function getInitialTheme(): 'dark' | 'light' {
  try {
    const saved = localStorage.getItem('tl_theme')
    if (saved === 'dark' || saved === 'light') return saved
  } catch { /* ignore */ }
  return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light'
}

export default function App() {
  const [activeTab, setActiveTab] = useState<Tab>('text')
  const [backendStatus, setBackendStatus] = useState<'checking' | 'ok' | 'error'>('checking')
  const [theme, setTheme] = useState<'dark' | 'light'>(getInitialTheme)

  // Apply data-theme attribute to <html> — all CSS vars react to this
  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme)
    try { localStorage.setItem('tl_theme', theme) } catch { /* ignore */ }
  }, [theme])

  // Check backend health
  useEffect(() => {
    fetch(`${API_BASE}/api/health`)
      .then(r => r.ok ? setBackendStatus('ok') : setBackendStatus('error'))
      .catch(() => setBackendStatus('error'))
  }, [])

  const toggleTheme = () => setTheme(t => t === 'dark' ? 'light' : 'dark')

  return (
    <div className="min-h-screen font-sans" style={{ background: 'var(--bg)', color: 'var(--text)' }}>

      {/* Grid overlay */}
      <div className="fixed inset-0 pointer-events-none opacity-[0.025]" style={{
        backgroundImage: 'linear-gradient(var(--accent) 1px,transparent 1px),linear-gradient(90deg,var(--accent) 1px,transparent 1px)',
        backgroundSize: '48px 48px',
      }} />

      {/* ── Top navigation bar ── */}
      <nav className="sticky top-0 z-50 flex items-center justify-between px-6 py-3 border-b"
        style={{ background: 'var(--bg-card)', borderColor: 'var(--border)', backdropFilter: 'blur(12px)' }}>

        {/* Logo */}
        <div className="flex items-center gap-2 font-bold text-lg tracking-tight select-none">
          <span className="text-2xl">🛡</span>
          <span style={{ color: 'var(--text)' }}>
            Trust<span style={{ color: 'var(--accent)' }}>Lens</span>
          </span>
          <span className="text-sm font-normal ml-0.5" style={{ color: 'var(--text-muted)' }}>AI</span>
        </div>

        {/* Theme toggle — clearly visible in the nav bar */}
        <button
          onClick={toggleTheme}
          title={theme === 'dark' ? 'Switch to light mode' : 'Switch to dark mode'}
          className="flex items-center gap-2 px-4 py-2 rounded-xl text-sm font-medium border transition-all duration-200 hover:scale-105"
          style={{
            background: 'var(--bg-hover)',
            borderColor: 'var(--border)',
            color: 'var(--text-muted)',
          }}
        >
          {theme === 'dark' ? (
            <><span className="text-base">☀️</span> <span>Light mode</span></>
          ) : (
            <><span className="text-base">🌙</span> <span>Dark mode</span></>
          )}
        </button>
      </nav>

      {/* ── Main content ── */}
      <div className="relative z-10 max-w-4xl mx-auto px-4 pb-16">
        <Header />
        <StatusBanner status={backendStatus} />
        <TabBar active={activeTab} onChange={setActiveTab} />
        <div className="mt-6">
          {activeTab === 'text'  && <TextAnalysisPanel />}
          {activeTab === 'image' && <ImageUploadPanel />}
          {activeTab === 'url'   && <UrlCheckPanel />}
        </div>
      </div>
    </div>
  )
}
