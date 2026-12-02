export default function Header() {
  return (
    <header className="pt-12 pb-8 text-center">
      <h1 className="text-4xl sm:text-5xl font-bold mb-4 tracking-tight leading-tight"
        style={{ color: 'var(--text)' }}>
        Don't Panic. Check It First.
      </h1>
      <p className="text-lg max-w-2xl mx-auto leading-relaxed" style={{ color: 'var(--text-muted)' }}>
        Got a scary message about your visa, tuition or apartment?
        TrustLens shows you if it's a scam, and why.
      </p>
      <p className="text-sm mt-2 font-medium" style={{ color: 'var(--accent)' }}>
        Scam protection for international students
      </p>
      <p className="text-sm mt-1" style={{ color: 'var(--text-faint)' }}>
        Not legal or security advice — always verify through official sources.
      </p>
      <div className="flex items-center justify-center gap-8 mt-6 text-sm" style={{ color: 'var(--text-faint)' }}>
        {[
          { label: 'Text analysis', icon: '📝' },
          { label: 'Screenshot OCR', icon: '🖼' },
          { label: 'URL inspection', icon: '🔗' },
        ].map(item => (
          <div key={item.label} className="flex items-center gap-1.5">
            <span>{item.icon}</span>
            <span>{item.label}</span>
          </div>
        ))}
      </div>
    </header>
  )
}
