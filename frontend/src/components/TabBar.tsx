import { MessageSquare, Image, Link } from 'lucide-react'

export type Tab = 'text' | 'image' | 'url'

interface Props {
  active: Tab
  onChange: (tab: Tab) => void
}

const TABS = [
  { id: 'text'  as Tab, label: 'Analyze Text',      icon: <MessageSquare className="w-4 h-4" /> },
  { id: 'image' as Tab, label: 'Upload Screenshot',  icon: <Image className="w-4 h-4" /> },
  { id: 'url'   as Tab, label: 'Check URL',          icon: <Link className="w-4 h-4" /> },
]

export default function TabBar({ active, onChange }: Props) {
  return (
    <div className="flex gap-1 p-1.5 rounded-2xl border"
      style={{ background: 'var(--bg-card)', borderColor: 'var(--border)' }}>
      {TABS.map(tab => {
        const isActive = active === tab.id
        return (
          <button
            key={tab.id}
            onClick={() => onChange(tab.id)}
            className="flex-1 flex items-center justify-center gap-2 px-4 py-3 rounded-xl text-sm font-medium transition-all duration-200"
            style={isActive ? {
              background: 'var(--accent-dim)',
              color: 'var(--accent)',
              border: '1px solid var(--accent)',
            } : {
              background: 'transparent',
              color: 'var(--text-muted)',
              border: '1px solid transparent',
            }}
            onMouseEnter={e => { if (!isActive) (e.currentTarget as HTMLButtonElement).style.color = 'var(--text)' }}
            onMouseLeave={e => { if (!isActive) (e.currentTarget as HTMLButtonElement).style.color = 'var(--text-muted)' }}
          >
            {tab.icon}
            <span className="hidden sm:block">{tab.label}</span>
            <span className="sm:hidden">{tab.label.split(' ')[0]}</span>
          </button>
        )
      })}
    </div>
  )
}
