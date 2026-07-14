import { useState, useEffect, useRef } from 'react';
import { useNavigate } from 'react-router-dom';
import { Search, ArrowRight, Scan, Target, FileText, Settings, BarChart3, Globe } from 'lucide-react';

const commands = [
  { id: 'dashboard', label: 'Dashboard', icon: BarChart3, path: '/', section: 'Navigation' },
  { id: 'new-scan', label: 'New Scan', icon: Scan, path: '/scan/new', section: 'Actions' },
  { id: 'findings', label: 'Findings', icon: Target, path: '/findings', section: 'Navigation' },
  { id: 'reports', label: 'Reports', icon: FileText, path: '/reports', section: 'Navigation' },
  { id: 'recon', label: 'Recon Explorer', icon: Globe, path: '/recon', section: 'Navigation' },
  { id: 'settings', label: 'Settings', icon: Settings, path: '/settings', section: 'Navigation' },
  { id: 'attack-map', label: 'Attack Surface Map', icon: Globe, path: '/attack-map', section: 'Navigation' },
  { id: 'trends', label: 'Trend View', icon: BarChart3, path: '/trends', section: 'Navigation' },
];

export default function CommandPalette({ isOpen, onClose }) {
  const [query, setQuery] = useState('');
  const [selectedIndex, setSelectedIndex] = useState(0);
  const inputRef = useRef(null);
  const navigate = useNavigate();

  const filtered = commands.filter(cmd =>
    cmd.label.toLowerCase().includes(query.toLowerCase())
  );

  useEffect(() => {
    if (isOpen) {
      setQuery('');
      setSelectedIndex(0);
      setTimeout(() => inputRef.current?.focus(), 50);
    }
  }, [isOpen]);

  useEffect(() => {
    const handleKeyDown = (e) => {
      if (!isOpen) return;

      if (e.key === 'Escape') { onClose(); return; }
      if (e.key === 'ArrowDown') { e.preventDefault(); setSelectedIndex(i => Math.min(i + 1, filtered.length - 1)); }
      if (e.key === 'ArrowUp') { e.preventDefault(); setSelectedIndex(i => Math.max(i - 1, 0)); }
      if (e.key === 'Enter' && filtered[selectedIndex]) {
        navigate(filtered[selectedIndex].path);
        onClose();
      }
    };

    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [isOpen, filtered, selectedIndex, navigate, onClose]);

  if (!isOpen) return null;

  return (
    <div className="command-palette-overlay" onClick={onClose}>
      <div className="command-palette" onClick={e => e.stopPropagation()}>
        <div style={{ display: 'flex', alignItems: 'center', padding: '0 16px' }}>
          <Search size={18} style={{ color: 'var(--text-muted)' }} />
          <input
            ref={inputRef}
            className="command-palette-input"
            placeholder="Search commands..."
            value={query}
            onChange={e => { setQuery(e.target.value); setSelectedIndex(0); }}
            style={{ border: 'none', borderBottom: '1px solid var(--border-default)' }}
          />
        </div>
        <div className="command-palette-results">
          {filtered.length === 0 ? (
            <div style={{ padding: 20, textAlign: 'center', color: 'var(--text-muted)' }}>
              No results found
            </div>
          ) : (
            filtered.map((cmd, i) => {
              const Icon = cmd.icon;
              return (
                <div
                  key={cmd.id}
                  className={`command-result ${i === selectedIndex ? 'active' : ''}`}
                  onClick={() => { navigate(cmd.path); onClose(); }}
                  onMouseEnter={() => setSelectedIndex(i)}
                >
                  <Icon size={18} />
                  <span>{cmd.label}</span>
                  <span className="command-result-label">{cmd.section}</span>
                  {i === selectedIndex && <ArrowRight size={14} style={{ color: 'var(--accent)' }} />}
                </div>
              );
            })
          )}
        </div>
        <div style={{
          padding: '8px 16px',
          borderTop: '1px solid var(--border-default)',
          fontSize: '0.7rem',
          color: 'var(--text-muted)',
          display: 'flex',
          gap: 16,
        }}>
          <span>↑↓ Navigate</span>
          <span>↵ Select</span>
          <span>esc Close</span>
        </div>
      </div>
    </div>
  );
}
