import { useState, useEffect, useCallback } from 'react';
import { BrowserRouter, Routes, Route } from 'react-router-dom';
import Sidebar from './components/Sidebar';
import CommandPalette from './components/CommandPalette';
import { ToastProvider } from './components/Toast';
import Dashboard from './pages/Dashboard';
import NewScan from './pages/NewScan';
import ScanDetail from './pages/ScanDetail';
import Findings from './pages/Findings';
import FindingDetail from './pages/FindingDetail';
import Reports from './pages/Reports';
import ReconExplorer from './pages/ReconExplorer';
import AttackSurfaceMap from './pages/AttackSurfaceMap';
import TrendView from './pages/TrendView';
import SettingsPage from './pages/Settings';
import { useKeyboardShortcuts, SHORTCUTS } from './hooks/useKeyboardShortcuts';

function ShortcutsModal({ isOpen, onClose }) {
  if (!isOpen) return null;
  return (
    <div style={{
      position: 'fixed', inset: 0, zIndex: 9999, display: 'flex',
      alignItems: 'center', justifyContent: 'center',
      background: 'rgba(0,0,0,0.6)', backdropFilter: 'blur(4px)',
    }} onClick={onClose}>
      <div style={{
        background: 'var(--bg-card)', border: '1px solid var(--border)',
        borderRadius: 16, padding: 28, width: 400, maxWidth: '90vw',
      }} onClick={e => e.stopPropagation()}>
        <h3 style={{ margin: '0 0 16px', color: 'var(--accent-primary)', fontSize: '1rem' }}>
          ⌨️ Keyboard Shortcuts
        </h3>
        <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
          {SHORTCUTS.map((s, i) => (
            <div key={i} style={{
              display: 'flex', justifyContent: 'space-between', alignItems: 'center',
              padding: '6px 0', borderBottom: '1px solid var(--border)',
            }}>
              <span style={{ color: 'var(--text-secondary)', fontSize: '0.85rem' }}>{s.description}</span>
              <div style={{ display: 'flex', gap: 4 }}>
                {s.keys.map((k, j) => (
                  <kbd key={j} style={{
                    background: 'var(--bg-elevated)', border: '1px solid var(--border)',
                    borderRadius: 5, padding: '2px 8px', fontSize: '0.75rem',
                    fontFamily: 'var(--font-mono)', color: 'var(--text-primary)',
                    minWidth: 24, textAlign: 'center',
                  }}>{k}</kbd>
                ))}
              </div>
            </div>
          ))}
        </div>
        <p style={{ margin: '16px 0 0', color: 'var(--text-muted)', fontSize: '0.75rem', textAlign: 'center' }}>
          Press <kbd style={{ background: 'var(--bg-elevated)', padding: '1px 5px', borderRadius: 3, fontSize: '0.7rem' }}>Esc</kbd> to close
        </p>
      </div>
    </div>
  );
}

function AppContent({ theme, setTheme, sidebarCollapsed, setSidebarCollapsed, commandPaletteOpen, setCommandPaletteOpen }) {
  const [shortcutsOpen, setShortcutsOpen] = useState(false);

  useKeyboardShortcuts({ onShowHelp: () => setShortcutsOpen(true) });

  // Close shortcuts on Escape
  useEffect(() => {
    const handleEsc = (e) => {
      if (e.key === 'Escape') setShortcutsOpen(false);
    };
    window.addEventListener('keydown', handleEsc);
    return () => window.removeEventListener('keydown', handleEsc);
  }, []);

  return (
    <>
      <div className="app-layout">
        <Sidebar
          collapsed={sidebarCollapsed}
          onToggle={() => setSidebarCollapsed(c => !c)}
          onCommandPalette={() => setCommandPaletteOpen(true)}
        />
        <main className={`main-content ${sidebarCollapsed ? 'collapsed' : ''}`}>
          <Routes>
            <Route path="/" element={<Dashboard />} />
            <Route path="/scan/new" element={<NewScan />} />
            <Route path="/scan/:id" element={<ScanDetail />} />
            <Route path="/findings" element={<Findings />} />
            <Route path="/findings/:id" element={<FindingDetail />} />
            <Route path="/reports" element={<Reports />} />
            <Route path="/recon" element={<ReconExplorer />} />
            <Route path="/attack-map" element={<AttackSurfaceMap />} />
            <Route path="/trends" element={<TrendView />} />
            <Route path="/settings" element={<SettingsPage theme={theme} setTheme={setTheme} />} />
          </Routes>
        </main>
        <CommandPalette isOpen={commandPaletteOpen} onClose={() => setCommandPaletteOpen(false)} />
      </div>
      <ShortcutsModal isOpen={shortcutsOpen} onClose={() => setShortcutsOpen(false)} />
    </>
  );
}

export default function App() {
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [commandPaletteOpen, setCommandPaletteOpen] = useState(false);
  const [theme, setTheme] = useState(() => localStorage.getItem('redforge-theme') || 'dark');

  // Theme toggle
  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
    localStorage.setItem('redforge-theme', theme);
  }, [theme]);

  // Command palette shortcut (Cmd/Ctrl + K)
  useEffect(() => {
    const handleKeyDown = (e) => {
      if ((e.metaKey || e.ctrlKey) && e.key === 'k') {
        e.preventDefault();
        setCommandPaletteOpen(prev => !prev);
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, []);

  return (
    <BrowserRouter>
      <ToastProvider>
        <AppContent
          theme={theme} setTheme={setTheme}
          sidebarCollapsed={sidebarCollapsed} setSidebarCollapsed={setSidebarCollapsed}
          commandPaletteOpen={commandPaletteOpen} setCommandPaletteOpen={setCommandPaletteOpen}
        />
      </ToastProvider>
    </BrowserRouter>
  );
}
