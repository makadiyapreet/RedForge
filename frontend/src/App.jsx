import { useState, useEffect } from 'react';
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
      </ToastProvider>
    </BrowserRouter>
  );
}
