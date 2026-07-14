import { useState, useEffect } from 'react';
import { Plus, Trash2, Sun, Moon, Key, Gauge } from 'lucide-react';
import { useToast } from '../components/Toast';
import api from '../lib/api';

export default function SettingsPage({ theme, setTheme }) {
  const [targets, setTargets] = useState([]);
  const [newDomain, setNewDomain] = useState('');
  const [newAuth, setNewAuth] = useState('');
  const { addToast } = useToast();

  useEffect(() => {
    api.getTargets().then(setTargets).catch(() => {});
  }, []);

  const handleAddTarget = async () => {
    if (!newDomain || !newAuth) return;
    try {
      const target = await api.createTarget({ domain: newDomain, authorization_reference: newAuth });
      setTargets(prev => [target, ...prev]);
      setNewDomain('');
      setNewAuth('');
      addToast(`Target '${newDomain}' added`, 'success');
    } catch (err) {
      addToast(err.message, 'critical');
    }
  };

  const handleDeleteTarget = async (id, domain) => {
    try {
      await api.deleteTarget(id);
      setTargets(prev => prev.filter(t => t.id !== id));
      addToast(`Target '${domain}' removed`, 'info');
    } catch (err) {
      addToast(err.message, 'critical');
    }
  };

  return (
    <div className="animate-fade-in">
      <div className="page-header">
        <h1>Settings</h1>
        <p>Configure RedForge preferences and authorized targets</p>
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 24 }}>
        {/* Authorized Targets */}
        <div className="card" style={{ gridColumn: '1 / -1' }}>
          <div className="card-header"><span className="card-title">Authorized Targets</span></div>

          <div style={{ display: 'flex', gap: 12, marginBottom: 16 }}>
            <input className="input input-mono" placeholder="domain.com" value={newDomain} onChange={e => setNewDomain(e.target.value)} style={{ flex: 1 }} />
            <input className="input" placeholder="Authorization reference" value={newAuth} onChange={e => setNewAuth(e.target.value)} style={{ flex: 1 }} />
            <button className="btn btn-primary" onClick={handleAddTarget} disabled={!newDomain || !newAuth}>
              <Plus size={16} /> Add
            </button>
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
            {targets.map(t => (
              <div key={t.id} style={{
                display: 'flex', alignItems: 'center', justifyContent: 'space-between',
                padding: '10px 12px', background: 'var(--bg-input)', borderRadius: 'var(--radius-md)',
              }}>
                <div>
                  <span style={{ fontFamily: 'var(--font-mono)', fontWeight: 600 }}>{t.domain}</span>
                  <span style={{ color: 'var(--text-secondary)', marginLeft: 12, fontSize: '0.8rem' }}>{t.authorization_reference}</span>
                </div>
                <button className="btn btn-sm btn-ghost" onClick={() => handleDeleteTarget(t.id, t.domain)} style={{ color: 'var(--critical)' }}>
                  <Trash2 size={14} />
                </button>
              </div>
            ))}
            {targets.length === 0 && (
              <div style={{ padding: 20, textAlign: 'center', color: 'var(--text-muted)', fontSize: '0.85rem' }}>
                No authorized targets configured. Add a target to start scanning.
              </div>
            )}
          </div>
        </div>

        {/* Theme */}
        <div className="card">
          <div className="card-header"><span className="card-title">Appearance</span></div>
          <div style={{ display: 'flex', gap: 12 }}>
            <button className={`btn ${theme === 'dark' ? 'btn-primary' : 'btn-secondary'}`} onClick={() => setTheme('dark')}>
              <Moon size={16} /> Dark
            </button>
            <button className={`btn ${theme === 'light' ? 'btn-primary' : 'btn-secondary'}`} onClick={() => setTheme('light')}>
              <Sun size={16} /> Light
            </button>
          </div>
        </div>

        {/* API Keys */}
        <div className="card">
          <div className="card-header"><span className="card-title">API Keys</span></div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            <div>
              <label style={{ fontSize: '0.8rem', color: 'var(--text-secondary)', display: 'block', marginBottom: 4 }}>
                <Key size={14} style={{ verticalAlign: 'middle', marginRight: 4 }} /> Shodan API Key
              </label>
              <input className="input input-mono" type="password" placeholder="Set in .env file" disabled />
            </div>
            <div>
              <label style={{ fontSize: '0.8rem', color: 'var(--text-secondary)', display: 'block', marginBottom: 4 }}>
                <Key size={14} style={{ verticalAlign: 'middle', marginRight: 4 }} /> Groq API Key
              </label>
              <input className="input input-mono" type="password" placeholder="Set in .env file" disabled />
            </div>
          </div>
          <p style={{ fontSize: '0.75rem', color: 'var(--text-muted)', marginTop: 12 }}>
            API keys are configured via environment variables. Edit your .env file.
          </p>
        </div>

        {/* Scan Settings */}
        <div className="card" style={{ gridColumn: '1 / -1' }}>
          <div className="card-header"><span className="card-title"><Gauge size={16} style={{ verticalAlign: 'middle', marginRight: 6 }} /> Scan Configuration</span></div>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: 16 }}>
            <div>
              <label style={{ fontSize: '0.8rem', color: 'var(--text-secondary)', display: 'block', marginBottom: 4 }}>Max Requests/Second</label>
              <input className="input input-mono" type="number" defaultValue={10} />
            </div>
            <div>
              <label style={{ fontSize: '0.8rem', color: 'var(--text-secondary)', display: 'block', marginBottom: 4 }}>Request Timeout (s)</label>
              <input className="input input-mono" type="number" defaultValue={30} />
            </div>
            <div>
              <label style={{ fontSize: '0.8rem', color: 'var(--text-secondary)', display: 'block', marginBottom: 4 }}>Max Concurrent Scans</label>
              <input className="input input-mono" type="number" defaultValue={3} />
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
