import { useState, useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import { Zap, ShieldCheck, AlertTriangle, Info } from 'lucide-react';
import { useToast } from '../components/Toast';
import api from '../lib/api';

export default function NewScan() {
  const [targets, setTargets] = useState([]);
  const [modules, setModules] = useState([]);
  const [selectedTarget, setSelectedTarget] = useState('');
  const [targetUrl, setTargetUrl] = useState('');
  const [selectedModules, setSelectedModules] = useState([]);
  const [authorized, setAuthorized] = useState(false);
  const [step, setStep] = useState(1);
  const [launching, setLaunching] = useState(false);
  const navigate = useNavigate();
  const { addToast } = useToast();

  useEffect(() => {
    Promise.all([api.getTargets(), api.getModules()])
      .then(([t, m]) => { setTargets(t); setModules(m); })
      .catch(() => {});
  }, []);

  const toggleModule = (name) => {
    setSelectedModules(prev =>
      prev.includes(name) ? prev.filter(m => m !== name) : [...prev, name]
    );
  };

  const selectAll = () => setSelectedModules(modules.map(m => m.name));
  const clearAll = () => setSelectedModules([]);

  const handleLaunch = async () => {
    if (!authorized) { addToast('You must confirm authorization', 'critical'); return; }
    setLaunching(true);
    try {
      const scan = await api.createScan({
        target_id: parseInt(selectedTarget),
        target_url: targetUrl,
        modules: selectedModules,
        authorization_confirmed: true,
        config: {},
      });
      addToast('Scan launched successfully!', 'success');
      navigate(`/scan/${scan.id}`);
    } catch (err) {
      addToast(err.message, 'critical');
    } finally {
      setLaunching(false);
    }
  };

  return (
    <div className="animate-fade-in">
      <div className="page-header">
        <h1>New Scan</h1>
        <p>Configure and launch a security assessment</p>
      </div>

      {/* Progress Steps */}
      <div style={{ display: 'flex', gap: 4, marginBottom: 32 }}>
        {['Target', 'Modules', 'Confirm'].map((label, i) => (
          <div key={label} style={{
            flex: 1, height: 4, borderRadius: 2,
            background: step > i ? 'var(--accent)' : 'var(--bg-elevated)',
            transition: 'background var(--transition-normal)',
          }} />
        ))}
      </div>

      {step === 1 && (
        <div className="card" style={{ maxWidth: 640 }}>
          <h2 style={{ fontSize: '1.1rem', fontWeight: 700, marginBottom: 20 }}>1. Select Target</h2>

          <label style={{ fontSize: '0.85rem', color: 'var(--text-secondary)', display: 'block', marginBottom: 6 }}>
            Authorized Target
          </label>
          <select className="select" value={selectedTarget} onChange={e => setSelectedTarget(e.target.value)}>
            <option value="">— Select a target —</option>
            {targets.map(t => (
              <option key={t.id} value={t.id}>{t.domain} ({t.authorization_reference})</option>
            ))}
          </select>

          <label style={{ fontSize: '0.85rem', color: 'var(--text-secondary)', display: 'block', marginBottom: 6, marginTop: 20 }}>
            Target URL
          </label>
          <input
            className="input input-mono"
            placeholder="http://localhost:8080/"
            value={targetUrl}
            onChange={e => setTargetUrl(e.target.value)}
          />

          <div style={{ display: 'flex', gap: 12, marginTop: 24 }}>
            <button
              className="btn btn-primary"
              disabled={!selectedTarget || !targetUrl}
              onClick={() => setStep(2)}
            >
              Continue
            </button>
          </div>
        </div>
      )}

      {step === 2 && (
        <div className="card">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 20 }}>
            <h2 style={{ fontSize: '1.1rem', fontWeight: 700 }}>2. Select Modules</h2>
            <div style={{ display: 'flex', gap: 8 }}>
              <button className="btn btn-sm btn-secondary" onClick={selectAll}>Select All</button>
              <button className="btn btn-sm btn-ghost" onClick={clearAll}>Clear</button>
            </div>
          </div>

          <div className="checkbox-group">
            {modules.map(mod => (
              <label key={mod.name} className={`checkbox-item ${selectedModules.includes(mod.name) ? 'selected' : ''}`}>
                <input
                  type="checkbox"
                  checked={selectedModules.includes(mod.name)}
                  onChange={() => toggleModule(mod.name)}
                />
                <div>
                  <div style={{ fontWeight: 600, fontSize: '0.9rem', marginBottom: 2 }}>{mod.name}</div>
                  <div style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>{mod.description}</div>
                  <div style={{ fontSize: '0.7rem', color: 'var(--text-muted)', marginTop: 4 }}>
                    {mod.owasp_mapping} • {mod.category}
                  </div>
                </div>
              </label>
            ))}
          </div>

          <div style={{ display: 'flex', gap: 12, marginTop: 24 }}>
            <button className="btn btn-ghost" onClick={() => setStep(1)}>Back</button>
            <button
              className="btn btn-primary"
              disabled={selectedModules.length === 0}
              onClick={() => setStep(3)}
            >
              Continue ({selectedModules.length} modules)
            </button>
          </div>
        </div>
      )}

      {step === 3 && (
        <div className="card" style={{ maxWidth: 640 }}>
          <h2 style={{ fontSize: '1.1rem', fontWeight: 700, marginBottom: 20 }}>3. Authorization Confirmation</h2>

          <div style={{
            padding: 16, borderRadius: 'var(--radius-md)',
            background: 'var(--medium-bg)', border: '1px solid var(--medium-border)',
            marginBottom: 20,
          }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 8 }}>
              <AlertTriangle size={18} style={{ color: 'var(--medium)' }} />
              <strong style={{ color: 'var(--medium)' }}>Authorization Required</strong>
            </div>
            <p style={{ fontSize: '0.85rem', color: 'var(--text-secondary)' }}>
              You are about to scan <strong>{targetUrl}</strong> with {selectedModules.length} modules.
              This scan will send active probes to the target. Ensure you have explicit written authorization.
            </p>
          </div>

          <div style={{ marginBottom: 20, fontSize: '0.85rem' }}>
            <div><strong>Target:</strong> {targetUrl}</div>
            <div><strong>Modules:</strong> {selectedModules.join(', ')}</div>
          </div>

          <label style={{
            display: 'flex', alignItems: 'flex-start', gap: 10, padding: 16, cursor: 'pointer',
            background: authorized ? 'var(--success-bg)' : 'var(--bg-input)',
            border: `1px solid ${authorized ? 'var(--success)' : 'var(--border-default)'}`,
            borderRadius: 'var(--radius-md)', transition: 'all var(--transition-fast)',
          }}>
            <input type="checkbox" checked={authorized} onChange={e => setAuthorized(e.target.checked)} style={{ marginTop: 2 }} />
            <div>
              <div style={{ fontWeight: 600, fontSize: '0.9rem' }}>
                <ShieldCheck size={16} style={{ verticalAlign: 'middle', marginRight: 6 }} />
                I confirm I am authorized to test this target
              </div>
              <div style={{ fontSize: '0.75rem', color: 'var(--text-secondary)', marginTop: 4 }}>
                I have explicit written authorization to perform security testing against this target.
                I understand this scan will send active probes and is logged in the audit trail.
              </div>
            </div>
          </label>

          <div style={{ display: 'flex', gap: 12, marginTop: 24 }}>
            <button className="btn btn-ghost" onClick={() => setStep(2)}>Back</button>
            <button
              className="btn btn-primary btn-lg"
              disabled={!authorized || launching}
              onClick={handleLaunch}
              style={{ animation: authorized ? 'pulse-glow 2s infinite' : 'none' }}
            >
              <Zap size={18} /> {launching ? 'Launching...' : 'Launch Scan'}
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
