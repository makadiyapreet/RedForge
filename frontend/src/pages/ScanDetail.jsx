import { useState, useEffect, useCallback } from 'react';
import { useParams, Link } from 'react-router-dom';
import { Activity, CheckCircle, XCircle, Clock, ChevronDown, ChevronUp, AlertTriangle, RotateCcw } from 'lucide-react';
import SeverityBadge from '../components/SeverityBadge';
import { SkeletonCard } from '../components/SkeletonLoader';
import { useWebSocket } from '../hooks/useWebSocket';
import api from '../lib/api';

const STATUS_CONFIG = {
  running: { icon: Activity, color: 'var(--success)', label: 'RUNNING', animate: true },
  completed: { icon: CheckCircle, color: 'var(--success)', label: 'COMPLETED' },
  failed: { icon: XCircle, color: 'var(--critical)', label: 'FAILED' },
  interrupted: { icon: AlertTriangle, color: 'var(--medium)', label: 'INTERRUPTED' },
  pending: { icon: Clock, color: 'var(--text-muted)', label: 'PENDING' },
  cancelled: { icon: XCircle, color: 'var(--text-muted)', label: 'CANCELLED' },
};

export default function ScanDetail() {
  const { id } = useParams();
  const [scan, setScan] = useState(null);
  const [findings, setFindings] = useState([]);
  const [loading, setLoading] = useState(true);
  const [showLog, setShowLog] = useState(false);
  const [logMessages, setLogMessages] = useState([]);

  const wsUrl = scan?.job_id ? api.getWebSocketUrl(scan.job_id) : null;
  const { lastMessage, isConnected } = useWebSocket(wsUrl);

  // Fetch scan data and findings
  const fetchData = useCallback(async () => {
    try {
      const [s, f] = await Promise.all([
        api.getScan(id),
        api.getScanFindings(id),
      ]);
      setScan(s);
      setFindings(f);
      return s;
    } catch {
      return null;
    }
  }, [id]);

  // Initial load
  useEffect(() => {
    fetchData().finally(() => setLoading(false));
  }, [fetchData]);

  // Auto-poll while scan is running/pending — refresh every 3 seconds
  useEffect(() => {
    if (!scan) return;
    const isActive = scan.status === 'running' || scan.status === 'pending';
    if (!isActive) return;

    const interval = setInterval(async () => {
      const updated = await fetchData();
      if (updated && updated.status !== 'running' && updated.status !== 'pending') {
        clearInterval(interval);
      }
    }, 3000);

    return () => clearInterval(interval);
  }, [scan?.status, fetchData]);

  // WebSocket: live log + finding stream
  useEffect(() => {
    if (!lastMessage) return;

    if (lastMessage.type === 'finding_discovered') {
      // Add to findings if not already present (API poll will also catch these)
      setFindings(prev => {
        const title = lastMessage.finding?.title;
        if (prev.some(f => f.title === title)) return prev;
        return [...prev, lastMessage.finding];
      });
    }

    if (lastMessage.type === 'scan_completed' || lastMessage.type === 'scan_failed') {
      setScan(prev => ({
        ...prev,
        status: lastMessage.type === 'scan_completed' ? 'completed' : 'failed',
      }));
      // Final refresh to get DB-persisted data
      fetchData();
    }

    // Log all events
    const logLine = `[${new Date().toLocaleTimeString()}] ${lastMessage.type}`;
    const detail = lastMessage.module ? `: ${lastMessage.module}` :
                   lastMessage.finding?.title ? `: ${lastMessage.finding.title}` : '';
    setLogMessages(prev => [...prev, logLine + detail]);
  }, [lastMessage, fetchData]);

  if (loading) return <div><div className="page-header"><h1>Scan Detail</h1></div><SkeletonCard height={400} /></div>;
  if (!scan) return <div className="card">Scan not found.</div>;

  const statusCfg = STATUS_CONFIG[scan.status] || STATUS_CONFIG.pending;
  const StatusIcon = statusCfg.icon;
  const moduleProgress = scan.module_progress || {};
  const isActive = scan.status === 'running' || scan.status === 'pending';

  // Build module status from findings (since job queue progress may not be available)
  const moduleStatus = {};
  (scan.modules_used || []).forEach(mod => {
    const jp = moduleProgress[mod];
    const modFindings = findings.filter(f => f.module === mod);
    if (jp?.status === 'completed' || jp?.status === 'failed') {
      moduleStatus[mod] = { status: jp.status, findings: jp.findings_count || modFindings.length };
    } else if (modFindings.length > 0) {
      moduleStatus[mod] = { status: 'completed', findings: modFindings.length };
    } else if (jp?.status === 'running') {
      moduleStatus[mod] = { status: 'running', findings: 0 };
    } else {
      moduleStatus[mod] = { status: isActive ? 'pending' : (scan.status === 'completed' ? 'completed' : 'unknown'), findings: 0 };
    }
  });

  const completedModules = Object.values(moduleStatus).filter(m => m.status === 'completed' || m.status === 'failed').length;
  const totalModules = (scan.modules_used || []).length;
  const overallProgress = totalModules > 0 ? Math.round((completedModules / totalModules) * 100) : 0;

  return (
    <div className="animate-fade-in">
      <div className="page-header" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <div>
          <h1>Scan #{scan.id}</h1>
          <p style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <StatusIcon size={18} style={{ color: statusCfg.color }} className={statusCfg.animate ? 'animate-pulse' : ''} />
            <span style={{ color: statusCfg.color, fontWeight: 600 }}>{statusCfg.label}</span>
            <span style={{ color: 'var(--text-secondary)' }}>— {scan.target_domain || 'Target'}</span>
            {isConnected && <span style={{ fontSize: '0.7rem', color: 'var(--success)', marginLeft: 8 }}>● LIVE</span>}
          </p>
        </div>
        <button className="btn btn-ghost" onClick={fetchData} title="Refresh">
          <RotateCcw size={16} />
        </button>
      </div>

      {/* Overall Progress */}
      {isActive && (
        <div className="card" style={{ marginBottom: 16, padding: '16px 20px' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 8, fontSize: '0.85rem' }}>
            <span style={{ fontWeight: 600 }}>Overall Progress</span>
            <span style={{ fontFamily: 'var(--font-mono)', color: 'var(--accent)' }}>{overallProgress}% ({completedModules}/{totalModules} modules)</span>
          </div>
          <div className="progress-bar" style={{ height: 6 }}>
            <div className="progress-fill" style={{ width: `${overallProgress}%`, transition: 'width 0.5s ease' }} />
          </div>
        </div>
      )}

      {/* Module Progress */}
      <div className="card" style={{ marginBottom: 24 }}>
        <div className="card-header"><span className="card-title">Module Progress ({completedModules}/{totalModules})</span></div>
        <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
          {(scan.modules_used || []).map(mod => {
            const ms = moduleStatus[mod] || {};
            const isCompleted = ms.status === 'completed';
            const isFailed = ms.status === 'failed';
            const isRunning = ms.status === 'running';
            const pct = isCompleted || isFailed ? 100 : isRunning ? 50 : 0;
            return (
              <div key={mod}>
                <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 4, fontSize: '0.85rem' }}>
                  <span style={{ fontFamily: 'var(--font-mono)', fontWeight: 600 }}>{mod}</span>
                  <span style={{ color: 'var(--text-secondary)', fontSize: '0.75rem' }}>
                    {isCompleted ? '✓ Done' : isFailed ? '✗ Failed' : isRunning ? '⟳ Running...' : isActive ? '◌ Waiting' : '—'}
                    {ms.findings > 0 && <span style={{ color: 'var(--accent)', marginLeft: 6 }}>({ms.findings} findings)</span>}
                  </span>
                </div>
                <div className="progress-bar">
                  <div className="progress-fill" style={{
                    width: `${pct}%`,
                    background: isFailed ? 'var(--critical)' : isCompleted ? 'var(--success)' : isRunning ? 'var(--accent)' : 'var(--bg-elevated)',
                    transition: 'width 0.5s ease',
                  }} />
                </div>
              </div>
            );
          })}
        </div>
      </div>

      {/* Findings */}
      <div className="card" style={{ marginBottom: 24 }}>
        <div className="card-header">
          <span className="card-title">Findings ({findings.length})</span>
        </div>
        {findings.length > 0 ? (
          <div className="table-container">
            <table>
              <thead><tr><th>Severity</th><th>Title</th><th>Module</th><th>CVSS</th></tr></thead>
              <tbody>
                {findings.map((f, i) => (
                  <tr key={f.id || i}>
                    <td><SeverityBadge severity={f.severity} /></td>
                    <td>
                      {f.id ? <Link to={`/findings/${f.id}`} style={{ color: 'var(--text-primary)', fontWeight: 500 }}>{f.title}</Link> : f.title}
                    </td>
                    <td style={{ fontFamily: 'var(--font-mono)', fontSize: '0.8rem' }}>{f.module}</td>
                    <td style={{ fontFamily: 'var(--font-mono)' }}>{f.cvss_score?.toFixed(1) || '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div style={{ padding: 20, textAlign: 'center', color: 'var(--text-muted)' }}>
            {isActive ? 'Scanning... findings will appear here as modules complete' : 'No findings discovered'}
          </div>
        )}
      </div>

      {/* Terminal Log */}
      <div className="card">
        <div className="card-header" style={{ cursor: 'pointer' }} onClick={() => setShowLog(!showLog)}>
          <span className="card-title">Live Log ({logMessages.length} events)</span>
          {showLog ? <ChevronUp size={16} /> : <ChevronDown size={16} />}
        </div>
        {showLog && (
          <div className="terminal">
            {logMessages.length > 0 ? logMessages.map((msg, i) => (
              <div key={i} className={`terminal-line ${msg.includes('completed') ? 'success' : msg.includes('failed') ? 'error' : 'info'}`}>
                {msg}
              </div>
            )) : (
              <div className="terminal-line" style={{ color: 'var(--text-muted)' }}>
                {isActive ? '> Waiting for log messages...' : '> No log data available'}
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
