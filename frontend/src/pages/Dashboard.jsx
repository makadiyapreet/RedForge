import { useState, useEffect } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { PieChart, Pie, Cell, ResponsiveContainer, Tooltip } from 'recharts';
import { Zap, Target, Shield, Activity, Clock, AlertTriangle, Trash2, RotateCcw } from 'lucide-react';
import SeverityBadge from '../components/SeverityBadge';
import { SkeletonCard } from '../components/SkeletonLoader';
import EmptyState from '../components/EmptyState';
import { useToast } from '../components/Toast';
import api from '../lib/api';

const SEVERITY_COLORS = {
  critical: '#FF3B3B', high: '#FF6B35', medium: '#FFB800', low: '#00D9FF', info: '#8B949E',
};

const STATUS_STYLES = {
  running: { bg: 'rgba(56, 239, 125, 0.15)', color: '#38ef7d', label: '● Running' },
  completed: { bg: 'rgba(56, 239, 125, 0.1)', color: '#38ef7d', label: '✓ Completed' },
  failed: { bg: 'rgba(255, 59, 59, 0.15)', color: '#FF3B3B', label: '✗ Failed' },
  interrupted: { bg: 'rgba(255, 184, 0, 0.15)', color: '#FFB800', label: '⚠ Interrupted' },
  pending: { bg: 'rgba(139, 148, 158, 0.15)', color: '#8B949E', label: '◌ Pending' },
  cancelled: { bg: 'rgba(139, 148, 158, 0.15)', color: '#8B949E', label: '— Cancelled' },
};

export default function Dashboard() {
  const [stats, setStats] = useState(null);
  const [scans, setScans] = useState([]);
  const [loading, setLoading] = useState(true);
  const navigate = useNavigate();
  const { addToast } = useToast();

  const fetchAll = () => {
    setLoading(true);
    Promise.all([api.getDashboardStats(), api.getScans({ limit: 20 })])
      .then(([s, sc]) => { setStats(s); setScans(sc); })
      .catch(() => setStats({
        total_scans: 0, active_scans: 0, total_findings: 0,
        critical_findings: 0, high_findings: 0, medium_findings: 0,
        low_findings: 0, info_findings: 0, total_targets: 0, total_reports: 0,
        recent_activity: [],
      }))
      .finally(() => setLoading(false));
  };

  useEffect(() => { fetchAll(); }, []);

  // Auto-refresh if there are active scans
  useEffect(() => {
    if (stats?.active_scans > 0) {
      const interval = setInterval(fetchAll, 5000);
      return () => clearInterval(interval);
    }
  }, [stats?.active_scans]);

  const handleDeleteScan = async (e, scanId) => {
    e.stopPropagation();
    try {
      await api.deleteScan(scanId);
      addToast(`Scan #${scanId} deleted`, 'success');
      fetchAll();
    } catch (err) {
      addToast(err.message, 'critical');
    }
  };

  const handleClearAll = async () => {
    if (scans.length === 0) return;
    try {
      await api.deleteAllScans();
      addToast('All scan data cleared', 'success');
      fetchAll();
    } catch (err) {
      addToast(err.message, 'critical');
    }
  };

  if (loading && !stats) {
    return (
      <div>
        <div className="page-header"><h1>Dashboard</h1></div>
        <div className="stat-grid">
          {[1,2,3,4].map(i => <SkeletonCard key={i} height={100} />)}
        </div>
        <SkeletonCard height={300} />
      </div>
    );
  }

  const donutData = stats ? [
    { name: 'Critical', value: stats.critical_findings, color: SEVERITY_COLORS.critical },
    { name: 'High', value: stats.high_findings, color: SEVERITY_COLORS.high },
    { name: 'Medium', value: stats.medium_findings, color: SEVERITY_COLORS.medium },
    { name: 'Low', value: stats.low_findings, color: SEVERITY_COLORS.low },
    { name: 'Info', value: stats.info_findings, color: SEVERITY_COLORS.info },
  ].filter(d => d.value > 0) : [];

  return (
    <div className="animate-fade-in">
      <div className="page-header" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <div>
          <h1>Operations Dashboard</h1>
          <p>Real-time security assessment overview</p>
        </div>
        <div style={{ display: 'flex', gap: 8 }}>
          <button className="btn btn-ghost" onClick={fetchAll} title="Refresh">
            <RotateCcw size={16} />
          </button>
          <Link to="/scan/new" className="btn btn-primary">
            <Zap size={16} /> Launch Scan
          </Link>
        </div>
      </div>

      {/* Stat Cards */}
      <div className="stat-grid stagger">
        <div className="card stat-card">
          <div className="card-header"><Shield size={20} style={{ color: 'var(--cyan)' }} /></div>
          <div className="stat-value" style={{ color: 'var(--cyan)' }}>{stats?.total_scans || 0}</div>
          <div className="stat-label">Total Scans</div>
        </div>
        <div className={`card stat-card ${stats?.active_scans > 0 ? 'critical' : ''}`}>
          <div className="card-header"><Activity size={20} style={{ color: 'var(--success)' }} /></div>
          <div className="stat-value" style={{ color: 'var(--success)' }}>{stats?.active_scans || 0}</div>
          <div className="stat-label">Active Scans</div>
        </div>
        <div className={`card stat-card ${stats?.critical_findings > 0 ? 'critical' : ''}`}>
          <div className="card-header"><AlertTriangle size={20} style={{ color: 'var(--critical)' }} /></div>
          <div className="stat-value" style={{ color: 'var(--critical)' }}>{stats?.critical_findings || 0}</div>
          <div className="stat-label">Critical Findings</div>
        </div>
        <div className="card stat-card">
          <div className="card-header"><Target size={20} style={{ color: 'var(--text-secondary)' }} /></div>
          <div className="stat-value">{stats?.total_findings || 0}</div>
          <div className="stat-label">Total Findings</div>
        </div>
      </div>

      {/* Content Grid */}
      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 24, marginTop: 8 }}>
        {/* Severity Distribution */}
        <div className="card">
          <div className="card-header"><span className="card-title">Findings by Severity</span></div>
          {donutData.length > 0 ? (
            <div style={{ display: 'flex', alignItems: 'center', gap: 24 }}>
              <ResponsiveContainer width="50%" height={200}>
                <PieChart>
                  <Pie data={donutData} cx="50%" cy="50%" innerRadius={55} outerRadius={80} paddingAngle={3} dataKey="value">
                    {donutData.map((entry, i) => <Cell key={i} fill={entry.color} />)}
                  </Pie>
                  <Tooltip
                    contentStyle={{ background: 'var(--bg-card)', border: '1px solid var(--border-default)', borderRadius: 8 }}
                    itemStyle={{ color: 'var(--text-primary)' }}
                  />
                </PieChart>
              </ResponsiveContainer>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                {donutData.map(d => (
                  <div key={d.name} style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: '0.85rem' }}>
                    <div style={{ width: 10, height: 10, borderRadius: '50%', background: d.color }} />
                    <span style={{ color: 'var(--text-secondary)' }}>{d.name}</span>
                    <span style={{ fontFamily: 'var(--font-mono)', fontWeight: 600, marginLeft: 'auto' }}>{d.value}</span>
                  </div>
                ))}
              </div>
            </div>
          ) : (
            <EmptyState title="No findings yet" description="Launch your first scan to see results" />
          )}
        </div>

        {/* Recent Activity */}
        <div className="card">
          <div className="card-header"><span className="card-title">Recent Activity</span></div>
          {stats?.recent_activity?.length > 0 ? (
            <div style={{ maxHeight: 220, overflowY: 'auto', display: 'flex', flexDirection: 'column', gap: 8 }}>
              {stats.recent_activity.slice(0, 10).map((activity, i) => (
                <div key={i} style={{
                  display: 'flex', alignItems: 'center', gap: 10, padding: '8px 0',
                  borderBottom: '1px solid var(--border-subtle)', fontSize: '0.8rem',
                }}>
                  <Clock size={14} style={{ color: 'var(--text-muted)', flexShrink: 0 }} />
                  <span style={{ color: 'var(--text-secondary)', flex: 1 }}>
                    <strong style={{ color: 'var(--text-primary)' }}>{activity.action}</strong>
                    {activity.target && ` — ${activity.target}`}
                  </span>
                  <span style={{ color: 'var(--text-muted)', fontSize: '0.7rem', fontFamily: 'var(--font-mono)' }}>
                    {activity.timestamp?.slice(11, 19) || ''}
                  </span>
                </div>
              ))}
            </div>
          ) : (
            <EmptyState title="No activity yet" description="Activity will appear as you use RedForge" />
          )}
        </div>
      </div>

      {/* Scan History */}
      <div className="card" style={{ marginTop: 24 }}>
        <div className="card-header" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
          <span className="card-title">Scan History</span>
          {scans.length > 0 && (
            <button className="btn btn-sm btn-ghost" onClick={handleClearAll} style={{ color: 'var(--critical)', fontSize: '0.75rem' }}>
              <Trash2 size={13} /> Clear All
            </button>
          )}
        </div>
        {scans.length > 0 ? (
          <div className="table-container">
            <table>
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Target</th>
                  <th>Status</th>
                  <th>Modules</th>
                  <th>Started</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {scans.map(s => {
                  const st = STATUS_STYLES[s.status] || STATUS_STYLES.pending;
                  return (
                    <tr key={s.id} onClick={() => navigate(`/scan/${s.id}`)} style={{ cursor: 'pointer' }}>
                      <td style={{ fontFamily: 'var(--font-mono)', fontWeight: 600 }}>#{s.id}</td>
                      <td style={{ fontFamily: 'var(--font-mono)', fontSize: '0.85rem' }}>{s.target_domain || '—'}</td>
                      <td>
                        <span style={{
                          padding: '3px 10px', borderRadius: 20, fontSize: '0.72rem', fontWeight: 600,
                          background: st.bg, color: st.color,
                        }}>
                          {st.label}
                        </span>
                      </td>
                      <td style={{ fontSize: '0.8rem', color: 'var(--text-secondary)' }}>{s.modules_used?.length || 0} modules</td>
                      <td style={{ fontFamily: 'var(--font-mono)', fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
                        {s.started_at ? new Date(s.started_at).toLocaleString() : '—'}
                      </td>
                      <td>
                        <button
                          className="btn btn-sm btn-ghost"
                          onClick={(e) => handleDeleteScan(e, s.id)}
                          style={{ color: 'var(--critical)', padding: '4px 8px' }}
                          title="Delete scan"
                        >
                          <Trash2 size={14} />
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        ) : (
          <EmptyState title="No scans yet" description="Launch your first scan to get started" />
        )}
      </div>

      {/* Quick Stats Row */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: 16, marginTop: 24 }}>
        <div className="card" style={{ textAlign: 'center' }}>
          <div style={{ fontSize: '0.75rem', color: 'var(--text-secondary)', textTransform: 'uppercase', marginBottom: 8 }}>Targets</div>
          <div style={{ fontSize: '1.5rem', fontWeight: 700, fontFamily: 'var(--font-mono)' }}>{stats?.total_targets || 0}</div>
        </div>
        <div className="card" style={{ textAlign: 'center' }}>
          <div style={{ fontSize: '0.75rem', color: 'var(--text-secondary)', textTransform: 'uppercase', marginBottom: 8 }}>Reports</div>
          <div style={{ fontSize: '1.5rem', fontWeight: 700, fontFamily: 'var(--font-mono)' }}>{stats?.total_reports || 0}</div>
        </div>
        <div className="card" style={{ textAlign: 'center' }}>
          <div style={{ fontSize: '0.75rem', color: 'var(--text-secondary)', textTransform: 'uppercase', marginBottom: 8 }}>High + Critical</div>
          <div style={{ fontSize: '1.5rem', fontWeight: 700, fontFamily: 'var(--font-mono)', color: 'var(--critical)' }}>
            {(stats?.critical_findings || 0) + (stats?.high_findings || 0)}
          </div>
        </div>
      </div>
    </div>
  );
}
