import { useState, useEffect } from 'react';
import { LineChart, Line, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer, Legend } from 'recharts';
import { TrendingUp } from 'lucide-react';
import EmptyState from '../components/EmptyState';
import api from '../lib/api';

export default function TrendView() {
  const [scans, setScans] = useState([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    api.getScans({ limit: 100 })
      .then(setScans)
      .catch(() => {})
      .finally(() => setLoading(false));
  }, []);

  // Build trend data from scan history
  const trendData = scans
    .filter(s => s.status === 'completed' && s.started_at)
    .sort((a, b) => new Date(a.started_at) - new Date(b.started_at))
    .map((s, i) => ({
      name: s.started_at?.slice(5, 10) || `Scan ${i}`,
      scan_id: s.id,
      findings: s.findings_count || 0,
    }));

  return (
    <div className="animate-fade-in">
      <div className="page-header">
        <h1>Trend View</h1>
        <p>Track findings over time across scan history</p>
      </div>

      {trendData.length > 1 ? (
        <div className="card" style={{ marginBottom: 24 }}>
          <div className="card-header"><span className="card-title">Findings Over Time</span></div>
          <ResponsiveContainer width="100%" height={350}>
            <LineChart data={trendData}>
              <CartesianGrid strokeDasharray="3 3" stroke="var(--border-default)" />
              <XAxis dataKey="name" stroke="var(--text-muted)" fontSize={12} />
              <YAxis stroke="var(--text-muted)" fontSize={12} />
              <Tooltip
                contentStyle={{ background: 'var(--bg-card)', border: '1px solid var(--border-default)', borderRadius: 8 }}
                itemStyle={{ color: 'var(--text-primary)' }}
              />
              <Legend />
              <Line type="monotone" dataKey="findings" stroke="var(--accent)" strokeWidth={2} dot={{ fill: 'var(--accent)' }} name="Total Findings" />
            </LineChart>
          </ResponsiveContainer>
        </div>
      ) : (
        <div className="card">
          <EmptyState
            icon={TrendingUp}
            title="Not enough data for trends"
            description="Complete at least 2 scans to see trend analysis. This view tracks findings over time for regression tracking."
            action="Launch Scan"
            onAction={() => window.location.href = '/scan/new'}
          />
        </div>
      )}

      {/* Scan History Table */}
      {scans.length > 0 && (
        <div className="card">
          <div className="card-header"><span className="card-title">Scan History</span></div>
          <div className="table-container">
            <table>
              <thead><tr><th>Scan</th><th>Target</th><th>Status</th><th>Modules</th><th>Date</th></tr></thead>
              <tbody>
                {scans.slice(0, 20).map(s => (
                  <tr key={s.id}>
                    <td style={{ fontFamily: 'var(--font-mono)' }}>#{s.id}</td>
                    <td>{s.target_domain || 'N/A'}</td>
                    <td>
                      <span className={`badge badge-${s.status === 'completed' ? 'low' : s.status === 'running' ? 'medium' : 'info'}`}>
                        {s.status}
                      </span>
                    </td>
                    <td style={{ fontSize: '0.8rem' }}>{s.modules_used?.length || 0} modules</td>
                    <td style={{ fontSize: '0.8rem', color: 'var(--text-secondary)' }}>{s.started_at?.slice(0, 19)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
