import { useState, useEffect, useMemo } from 'react';
import { Link } from 'react-router-dom';
import { Search, Filter, Globe, ChevronDown, ChevronUp } from 'lucide-react';
import SeverityBadge from '../components/SeverityBadge';
import { SkeletonTable } from '../components/SkeletonLoader';
import EmptyState from '../components/EmptyState';
import api from '../lib/api';

const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

export default function Findings() {
  const [scans, setScans] = useState([]);
  const [allFindings, setAllFindings] = useState([]);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState('');
  const [severityFilter, setSeverityFilter] = useState('');
  const [moduleFilter, setModuleFilter] = useState('');
  const [collapsedTargets, setCollapsedTargets] = useState({});

  useEffect(() => {
    api.getScans({ limit: 50 })
      .then(async (scans) => {
        setScans(scans);
        const done = scans.filter(s => ['completed', 'interrupted', 'failed'].includes(s.status));
        const findingsArrays = await Promise.all(done.map(s => api.getScanFindings(s.id).catch(() => [])));
        // Enrich findings with target domain
        const enriched = findingsArrays.flat().map(f => {
          const scan = done.find(s => s.id === f.scan_id);
          return { ...f, target_domain: scan?.target_domain || 'unknown' };
        });
        setAllFindings(enriched);
      })
      .catch(() => {})
      .finally(() => setLoading(false));
  }, []);

  // Get unique modules
  const modules = useMemo(() => [...new Set(allFindings.map(f => f.module))].sort(), [allFindings]);

  // Filter
  const filtered = useMemo(() => {
    return allFindings.filter(f => {
      if (severityFilter && f.severity !== severityFilter) return false;
      if (moduleFilter && f.module !== moduleFilter) return false;
      if (search) {
        const q = search.toLowerCase();
        if (!f.title.toLowerCase().includes(q) &&
            !f.module.toLowerCase().includes(q) &&
            !f.description?.toLowerCase().includes(q) &&
            !(f.target_domain || '').toLowerCase().includes(q)) return false;
      }
      return true;
    });
  }, [allFindings, severityFilter, moduleFilter, search]);

  // Group by target
  const groupedByTarget = useMemo(() => {
    const groups = {};
    filtered.forEach(f => {
      const target = f.target_domain || 'unknown';
      if (!groups[target]) groups[target] = [];
      groups[target].push(f);
    });
    // Sort findings within each target by severity
    Object.values(groups).forEach(arr => {
      arr.sort((a, b) => (SEVERITY_ORDER[a.severity] ?? 5) - (SEVERITY_ORDER[b.severity] ?? 5));
    });
    return groups;
  }, [filtered]);

  const toggleTarget = (target) => {
    setCollapsedTargets(prev => ({ ...prev, [target]: !prev[target] }));
  };

  // Severity summary for a group
  const severitySummary = (findings) => {
    const counts = {};
    findings.forEach(f => { counts[f.severity] = (counts[f.severity] || 0) + 1; });
    return counts;
  };

  if (loading) return <div><div className="page-header"><h1>Findings</h1></div><SkeletonTable /></div>;

  return (
    <div className="animate-fade-in">
      <div className="page-header">
        <h1>Findings</h1>
        <p>{allFindings.length} findings across {Object.keys(groupedByTarget).length} target{Object.keys(groupedByTarget).length !== 1 ? 's' : ''}</p>
      </div>

      {/* Filters */}
      <div style={{ display: 'flex', gap: 12, marginBottom: 20, flexWrap: 'wrap' }}>
        <div style={{ position: 'relative', flex: 1, minWidth: 250, maxWidth: 400 }}>
          <Search size={16} style={{ position: 'absolute', left: 12, top: '50%', transform: 'translateY(-50%)', color: 'var(--text-muted)' }} />
          <input className="input" placeholder="Search findings, modules, targets..." value={search} onChange={e => setSearch(e.target.value)} style={{ paddingLeft: 36 }} />
        </div>
        <select className="select" style={{ width: 150 }} value={severityFilter} onChange={e => setSeverityFilter(e.target.value)}>
          <option value="">All Severities</option>
          {['critical', 'high', 'medium', 'low', 'info'].map(s => <option key={s} value={s}>{s.charAt(0).toUpperCase() + s.slice(1)}</option>)}
        </select>
        <select className="select" style={{ width: 180 }} value={moduleFilter} onChange={e => setModuleFilter(e.target.value)}>
          <option value="">All Modules</option>
          {modules.map(m => <option key={m} value={m}>{m}</option>)}
        </select>
      </div>

      {/* Severity Summary Chips */}
      {allFindings.length > 0 && (
        <div style={{ display: 'flex', gap: 8, marginBottom: 20, flexWrap: 'wrap' }}>
          {Object.entries(severitySummary(filtered))
            .sort((a, b) => (SEVERITY_ORDER[a[0]] ?? 5) - (SEVERITY_ORDER[b[0]] ?? 5))
            .map(([sev, count]) => (
            <span key={sev} style={{
              padding: '4px 12px', borderRadius: 16, fontSize: '0.78rem', fontWeight: 600,
              background: sev === 'critical' ? 'rgba(255,59,59,0.15)' :
                          sev === 'high' ? 'rgba(255,107,53,0.15)' :
                          sev === 'medium' ? 'rgba(255,184,0,0.15)' :
                          sev === 'low' ? 'rgba(0,217,255,0.15)' : 'rgba(139,148,158,0.15)',
              color: sev === 'critical' ? '#FF3B3B' :
                     sev === 'high' ? '#FF6B35' :
                     sev === 'medium' ? '#FFB800' :
                     sev === 'low' ? '#00D9FF' : '#8B949E',
            }}>
              {count} {sev}
            </span>
          ))}
        </div>
      )}

      {/* Grouped Findings */}
      {Object.keys(groupedByTarget).length > 0 ? (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
          {Object.entries(groupedByTarget).map(([target, targetFindings]) => {
            const isCollapsed = collapsedTargets[target];
            const summary = severitySummary(targetFindings);
            return (
              <div key={target} className="card" style={{ overflow: 'hidden' }}>
                {/* Target Header */}
                <div
                  onClick={() => toggleTarget(target)}
                  style={{
                    display: 'flex', justifyContent: 'space-between', alignItems: 'center',
                    padding: '14px 20px', cursor: 'pointer',
                    borderBottom: isCollapsed ? 'none' : '1px solid var(--border-subtle)',
                    background: 'var(--bg-card)',
                  }}
                >
                  <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                    <Globe size={18} style={{ color: 'var(--cyan)' }} />
                    <span style={{ fontFamily: 'var(--font-mono)', fontWeight: 700, fontSize: '0.95rem' }}>{target}</span>
                    <span style={{ fontSize: '0.78rem', color: 'var(--text-secondary)', marginLeft: 4 }}>
                      ({targetFindings.length} finding{targetFindings.length !== 1 ? 's' : ''})
                    </span>
                  </div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                    {Object.entries(summary)
                      .sort((a, b) => (SEVERITY_ORDER[a[0]] ?? 5) - (SEVERITY_ORDER[b[0]] ?? 5))
                      .map(([sev, count]) => (
                      <span key={sev} style={{
                        padding: '2px 8px', borderRadius: 10, fontSize: '0.68rem', fontWeight: 600,
                        background: sev === 'critical' ? 'rgba(255,59,59,0.2)' :
                                    sev === 'high' ? 'rgba(255,107,53,0.2)' :
                                    sev === 'medium' ? 'rgba(255,184,0,0.2)' :
                                    sev === 'low' ? 'rgba(0,217,255,0.2)' : 'rgba(139,148,158,0.2)',
                        color: sev === 'critical' ? '#FF3B3B' :
                               sev === 'high' ? '#FF6B35' :
                               sev === 'medium' ? '#FFB800' :
                               sev === 'low' ? '#00D9FF' : '#8B949E',
                      }}>
                        {count}
                      </span>
                    ))}
                    {isCollapsed ? <ChevronDown size={16} /> : <ChevronUp size={16} />}
                  </div>
                </div>

                {/* Findings Table */}
                {!isCollapsed && (
                  <div className="table-container">
                    <table>
                      <thead>
                        <tr>
                          <th style={{ width: 100 }}>Severity</th>
                          <th>Title</th>
                          <th style={{ width: 130 }}>Module</th>
                          <th style={{ width: 120 }}>OWASP</th>
                          <th style={{ width: 60 }}>CVSS</th>
                          <th style={{ width: 60 }}>Scan</th>
                        </tr>
                      </thead>
                      <tbody>
                        {targetFindings.map(f => (
                          <tr key={f.id}>
                            <td><SeverityBadge severity={f.severity} /></td>
                            <td>
                              <Link to={`/findings/${f.id}`} style={{ color: 'var(--text-primary)', fontWeight: 500 }}>
                                {f.title}
                              </Link>
                            </td>
                            <td style={{ fontFamily: 'var(--font-mono)', fontSize: '0.78rem' }}>{f.module}</td>
                            <td style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
                              {f.owasp_category ? (f.owasp_category.length > 20 ? f.owasp_category.slice(0, 20) + '…' : f.owasp_category) : '—'}
                            </td>
                            <td style={{ fontFamily: 'var(--font-mono)', fontWeight: 600 }}>{f.cvss_score?.toFixed(1) || '—'}</td>
                            <td><Link to={`/scan/${f.scan_id}`} style={{ fontFamily: 'var(--font-mono)', fontSize: '0.78rem' }}>#{f.scan_id}</Link></td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      ) : (
        <EmptyState
          title="No findings found"
          description={search || severityFilter || moduleFilter ? 'Try adjusting your filters' : 'Launch a scan to discover vulnerabilities'}
          action={!search && !severityFilter && !moduleFilter ? 'Launch Scan' : undefined}
          onAction={() => window.location.href = '/scan/new'}
        />
      )}
    </div>
  );
}
