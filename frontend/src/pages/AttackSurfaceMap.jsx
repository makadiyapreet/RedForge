import { useState, useEffect, useMemo } from 'react';
import { Globe, Shield, Server, Lock, AlertTriangle, ChevronRight, ExternalLink } from 'lucide-react';
import SeverityBadge from '../components/SeverityBadge';
import { SkeletonCard } from '../components/SkeletonLoader';
import EmptyState from '../components/EmptyState';
import api from '../lib/api';

const SEVERITY_COLORS = {
  critical: '#FF3B3B', high: '#FF6B35', medium: '#FFB800', low: '#00D9FF', info: '#8B949E',
};
const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

export default function AttackSurfaceMap() {
  const [scans, setScans] = useState([]);
  const [findings, setFindings] = useState([]);
  const [loading, setLoading] = useState(true);
  const [selectedNode, setSelectedNode] = useState(null);

  useEffect(() => {
    api.getScans({ limit: 50 })
      .then(async (allScans) => {
        setScans(allScans);
        const done = allScans.filter(s => ['completed', 'interrupted', 'failed'].includes(s.status));
        const all = await Promise.all(done.map(s => api.getScanFindings(s.id).catch(() => [])));
        const enriched = all.flat().map(f => {
          const scan = done.find(s => s.id === f.scan_id);
          return { ...f, target_domain: scan?.target_domain || 'unknown' };
        });
        setFindings(enriched);
      })
      .catch(() => {})
      .finally(() => setLoading(false));
  }, []);

  // Build attack surface tree: Target → Category → Findings
  const surfaceTree = useMemo(() => {
    const tree = {};
    findings.forEach(f => {
      const target = f.target_domain || 'unknown';
      if (!tree[target]) tree[target] = {};

      const cat = f.owasp_category || f.module || 'Other';
      if (!tree[target][cat]) tree[target][cat] = [];
      tree[target][cat].push(f);
    });

    // Sort categories by highest severity within
    Object.keys(tree).forEach(target => {
      const sorted = Object.entries(tree[target]).sort((a, b) => {
        const aSev = Math.min(...a[1].map(f => SEVERITY_ORDER[f.severity] ?? 5));
        const bSev = Math.min(...b[1].map(f => SEVERITY_ORDER[f.severity] ?? 5));
        return aSev - bSev;
      });
      tree[target] = Object.fromEntries(sorted);
    });
    return tree;
  }, [findings]);

  // Module-level attack surface summary
  const moduleStats = useMemo(() => {
    const stats = {};
    findings.forEach(f => {
      if (!stats[f.module]) stats[f.module] = { count: 0, severities: {} };
      stats[f.module].count++;
      stats[f.module].severities[f.severity] = (stats[f.module].severities[f.severity] || 0) + 1;
    });
    return stats;
  }, [findings]);

  // Get worst severity for a category
  const getWorstSeverity = (catFindings) => {
    const sevs = catFindings.map(f => SEVERITY_ORDER[f.severity] ?? 5);
    const worst = Math.min(...sevs);
    return Object.entries(SEVERITY_ORDER).find(([, v]) => v === worst)?.[0] || 'info';
  };

  if (loading) return <div><div className="page-header"><h1>Attack Surface Map</h1></div><SkeletonCard height={500} /></div>;

  if (findings.length === 0) {
    return (
      <div className="animate-fade-in">
        <div className="page-header">
          <h1>Attack Surface Map</h1>
          <p>Visual mapping of the entire target's attack surface</p>
        </div>
        <div className="card" style={{ minHeight: 400 }}>
          <EmptyState
            icon={Globe}
            title="No attack surface data"
            description="Complete scans to build a comprehensive attack surface map showing targets → categories → vulnerabilities."
            action="Launch Scan"
            onAction={() => window.location.href = '/scan/new'}
          />
        </div>
      </div>
    );
  }

  const targets = Object.keys(surfaceTree);
  const totalCategories = Object.values(surfaceTree).reduce((sum, cats) => sum + Object.keys(cats).length, 0);

  return (
    <div className="animate-fade-in">
      <div className="page-header">
        <h1>Attack Surface Map</h1>
        <p>{targets.length} target{targets.length !== 1 ? 's' : ''} • {totalCategories} categories • {findings.length} findings</p>
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: selectedNode ? '1fr 400px' : '1fr', gap: 24 }}>
        {/* Main Surface Map */}
        <div>
          {/* Visual Node Map */}
          <div className="card" style={{ marginBottom: 24, padding: 32 }}>
            {targets.map(target => {
              const categories = Object.entries(surfaceTree[target]);
              const targetFindings = findings.filter(f => f.target_domain === target);
              const worstSev = getWorstSeverity(targetFindings);

              return (
                <div key={target} style={{ marginBottom: targets.length > 1 ? 32 : 0 }}>
                  {/* Target Node (Center) */}
                  <div style={{ display: 'flex', alignItems: 'center', gap: 16, marginBottom: 20 }}>
                    <div style={{
                      width: 56, height: 56, borderRadius: '50%',
                      background: `linear-gradient(135deg, ${SEVERITY_COLORS[worstSev]}33, ${SEVERITY_COLORS[worstSev]}11)`,
                      border: `2px solid ${SEVERITY_COLORS[worstSev]}`,
                      display: 'flex', alignItems: 'center', justifyContent: 'center',
                      boxShadow: `0 0 20px ${SEVERITY_COLORS[worstSev]}22`,
                    }}>
                      <Globe size={24} style={{ color: SEVERITY_COLORS[worstSev] }} />
                    </div>
                    <div>
                      <div style={{ fontFamily: 'var(--font-mono)', fontWeight: 700, fontSize: '1.1rem' }}>{target}</div>
                      <div style={{ fontSize: '0.8rem', color: 'var(--text-secondary)' }}>
                        {categories.length} categories • {targetFindings.length} findings
                      </div>
                    </div>
                  </div>

                  {/* Category Branches */}
                  <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(280px, 1fr))', gap: 12, paddingLeft: 28, borderLeft: '2px solid var(--border-default)' }}>
                    {categories.map(([cat, catFindings]) => {
                      const catSev = getWorstSeverity(catFindings);
                      const isSelected = selectedNode?.cat === cat && selectedNode?.target === target;
                      return (
                        <div
                          key={cat}
                          onClick={() => setSelectedNode(isSelected ? null : { target, cat, findings: catFindings })}
                          style={{
                            padding: '14px 16px', borderRadius: 'var(--radius-md)',
                            background: isSelected ? `${SEVERITY_COLORS[catSev]}15` : 'var(--bg-input)',
                            border: `1px solid ${isSelected ? SEVERITY_COLORS[catSev] : 'var(--border-subtle)'}`,
                            cursor: 'pointer',
                            transition: 'all var(--transition-fast)',
                          }}
                        >
                          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 6 }}>
                            <span style={{ fontSize: '0.82rem', fontWeight: 600, color: 'var(--text-primary)' }}>
                              {cat.length > 40 ? cat.slice(0, 40) + '…' : cat}
                            </span>
                            <ChevronRight size={14} style={{ color: 'var(--text-muted)' }} />
                          </div>
                          <div style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
                            {Object.entries(
                              catFindings.reduce((acc, f) => { acc[f.severity] = (acc[f.severity] || 0) + 1; return acc; }, {})
                            ).sort((a, b) => (SEVERITY_ORDER[a[0]] ?? 5) - (SEVERITY_ORDER[b[0]] ?? 5)).map(([sev, count]) => (
                              <span key={sev} style={{
                                padding: '1px 8px', borderRadius: 10, fontSize: '0.68rem', fontWeight: 600,
                                background: `${SEVERITY_COLORS[sev]}22`, color: SEVERITY_COLORS[sev],
                              }}>
                                {count} {sev}
                              </span>
                            ))}
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </div>
              );
            })}
          </div>

          {/* Module Coverage */}
          <div className="card">
            <div className="card-header"><span className="card-title">Module Coverage</span></div>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(200px, 1fr))', gap: 8 }}>
              {Object.entries(moduleStats).sort((a, b) => b[1].count - a[1].count).map(([mod, stat]) => (
                <div key={mod} style={{
                  padding: '10px 14px', background: 'var(--bg-input)', borderRadius: 'var(--radius-md)',
                  display: 'flex', justifyContent: 'space-between', alignItems: 'center',
                }}>
                  <span style={{ fontFamily: 'var(--font-mono)', fontSize: '0.8rem', fontWeight: 500 }}>{mod}</span>
                  <span style={{ fontFamily: 'var(--font-mono)', fontSize: '0.8rem', fontWeight: 700, color: 'var(--accent)' }}>
                    {stat.count}
                  </span>
                </div>
              ))}
            </div>
          </div>
        </div>

        {/* Detail Panel */}
        {selectedNode && (
          <div className="card" style={{ position: 'sticky', top: 80, alignSelf: 'start', maxHeight: 'calc(100vh - 100px)', overflowY: 'auto' }}>
            <div className="card-header" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <span className="card-title" style={{ fontSize: '0.9rem' }}>{selectedNode.cat}</span>
              <button className="btn btn-sm btn-ghost" onClick={() => setSelectedNode(null)} style={{ padding: '4px 8px' }}>✕</button>
            </div>
            <div style={{ fontSize: '0.8rem', color: 'var(--text-secondary)', marginBottom: 16 }}>
              {selectedNode.target} — {selectedNode.findings.length} finding{selectedNode.findings.length !== 1 ? 's' : ''}
            </div>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
              {selectedNode.findings
                .sort((a, b) => (SEVERITY_ORDER[a.severity] ?? 5) - (SEVERITY_ORDER[b.severity] ?? 5))
                .map(f => (
                <div key={f.id} style={{
                  padding: '12px 14px', background: 'var(--bg-input)', borderRadius: 'var(--radius-md)',
                  borderLeft: `3px solid ${SEVERITY_COLORS[f.severity] || 'var(--border-default)'}`,
                }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 4 }}>
                    <SeverityBadge severity={f.severity} />
                    <span style={{ fontFamily: 'var(--font-mono)', fontSize: '0.7rem', color: 'var(--text-muted)' }}>{f.module}</span>
                  </div>
                  <div style={{ fontWeight: 600, fontSize: '0.85rem', marginBottom: 6 }}>{f.title}</div>
                  <p style={{ fontSize: '0.78rem', color: 'var(--text-secondary)', margin: 0, lineHeight: 1.45 }}>
                    {f.description.length > 200 ? f.description.slice(0, 200) + '…' : f.description}
                  </p>
                  {f.cvss_score > 0 && (
                    <div style={{ marginTop: 6, fontSize: '0.72rem', fontFamily: 'var(--font-mono)', color: 'var(--text-muted)' }}>
                      CVSS: {f.cvss_score.toFixed(1)}
                    </div>
                  )}
                </div>
              ))}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
