import { useState, useEffect, useMemo } from 'react';
import { Globe, Server, GitBranch, Layers, Search, ChevronDown, ChevronUp, ExternalLink, Shield } from 'lucide-react';
import SeverityBadge from '../components/SeverityBadge';
import { SkeletonCard } from '../components/SkeletonLoader';
import EmptyState from '../components/EmptyState';
import api from '../lib/api';

const RECON_MODULES = ['subdomain_enum', 'tech_fingerprint', 'endpoint_discovery', 'wayback_recon', 'git_leak_scanner', 'shodan'];

const MODULE_ICONS = {
  subdomain_enum: Globe,
  tech_fingerprint: Layers,
  endpoint_discovery: GitBranch,
  wayback_recon: Search,
  git_leak_scanner: Shield,
  shodan: Server,
};

const MODULE_LABELS = {
  subdomain_enum: 'Subdomain Enumeration',
  tech_fingerprint: 'Technology Fingerprinting',
  endpoint_discovery: 'Endpoint Discovery',
  wayback_recon: 'Wayback Machine Recon',
  git_leak_scanner: 'Git & Sensitive File Scanner',
  shodan: 'Shodan Intelligence',
};

export default function ReconExplorer() {
  const [scans, setScans] = useState([]);
  const [findings, setFindings] = useState([]);
  const [loading, setLoading] = useState(true);
  const [expandedModule, setExpandedModule] = useState(null);
  const [selectedTarget, setSelectedTarget] = useState('');

  useEffect(() => {
    api.getScans({ limit: 50 })
      .then(async (allScans) => {
        setScans(allScans);
        const completedScans = allScans.filter(s => s.status === 'completed' || s.status === 'interrupted');
        const allFindings = await Promise.all(
          completedScans.map(s => api.getScanFindings(s.id).catch(() => []))
        );
        // Add scan metadata to each finding
        const enriched = allFindings.flat().map(f => {
          const scan = completedScans.find(s => s.id === f.scan_id);
          return { ...f, target_domain: scan?.target_domain || 'unknown' };
        });
        setFindings(enriched);
      })
      .catch(() => {})
      .finally(() => setLoading(false));
  }, []);

  // Get unique targets
  const targets = useMemo(() => {
    const t = [...new Set(findings.map(f => f.target_domain))];
    return t.filter(Boolean);
  }, [findings]);

  // Filter recon findings
  const reconFindings = useMemo(() => {
    let filtered = findings.filter(f => RECON_MODULES.includes(f.module));
    if (selectedTarget) filtered = filtered.filter(f => f.target_domain === selectedTarget);
    return filtered;
  }, [findings, selectedTarget]);

  // Group by module
  const groupedByModule = useMemo(() => {
    const groups = {};
    for (const mod of RECON_MODULES) {
      const modFindings = reconFindings.filter(f => f.module === mod);
      if (modFindings.length > 0) groups[mod] = modFindings;
    }
    return groups;
  }, [reconFindings]);

  // Parse structured data from descriptions
  const parseReconData = (finding) => {
    const data = { raw: finding.description };

    // Extract subdomains from title
    if (finding.module === 'subdomain_enum') {
      const match = finding.title.match(/Discovered (\d+) Subdomains/);
      data.count = match ? parseInt(match[1]) : 0;
      data.type = 'subdomains';
    }
    if (finding.module === 'endpoint_discovery') {
      const match = finding.title.match(/Discovered (\d+) Endpoints/);
      data.count = match ? parseInt(match[1]) : 0;
      data.type = 'endpoints';
    }
    if (finding.module === 'tech_fingerprint') {
      const match = finding.title.match(/Technology Stack Detected: (.+)/);
      data.technologies = match ? match[1].split(', ') : [];
      data.type = 'tech';
    }
    return data;
  };

  if (loading) return <div><div className="page-header"><h1>Recon Explorer</h1></div><SkeletonCard height={400} /></div>;

  if (reconFindings.length === 0) {
    return (
      <div className="animate-fade-in">
        <div className="page-header">
          <h1>Recon Explorer</h1>
          <p>Interactive exploration of discovered assets and intelligence</p>
        </div>
        <div className="card">
          <EmptyState
            icon={Globe}
            title="No recon data yet"
            description="Run a scan with recon modules (subdomain_enum, tech_fingerprint, endpoint_discovery) to populate this view."
            action="Launch Recon Scan"
            onAction={() => window.location.href = '/scan/new'}
          />
        </div>
      </div>
    );
  }

  // Aggregate stats
  const totalSubdomains = reconFindings.filter(f => f.module === 'subdomain_enum')
    .reduce((sum, f) => sum + (parseReconData(f).count || 0), 0);
  const totalEndpoints = reconFindings.filter(f => f.module === 'endpoint_discovery')
    .reduce((sum, f) => sum + (parseReconData(f).count || 0), 0);
  const allTech = reconFindings.filter(f => f.module === 'tech_fingerprint')
    .flatMap(f => parseReconData(f).technologies || []);
  const uniqueTech = [...new Set(allTech)];

  return (
    <div className="animate-fade-in">
      <div className="page-header">
        <h1>Recon Explorer</h1>
        <p>Intelligence gathered across {targets.length} target{targets.length !== 1 ? 's' : ''}</p>
      </div>

      {/* Target Filter */}
      {targets.length > 1 && (
        <div style={{ marginBottom: 20 }}>
          <select className="select" value={selectedTarget} onChange={e => setSelectedTarget(e.target.value)} style={{ width: 300 }}>
            <option value="">All Targets</option>
            {targets.map(t => <option key={t} value={t}>{t}</option>)}
          </select>
        </div>
      )}

      {/* Stats Grid */}
      <div className="stat-grid stagger" style={{ gridTemplateColumns: 'repeat(4, 1fr)', marginBottom: 24 }}>
        <div className="card stat-card">
          <div className="card-header"><Globe size={20} style={{ color: 'var(--cyan)' }} /></div>
          <div className="stat-value" style={{ color: 'var(--cyan)' }}>{totalSubdomains}</div>
          <div className="stat-label">Subdomains</div>
        </div>
        <div className="card stat-card">
          <div className="card-header"><GitBranch size={20} style={{ color: 'var(--accent)' }} /></div>
          <div className="stat-value" style={{ color: 'var(--accent)' }}>{totalEndpoints}</div>
          <div className="stat-label">Endpoints</div>
        </div>
        <div className="card stat-card">
          <div className="card-header"><Layers size={20} style={{ color: 'var(--medium)' }} /></div>
          <div className="stat-value" style={{ color: 'var(--medium)' }}>{uniqueTech.length}</div>
          <div className="stat-label">Technologies</div>
        </div>
        <div className="card stat-card">
          <div className="card-header"><Search size={20} style={{ color: 'var(--info)' }} /></div>
          <div className="stat-value">{reconFindings.length}</div>
          <div className="stat-label">Total Intel</div>
        </div>
      </div>

      {/* Tech Stack Banner */}
      {uniqueTech.length > 0 && (
        <div className="card" style={{ marginBottom: 24, padding: '16px 20px' }}>
          <div style={{ fontSize: '0.8rem', color: 'var(--text-secondary)', marginBottom: 8, fontWeight: 600, textTransform: 'uppercase', letterSpacing: 1 }}>
            Detected Technology Stack
          </div>
          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
            {uniqueTech.map(tech => (
              <span key={tech} style={{
                padding: '5px 14px', borderRadius: 20, fontSize: '0.8rem', fontWeight: 600,
                background: 'rgba(0, 217, 255, 0.1)', color: 'var(--cyan)',
                border: '1px solid rgba(0, 217, 255, 0.2)',
              }}>
                {tech}
              </span>
            ))}
          </div>
        </div>
      )}

      {/* Module Findings */}
      <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
        {Object.entries(groupedByModule).map(([mod, modFindings]) => {
          const Icon = MODULE_ICONS[mod] || Globe;
          const isExpanded = expandedModule === mod;
          return (
            <div key={mod} className="card" style={{ overflow: 'hidden' }}>
              <div
                className="card-header"
                style={{ cursor: 'pointer', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}
                onClick={() => setExpandedModule(isExpanded ? null : mod)}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                  <Icon size={18} style={{ color: 'var(--cyan)' }} />
                  <span className="card-title" style={{ margin: 0 }}>{MODULE_LABELS[mod] || mod}</span>
                  <span style={{
                    padding: '2px 10px', borderRadius: 12, fontSize: '0.7rem', fontWeight: 600,
                    background: 'var(--bg-elevated)', color: 'var(--text-secondary)',
                  }}>
                    {modFindings.length} finding{modFindings.length !== 1 ? 's' : ''}
                  </span>
                </div>
                {isExpanded ? <ChevronUp size={16} /> : <ChevronDown size={16} />}
              </div>
              {isExpanded && (
                <div style={{ padding: '0 20px 16px' }}>
                  {modFindings.map(f => (
                    <div key={f.id} style={{
                      padding: '12px 16px', margin: '8px 0',
                      background: 'var(--bg-input)', borderRadius: 'var(--radius-md)',
                      borderLeft: '3px solid var(--cyan)',
                    }}>
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 6 }}>
                        <span style={{ fontWeight: 600, fontSize: '0.9rem' }}>{f.title}</span>
                        <SeverityBadge severity={f.severity} />
                      </div>
                      <p style={{ fontSize: '0.82rem', color: 'var(--text-secondary)', margin: 0, lineHeight: 1.5 }}>
                        {f.description}
                      </p>
                      <div style={{ marginTop: 8, fontSize: '0.75rem', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>
                        Target: {f.target_domain} • Scan #{f.scan_id} • {f.discovered_at ? new Date(f.discovered_at).toLocaleString() : ''}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}
