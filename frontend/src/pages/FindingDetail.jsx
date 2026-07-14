import { useState, useEffect } from 'react';
import { useParams } from 'react-router-dom';
import SeverityBadge from '../components/SeverityBadge';
import { SkeletonCard } from '../components/SkeletonLoader';
import api from '../lib/api';

export default function FindingDetail() {
  const { id } = useParams();
  const [finding, setFinding] = useState(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    api.getFinding(id).then(setFinding).catch(() => {}).finally(() => setLoading(false));
  }, [id]);

  if (loading) return <div><div className="page-header"><h1>Finding Detail</h1></div><SkeletonCard height={400} /></div>;
  if (!finding) return <div className="card">Finding not found.</div>;

  return (
    <div className="animate-fade-in">
      <div className="page-header">
        <h1>{finding.title}</h1>
        <p style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
          <SeverityBadge severity={finding.severity} />
          <span>Module: {finding.module}</span>
          <span>CVSS: {finding.cvss_score?.toFixed(1) || '—'}</span>
        </p>
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: '2fr 1fr', gap: 24 }}>
        {/* Main Content */}
        <div>
          <div className="card" style={{ marginBottom: 24 }}>
            <h3 style={{ fontSize: '0.9rem', fontWeight: 700, marginBottom: 12, textTransform: 'uppercase', color: 'var(--text-secondary)', letterSpacing: '0.05em' }}>Description</h3>
            <p style={{ fontSize: '0.9rem', lineHeight: 1.7 }}>{finding.description}</p>
          </div>

          {finding.remediation && (
            <div className="card" style={{ marginBottom: 24, borderLeft: '3px solid var(--success)' }}>
              <h3 style={{ fontSize: '0.9rem', fontWeight: 700, marginBottom: 12, textTransform: 'uppercase', color: 'var(--success)', letterSpacing: '0.05em' }}>Remediation</h3>
              <p style={{ fontSize: '0.9rem', lineHeight: 1.7 }}>{finding.remediation}</p>
            </div>
          )}

          {/* Evidence */}
          {finding.evidence?.length > 0 && (
            <div className="card">
              <h3 style={{ fontSize: '0.9rem', fontWeight: 700, marginBottom: 16, textTransform: 'uppercase', color: 'var(--text-secondary)', letterSpacing: '0.05em' }}>Evidence</h3>
              {finding.evidence.map((ev, i) => (
                <div key={i} style={{ marginBottom: 16 }}>
                  <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 12 }}>
                    {ev.request_raw && (
                      <div>
                        <div style={{ fontSize: '0.75rem', fontWeight: 600, color: 'var(--cyan)', marginBottom: 6 }}>REQUEST</div>
                        <div className="terminal" style={{ maxHeight: 200 }}>
                          <pre style={{ margin: 0, whiteSpace: 'pre-wrap' }}>{ev.request_raw}</pre>
                        </div>
                      </div>
                    )}
                    {ev.response_raw && (
                      <div>
                        <div style={{ fontSize: '0.75rem', fontWeight: 600, color: 'var(--medium)', marginBottom: 6 }}>RESPONSE</div>
                        <div className="terminal" style={{ maxHeight: 200 }}>
                          <pre style={{ margin: 0, whiteSpace: 'pre-wrap' }}>{ev.response_raw}</pre>
                        </div>
                      </div>
                    )}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Sidebar Info */}
        <div>
          <div className="card">
            <h3 style={{ fontSize: '0.9rem', fontWeight: 700, marginBottom: 16, textTransform: 'uppercase', color: 'var(--text-secondary)', letterSpacing: '0.05em' }}>Details</h3>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 12, fontSize: '0.85rem' }}>
              <div><span style={{ color: 'var(--text-secondary)' }}>Severity:</span> <SeverityBadge severity={finding.severity} /></div>
              <div><span style={{ color: 'var(--text-secondary)' }}>CVSS Score:</span> <span style={{ fontFamily: 'var(--font-mono)', fontWeight: 700 }}>{finding.cvss_score?.toFixed(1) || 'N/A'}</span></div>
              {finding.cvss_vector && <div><span style={{ color: 'var(--text-secondary)' }}>CVSS Vector:</span><br/><span style={{ fontFamily: 'var(--font-mono)', fontSize: '0.75rem' }}>{finding.cvss_vector}</span></div>}
              <div><span style={{ color: 'var(--text-secondary)' }}>Module:</span> <span style={{ fontFamily: 'var(--font-mono)' }}>{finding.module}</span></div>
              <div><span style={{ color: 'var(--text-secondary)' }}>OWASP:</span> {finding.owasp_category || 'N/A'}</div>
              <div><span style={{ color: 'var(--text-secondary)' }}>Scan ID:</span> <span style={{ fontFamily: 'var(--font-mono)' }}>#{finding.scan_id}</span></div>
              <div><span style={{ color: 'var(--text-secondary)' }}>Discovered:</span> {finding.discovered_at?.slice(0, 19) || 'N/A'}</div>
              <div><span style={{ color: 'var(--text-secondary)' }}>False Positive:</span> {finding.is_false_positive ? 'Yes' : 'No'}</div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
