import { useState, useEffect } from 'react';
import { FileText, Download, Plus } from 'lucide-react';
import EmptyState from '../components/EmptyState';
import { SkeletonTable } from '../components/SkeletonLoader';
import { useToast } from '../components/Toast';
import api from '../lib/api';

export default function Reports() {
  const [reports, setReports] = useState([]);
  const [scans, setScans] = useState([]);
  const [loading, setLoading] = useState(true);
  const [generating, setGenerating] = useState(null);
  const { addToast } = useToast();

  useEffect(() => {
    Promise.all([api.getReports(), api.getScans({ status: 'completed' })])
      .then(([r, s]) => { setReports(r); setScans(s); })
      .catch(() => {})
      .finally(() => setLoading(false));
  }, []);

  const handleGenerate = async (scanId, format) => {
    setGenerating(scanId);
    try {
      const report = await api.generateReport(scanId, format);
      setReports(prev => [report, ...prev]);
      addToast(`${format.toUpperCase()} report generated!`, 'success');
    } catch (err) {
      addToast(err.message, 'critical');
    } finally {
      setGenerating(null);
    }
  };

  if (loading) return <div><div className="page-header"><h1>Reports</h1></div><SkeletonTable /></div>;

  return (
    <div className="animate-fade-in">
      <div className="page-header">
        <h1>Reports</h1>
        <p>Generate and download penetration test reports</p>
      </div>

      {/* Completed Scans - Generate Reports */}
      {scans.length > 0 && (
        <div className="card" style={{ marginBottom: 24 }}>
          <div className="card-header"><span className="card-title">Generate Report</span></div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
            {scans.slice(0, 5).map(scan => (
              <div key={scan.id} style={{
                display: 'flex', alignItems: 'center', justifyContent: 'space-between',
                padding: '10px 12px', background: 'var(--bg-input)', borderRadius: 'var(--radius-md)',
              }}>
                <div>
                  <span style={{ fontWeight: 600 }}>Scan #{scan.id}</span>
                  <span style={{ color: 'var(--text-secondary)', marginLeft: 8, fontSize: '0.85rem' }}>
                    {scan.target_domain} — {scan.started_at?.slice(0, 10)}
                  </span>
                </div>
                <div style={{ display: 'flex', gap: 8 }}>
                  <button className="btn btn-sm btn-secondary" disabled={generating === scan.id} onClick={() => handleGenerate(scan.id, 'pdf')}>
                    <FileText size={14} /> PDF
                  </button>
                  <button className="btn btn-sm btn-secondary" disabled={generating === scan.id} onClick={() => handleGenerate(scan.id, 'docx')}>
                    <FileText size={14} /> DOCX
                  </button>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Existing Reports */}
      {reports.length > 0 ? (
        <div className="table-container">
          <table>
            <thead><tr><th>Report</th><th>Format</th><th>Scan</th><th>Generated</th><th>Action</th></tr></thead>
            <tbody>
              {reports.map(r => (
                <tr key={r.id}>
                  <td style={{ fontWeight: 600 }}>Report #{r.id}</td>
                  <td><span className="badge badge-info">{r.format?.toUpperCase()}</span></td>
                  <td style={{ fontFamily: 'var(--font-mono)' }}>Scan #{r.scan_id}</td>
                  <td style={{ fontSize: '0.85rem', color: 'var(--text-secondary)' }}>{r.generated_at?.slice(0, 19)}</td>
                  <td>
                    <a href={api.getReportDownloadUrl(r.id)} className="btn btn-sm btn-primary" target="_blank" rel="noopener">
                      <Download size={14} /> Download
                    </a>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <EmptyState icon={FileText} title="No reports generated yet" description="Complete a scan and generate your first professional report" />
      )}
    </div>
  );
}
