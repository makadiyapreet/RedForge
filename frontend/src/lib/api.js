const API_BASE = import.meta.env.VITE_API_URL || 'http://localhost:8000';

class ApiClient {
  constructor(baseUrl = API_BASE) {
    this.baseUrl = baseUrl;
  }

  async request(endpoint, options = {}) {
    const url = `${this.baseUrl}${endpoint}`;
    const config = {
      headers: { 'Content-Type': 'application/json', ...options.headers },
      ...options,
    };

    const response = await fetch(url, config);
    if (!response.ok) {
      const error = await response.json().catch(() => ({ detail: response.statusText }));
      throw new Error(error.detail || `API Error: ${response.status}`);
    }
    return response.json();
  }

  // Targets
  getTargets() { return this.request('/api/targets'); }
  createTarget(data) { return this.request('/api/targets', { method: 'POST', body: JSON.stringify(data) }); }
  deleteTarget(id) { return this.request(`/api/targets/${id}`, { method: 'DELETE' }); }

  // Scans
  getScans(params = {}) {
    const query = new URLSearchParams(params).toString();
    return this.request(`/api/scans${query ? `?${query}` : ''}`);
  }
  getScan(id) { return this.request(`/api/scans/${id}`); }
  createScan(data) { return this.request('/api/scans', { method: 'POST', body: JSON.stringify(data) }); }
  deleteScan(id) { return this.request(`/api/scans/${id}`, { method: 'DELETE' }); }
  deleteAllScans() { return this.request('/api/scans', { method: 'DELETE' }); }
  getScanFindings(id, params = {}) {
    const query = new URLSearchParams(params).toString();
    return this.request(`/api/scans/${id}/findings${query ? `?${query}` : ''}`);
  }

  // Findings
  getFinding(id) { return this.request(`/api/findings/${id}`); }
  updateFinding(id, data) { return this.request(`/api/findings/${id}`, { method: 'PATCH', body: JSON.stringify(data) }); }

  // Reports
  getReports() { return this.request('/api/reports'); }
  generateReport(scanId, format = 'pdf') {
    return this.request(`/api/reports/${scanId}`, { method: 'POST', body: JSON.stringify({ format }) });
  }
  getReportDownloadUrl(id) { return `${this.baseUrl}/api/reports/${id}/download`; }

  // Modules & Profiles
  getModules() { return this.request('/api/modules'); }
  getScanProfiles() { return this.request('/api/scan-profiles'); }

  // All Findings (cross-scan)
  getAllFindings(params = {}) {
    const query = new URLSearchParams(params).toString();
    return this.request(`/api/findings${query ? `?${query}` : ''}`);
  }

  // Scan Comparison
  compareScans(scanIdA, scanIdB) {
    return this.request(`/api/scans/compare/${scanIdA}/${scanIdB}`);
  }

  // Dashboard
  getDashboardStats() { return this.request('/api/dashboard/stats'); }

  // Audit Log
  getAuditLog(params = {}) {
    const query = new URLSearchParams(params).toString();
    return this.request(`/api/audit-log${query ? `?${query}` : ''}`);
  }

  // Health
  getHealth() { return this.request('/health'); }

  // WebSocket URL
  getWebSocketUrl(jobId) {
    const wsBase = this.baseUrl.replace('http', 'ws');
    return `${wsBase}/ws/scans/${jobId}`;
  }
}

export const api = new ApiClient();
export default api;
