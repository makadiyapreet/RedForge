"""
RedForge — API Schemas
Pydantic request/response models for all REST endpoints.
"""

from datetime import datetime
from pydantic import BaseModel, Field


# ── Target Schemas ─────────────────────────────────────────────────────

class TargetCreate(BaseModel):
    domain: str = Field(..., min_length=1, max_length=255, examples=["dvwa.local"])
    ip: str | None = Field(None, max_length=45, examples=["192.168.1.100"])
    authorization_reference: str = Field(..., min_length=1, examples=["DVWA local lab instance"])
    notes: str = Field("", examples=["Authorized for testing"])


class TargetResponse(BaseModel):
    id: int
    domain: str
    ip: str | None
    authorization_reference: str
    notes: str
    added_date: str | None
    is_active: bool


# ── Scan Schemas ───────────────────────────────────────────────────────

class ScanCreate(BaseModel):
    target_id: int = Field(..., description="ID of the target to scan")
    target_url: str = Field(..., description="Full URL to scan", examples=["http://dvwa.local/"])
    modules: list[str] = Field(
        ...,
        min_length=1,
        description="List of module names to run",
        examples=[["sqli", "xss", "security_headers"]],
    )
    authorization_confirmed: bool = Field(
        ...,
        description="User must confirm they are authorized to scan this target",
    )
    config: dict = Field(default_factory=dict, description="Optional scan configuration")


class ScanResponse(BaseModel):
    id: int
    target_id: int
    target_domain: str | None
    job_id: str | None
    started_at: str | None
    completed_at: str | None
    status: str
    modules_used: list[str] | None
    config: dict | None


class ScanDetailResponse(ScanResponse):
    findings_count: int = 0
    module_progress: dict | None = None


# ── Finding Schemas ────────────────────────────────────────────────────

class FindingResponse(BaseModel):
    id: int
    scan_id: int
    module: str
    severity: str
    cvss_score: float | None
    cvss_vector: str | None
    title: str
    description: str
    remediation: str
    owasp_category: str
    cwe_id: str | None = None
    status: str = "open"
    assigned_to: str | None = None
    notes: str = ""
    is_false_positive: bool
    discovered_at: str | None


class FindingDetailResponse(FindingResponse):
    evidence: list[dict] = []


class FindingUpdate(BaseModel):
    is_false_positive: bool | None = None
    remediation: str | None = None
    status: str | None = Field(None, pattern="^(open|confirmed|in_progress|resolved|verified|false_positive|risk_accepted)$")
    assigned_to: str | None = None
    notes: str | None = None


# ── Evidence Schemas ───────────────────────────────────────────────────

class EvidenceResponse(BaseModel):
    id: int
    finding_id: int
    request_raw: str | None
    response_raw: str | None
    screenshot_path: str | None
    notes: str
    captured_at: str | None


# ── Report Schemas ─────────────────────────────────────────────────────

class ReportCreate(BaseModel):
    format: str = Field("pdf", pattern="^(pdf|docx|json|csv|markdown|html|sarif)$", description="Report format")


class ReportResponse(BaseModel):
    id: int
    scan_id: int
    format: str
    file_path: str
    generated_at: str | None


# ── Module Schemas ─────────────────────────────────────────────────────

class ModuleInfo(BaseModel):
    name: str
    category: str
    description: str
    owasp_mapping: str
    default_severity: str


# ── Dashboard Schemas ──────────────────────────────────────────────────

class DashboardStats(BaseModel):
    total_scans: int = 0
    active_scans: int = 0
    total_findings: int = 0
    critical_findings: int = 0
    high_findings: int = 0
    medium_findings: int = 0
    low_findings: int = 0
    info_findings: int = 0
    total_targets: int = 0
    total_reports: int = 0
    recent_activity: list[dict] = []


# ── Audit Log Schemas ─────────────────────────────────────────────────

class AuditLogResponse(BaseModel):
    id: int
    timestamp: str | None
    action: str
    target: str | None
    user: str
    details: str


# ── Generic Schemas ────────────────────────────────────────────────────

class MessageResponse(BaseModel):
    message: str
    success: bool = True
    data: dict | None = None
