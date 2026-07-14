"""
RedForge — Database Models
SQLAlchemy ORM models for targets, scans, findings, evidence, reports, and audit logs.
"""

from datetime import datetime, timezone
from sqlalchemy import (
    Column, Integer, String, Text, Float, Boolean, DateTime, ForeignKey, JSON,
)
from sqlalchemy.orm import relationship
from backend.database.database import Base


class Target(Base):
    """Authorized scan target."""
    __tablename__ = "targets"

    id = Column(Integer, primary_key=True, autoincrement=True)
    domain = Column(String(255), nullable=False, index=True)
    ip = Column(String(45), nullable=True)
    authorization_reference = Column(Text, nullable=False)
    notes = Column(Text, default="")
    added_date = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    is_active = Column(Boolean, default=True)

    # Relationships
    scans = relationship("Scan", back_populates="target", cascade="all, delete-orphan")

    def to_dict(self):
        return {
            "id": self.id,
            "domain": self.domain,
            "ip": self.ip,
            "authorization_reference": self.authorization_reference,
            "notes": self.notes,
            "added_date": self.added_date.isoformat() if self.added_date else None,
            "is_active": self.is_active,
        }


class Scan(Base):
    """A single scan execution against a target."""
    __tablename__ = "scans"

    id = Column(Integer, primary_key=True, autoincrement=True)
    target_id = Column(Integer, ForeignKey("targets.id"), nullable=False)
    job_id = Column(String(16), nullable=True, index=True)  # links to JobQueue job
    started_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    completed_at = Column(DateTime, nullable=True)
    status = Column(String(20), default="pending")  # pending, running, completed, failed, cancelled
    modules_used = Column(JSON, default=list)
    config = Column(JSON, default=dict)

    # Relationships
    target = relationship("Target", back_populates="scans")
    findings = relationship("Finding", back_populates="scan", cascade="all, delete-orphan")
    reports = relationship("Report", back_populates="scan", cascade="all, delete-orphan")

    def to_dict(self):
        return {
            "id": self.id,
            "target_id": self.target_id,
            "target_domain": self.target.domain if self.target else None,
            "job_id": self.job_id,
            "started_at": self.started_at.isoformat() if self.started_at else None,
            "completed_at": self.completed_at.isoformat() if self.completed_at else None,
            "status": self.status,
            "modules_used": self.modules_used,
            "config": self.config,
        }


class Finding(Base):
    """A single vulnerability finding from a scan module."""
    __tablename__ = "findings"

    id = Column(Integer, primary_key=True, autoincrement=True)
    scan_id = Column(Integer, ForeignKey("scans.id"), nullable=False)
    module = Column(String(100), nullable=False, index=True)
    severity = Column(String(20), nullable=False, index=True)  # critical, high, medium, low, info
    cvss_score = Column(Float, nullable=True)
    cvss_vector = Column(String(200), nullable=True)
    title = Column(String(500), nullable=False)
    description = Column(Text, nullable=False)
    remediation = Column(Text, default="")
    owasp_category = Column(String(50), default="")
    cwe_id = Column(String(20), nullable=True)  # e.g., CWE-79
    status = Column(String(30), default="open")  # open, confirmed, in_progress, resolved, verified, false_positive, risk_accepted
    assigned_to = Column(String(100), nullable=True)
    notes = Column(Text, default="")
    is_false_positive = Column(Boolean, default=False)
    discovered_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))

    # Relationships
    scan = relationship("Scan", back_populates="findings")
    evidence = relationship("Evidence", back_populates="finding", cascade="all, delete-orphan")

    def to_dict(self):
        return {
            "id": self.id,
            "scan_id": self.scan_id,
            "module": self.module,
            "severity": self.severity,
            "cvss_score": self.cvss_score,
            "cvss_vector": self.cvss_vector,
            "title": self.title,
            "description": self.description,
            "remediation": self.remediation,
            "owasp_category": self.owasp_category,
            "cwe_id": self.cwe_id,
            "status": self.status or "open",
            "assigned_to": self.assigned_to,
            "notes": self.notes or "",
            "is_false_positive": self.is_false_positive,
            "discovered_at": self.discovered_at.isoformat() if self.discovered_at else None,
        }


class Evidence(Base):
    """Request/response evidence linked to a finding."""
    __tablename__ = "evidence"

    id = Column(Integer, primary_key=True, autoincrement=True)
    finding_id = Column(Integer, ForeignKey("findings.id"), nullable=False)
    request_raw = Column(Text, nullable=True)
    response_raw = Column(Text, nullable=True)
    screenshot_path = Column(String(500), nullable=True)
    notes = Column(Text, default="")
    captured_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))

    # Relationships
    finding = relationship("Finding", back_populates="evidence")

    def to_dict(self):
        return {
            "id": self.id,
            "finding_id": self.finding_id,
            "request_raw": self.request_raw,
            "response_raw": self.response_raw,
            "screenshot_path": self.screenshot_path,
            "notes": self.notes,
            "captured_at": self.captured_at.isoformat() if self.captured_at else None,
        }


class Report(Base):
    """Generated report for a scan."""
    __tablename__ = "reports"

    id = Column(Integer, primary_key=True, autoincrement=True)
    scan_id = Column(Integer, ForeignKey("scans.id"), nullable=False)
    format = Column(String(10), nullable=False)  # pdf, docx
    file_path = Column(String(500), nullable=False)
    generated_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))

    # Relationships
    scan = relationship("Scan", back_populates="reports")

    def to_dict(self):
        return {
            "id": self.id,
            "scan_id": self.scan_id,
            "format": self.format,
            "file_path": self.file_path,
            "generated_at": self.generated_at.isoformat() if self.generated_at else None,
        }


class AuditLog(Base):
    """Audit trail entry for compliance and accountability."""
    __tablename__ = "audit_log"

    id = Column(Integer, primary_key=True, autoincrement=True)
    timestamp = Column(DateTime, default=lambda: datetime.now(timezone.utc), index=True)
    action = Column(String(100), nullable=False, index=True)
    target = Column(String(500), nullable=True)
    user = Column(String(100), default="system")
    details = Column(Text, default="")

    def to_dict(self):
        return {
            "id": self.id,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "action": self.action,
            "target": self.target,
            "user": self.user,
            "details": self.details,
        }
