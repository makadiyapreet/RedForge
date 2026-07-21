"""
RedForge — API Routes
REST API endpoints and WebSocket handler for the frontend dashboard.
"""

import logging
from datetime import datetime, timezone
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, WebSocket, WebSocketDisconnect, Query
from sqlalchemy import select, func, desc, case
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from backend.database.database import get_db
from backend.database.models import Target, Scan, Finding, Evidence, Report, AuditLog
from backend.api.schemas import (
    TargetCreate, TargetResponse, ScanCreate, ScanResponse, ScanDetailResponse,
    FindingResponse, FindingDetailResponse, FindingUpdate, ReportCreate, ReportResponse,
    ModuleInfo, DashboardStats, AuditLogResponse, MessageResponse,
)

logger = logging.getLogger("redforge.api")

router = APIRouter(prefix="/api", tags=["api"])


# ══════════════════════════════════════════════════════════════════════
# TARGET ENDPOINTS
# ══════════════════════════════════════════════════════════════════════

@router.post("/targets", response_model=TargetResponse)
async def create_target(target: TargetCreate, db: AsyncSession = Depends(get_db)):
    """Add a new authorized target."""
    db_target = Target(
        domain=target.domain,
        ip=target.ip,
        authorization_reference=target.authorization_reference,
        notes=target.notes,
    )
    db.add(db_target)
    await db.flush()
    await db.refresh(db_target)

    # Log audit
    audit = AuditLog(action="TARGET_ADDED", target=target.domain, details=target.authorization_reference)
    db.add(audit)

    # Add to scope guard
    from backend.main import scope_guard
    scope_guard.add_target(
        domain=target.domain,
        authorization_reference=target.authorization_reference,
        ip=target.ip,
        notes=target.notes,
    )

    return db_target.to_dict()


@router.get("/targets", response_model=list[TargetResponse])
async def list_targets(db: AsyncSession = Depends(get_db)):
    """List all authorized targets."""
    result = await db.execute(select(Target).where(Target.is_active == True).order_by(desc(Target.added_date)))
    targets = result.scalars().all()
    return [t.to_dict() for t in targets]


@router.get("/targets/{target_id}", response_model=TargetResponse)
async def get_target(target_id: int, db: AsyncSession = Depends(get_db)):
    """Get a specific target."""
    result = await db.execute(select(Target).where(Target.id == target_id))
    target = result.scalar_one_or_none()
    if not target:
        raise HTTPException(status_code=404, detail="Target not found")
    return target.to_dict()


@router.delete("/targets/{target_id}", response_model=MessageResponse)
async def delete_target(target_id: int, db: AsyncSession = Depends(get_db)):
    """Deactivate a target (soft delete)."""
    result = await db.execute(select(Target).where(Target.id == target_id))
    target = result.scalar_one_or_none()
    if not target:
        raise HTTPException(status_code=404, detail="Target not found")

    target.is_active = False

    audit = AuditLog(action="TARGET_REMOVED", target=target.domain)
    db.add(audit)

    return {"message": f"Target '{target.domain}' deactivated", "success": True}


# ══════════════════════════════════════════════════════════════════════
# SCAN ENDPOINTS
# ══════════════════════════════════════════════════════════════════════

@router.post("/scans", response_model=ScanResponse)
async def create_scan(scan: ScanCreate, db: AsyncSession = Depends(get_db)):
    """Start a new scan."""
    # Verify authorization confirmation
    if not scan.authorization_confirmed:
        raise HTTPException(
            status_code=403,
            detail="You must confirm authorization before scanning. Set authorization_confirmed=true.",
        )

    # Verify target exists
    result = await db.execute(select(Target).where(Target.id == scan.target_id))
    target = result.scalar_one_or_none()
    if not target:
        raise HTTPException(status_code=404, detail="Target not found")

    # Create scan record
    db_scan = Scan(
        target_id=scan.target_id,
        modules_used=scan.modules,
        config=scan.config,
        status="pending",
    )
    db.add(db_scan)
    await db.flush()
    await db.refresh(db_scan)

    # Audit
    audit = AuditLog(
        action="SCAN_STARTED",
        target=target.domain,
        details=f"Scan {db_scan.id} with modules: {', '.join(scan.modules)}",
    )
    db.add(audit)

    # Start the scan job asynchronously via the app's job queue
    from backend.main import start_scan_job
    job_id = await start_scan_job(db_scan.id, scan.target_url, target.domain, scan.modules, scan.config)
    db_scan.job_id = job_id
    db_scan.status = "running"
    db_scan.started_at = datetime.now(timezone.utc)

    return db_scan.to_dict()


@router.get("/scans", response_model=list[ScanResponse])
async def list_scans(
    status: str | None = None,
    target_id: int | None = None,
    limit: int = Query(50, ge=1, le=200),
    db: AsyncSession = Depends(get_db),
):
    """List scans with optional filters."""
    query = select(Scan).options(selectinload(Scan.target)).order_by(desc(Scan.started_at)).limit(limit)
    if status:
        query = query.where(Scan.status == status)
    if target_id:
        query = query.where(Scan.target_id == target_id)

    result = await db.execute(query)
    scans = result.scalars().all()
    return [s.to_dict() for s in scans]


@router.get("/scans/{scan_id}", response_model=ScanDetailResponse)
async def get_scan(scan_id: int, db: AsyncSession = Depends(get_db)):
    """Get scan detail with progress info."""
    result = await db.execute(
        select(Scan).options(selectinload(Scan.target), selectinload(Scan.findings))
        .where(Scan.id == scan_id)
    )
    scan = result.scalar_one_or_none()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")

    scan_dict = scan.to_dict()
    scan_dict["findings_count"] = len(scan.findings)

    # Get live progress from job queue if running
    if scan.job_id:
        from backend.main import get_job_progress
        progress = get_job_progress(scan.job_id)
        if progress:
            scan_dict["module_progress"] = progress

    return scan_dict


@router.get("/scans/{scan_id}/findings", response_model=list[FindingResponse])
async def get_scan_findings(
    scan_id: int,
    severity: str | None = None,
    module: str | None = None,
    db: AsyncSession = Depends(get_db),
):
    """Get findings for a scan with optional filters."""
    query = select(Finding).where(Finding.scan_id == scan_id).order_by(
        # Order by severity: critical > high > medium > low > info
        case(
            (Finding.severity == "critical", 0),
            (Finding.severity == "high", 1),
            (Finding.severity == "medium", 2),
            (Finding.severity == "low", 3),
            else_=4,
        )
    )
    if severity:
        query = query.where(Finding.severity == severity)
    if module:
        query = query.where(Finding.module == module)

    result = await db.execute(query)
    findings = result.scalars().all()
    return [f.to_dict() for f in findings]


@router.delete("/scans/{scan_id}", response_model=MessageResponse)
async def delete_scan(scan_id: int, db: AsyncSession = Depends(get_db)):
    """Delete a scan and all its findings/evidence."""
    result = await db.execute(
        select(Scan).options(selectinload(Scan.target)).where(Scan.id == scan_id)
    )
    scan = result.scalar_one_or_none()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")

    target_name = scan.target.domain if scan.target else "unknown"

    # Cancel if still running
    if scan.job_id:
        from backend.main import job_queue
        await job_queue.cancel_job(scan.job_id)

    # Delete evidence for all findings in this scan
    findings_result = await db.execute(select(Finding).where(Finding.scan_id == scan_id))
    for finding in findings_result.scalars().all():
        evidence_result = await db.execute(select(Evidence).where(Evidence.finding_id == finding.id))
        for ev in evidence_result.scalars().all():
            await db.delete(ev)
        await db.delete(finding)

    # Delete reports for this scan
    reports_result = await db.execute(select(Report).where(Report.scan_id == scan_id))
    for report in reports_result.scalars().all():
        await db.delete(report)

    await db.delete(scan)

    # Audit
    audit = AuditLog(action="SCAN_DELETED", target=target_name, details=f"Scan {scan_id} deleted")
    db.add(audit)

    await db.commit()
    return {"message": f"Scan {scan_id} deleted", "success": True}


@router.delete("/scans", response_model=MessageResponse)
async def delete_all_scans(db: AsyncSession = Depends(get_db)):
    """Delete all scans, findings, evidence, and reports. Nuclear cleanup option."""
    from backend.main import job_queue

    # Cancel all running jobs
    for job in job_queue.get_active_jobs():
        await job_queue.cancel_job(job.id)

    # Delete all evidence
    evidence_result = await db.execute(select(Evidence))
    for ev in evidence_result.scalars().all():
        await db.delete(ev)

    # Delete all findings
    findings_result = await db.execute(select(Finding))
    for f in findings_result.scalars().all():
        await db.delete(f)

    # Delete all reports
    reports_result = await db.execute(select(Report))
    for r in reports_result.scalars().all():
        await db.delete(r)

    # Delete all scans
    scans_result = await db.execute(select(Scan))
    for s in scans_result.scalars().all():
        await db.delete(s)

    audit = AuditLog(action="ALL_SCANS_DELETED", target="*", details="All scan data purged")
    db.add(audit)

    await db.commit()
    return {"message": "All scan data deleted", "success": True}


# ══════════════════════════════════════════════════════════════════════
# FINDING ENDPOINTS
# ══════════════════════════════════════════════════════════════════════

@router.get("/findings/{finding_id}", response_model=FindingDetailResponse)
async def get_finding(finding_id: int, db: AsyncSession = Depends(get_db)):
    """Get full finding detail with evidence."""
    result = await db.execute(
        select(Finding).options(selectinload(Finding.evidence))
        .where(Finding.id == finding_id)
    )
    finding = result.scalar_one_or_none()
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")

    finding_dict = finding.to_dict()
    finding_dict["evidence"] = [e.to_dict() for e in finding.evidence]
    return finding_dict


@router.patch("/findings/{finding_id}", response_model=FindingResponse)
async def update_finding(finding_id: int, update: FindingUpdate, db: AsyncSession = Depends(get_db)):
    """Update finding status, assignment, notes, or mark as false positive."""
    result = await db.execute(select(Finding).where(Finding.id == finding_id))
    finding = result.scalar_one_or_none()
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")

    if update.is_false_positive is not None:
        finding.is_false_positive = update.is_false_positive
        if update.is_false_positive:
            finding.status = "false_positive"
    if update.remediation is not None:
        finding.remediation = update.remediation
    if update.status is not None:
        finding.status = update.status
        if update.status == "false_positive":
            finding.is_false_positive = True
    if update.assigned_to is not None:
        finding.assigned_to = update.assigned_to
    if update.notes is not None:
        finding.notes = update.notes

    # Audit
    audit = AuditLog(
        action="FINDING_UPDATED",
        target=f"Finding #{finding_id}",
        details=f"Updated: {', '.join(k for k, v in update.model_dump(exclude_none=True).items())}",
    )
    db.add(audit)

    return finding.to_dict()


# ══════════════════════════════════════════════════════════════════════
# REPORT ENDPOINTS
# ══════════════════════════════════════════════════════════════════════

@router.post("/reports/{scan_id}", response_model=ReportResponse)
async def generate_report(scan_id: int, params: ReportCreate, db: AsyncSession = Depends(get_db)):
    """Generate a PDF or DOCX report for a completed scan."""
    result = await db.execute(
        select(Scan).options(
            selectinload(Scan.target),
            selectinload(Scan.findings).selectinload(Finding.evidence),
        ).where(Scan.id == scan_id)
    )
    scan = result.scalar_one_or_none()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")

    if scan.status not in ("completed", "failed", "interrupted"):
        raise HTTPException(status_code=400, detail="Scan must be completed before generating a report")

    # Generate report
    from backend.reporting.report_generator import ReportGenerator

    generator = ReportGenerator()
    scan_data = {
        "scan": scan.to_dict(),
        "target": scan.target.to_dict(),
        "findings": [f.to_dict() for f in scan.findings],
        "evidence": {
            f.id: [e.to_dict() for e in f.evidence] for f in scan.findings
        },
    }

    output_dir = Path("./reports/output")
    output_dir.mkdir(parents=True, exist_ok=True)

    if params.format == "pdf":
        file_path = generator.generate_pdf(scan_data, str(output_dir))
    elif params.format == "docx":
        file_path = generator.generate_docx(scan_data, str(output_dir))
    elif params.format == "json":
        import json as json_lib
        fname = f"redforge_scan_{scan_id}_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}.json"
        file_path = str(output_dir / fname)
        with open(file_path, "w") as f:
            json_lib.dump(scan_data, f, indent=2, default=str)
    elif params.format == "csv":
        import csv
        fname = f"redforge_scan_{scan_id}_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}.csv"
        file_path = str(output_dir / fname)
        with open(file_path, "w", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(["ID", "Module", "Severity", "CVSS", "Title", "Description", "Remediation", "OWASP", "CWE", "Status"])
            for finding in scan_data["findings"]:
                writer.writerow([
                    finding.get("id"), finding.get("module"), finding.get("severity"),
                    finding.get("cvss_score", ""), finding.get("title"),
                    finding.get("description", "")[:500], finding.get("remediation", "")[:500],
                    finding.get("owasp_category", ""), finding.get("cwe_id", ""),
                    finding.get("status", "open"),
                ])
    elif params.format == "markdown":
        fname = f"redforge_scan_{scan_id}_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}.md"
        file_path = str(output_dir / fname)
        target_name = scan_data["target"].get("domain", "Unknown")
        lines = [
            f"# RedForge Security Report\n",
            f"**Target:** {target_name}\n",
            f"**Scan ID:** {scan_id}\n",
            f"**Date:** {scan_data['scan'].get('started_at', 'N/A')}\n",
            f"**Modules:** {', '.join(scan_data['scan'].get('modules_used', []))}\n",
            f"**Total Findings:** {len(scan_data['findings'])}\n\n",
            f"---\n\n",
        ]
        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        sorted_findings = sorted(scan_data["findings"], key=lambda f: severity_order.get(f.get("severity", "info"), 5))
        for i, finding in enumerate(sorted_findings, 1):
            sev = finding.get("severity", "info").upper()
            lines.append(f"## {i}. [{sev}] {finding.get('title')}\n\n")
            lines.append(f"**Module:** `{finding.get('module')}`\n")
            if finding.get("cvss_score"):
                lines.append(f"**CVSS:** {finding['cvss_score']}\n")
            if finding.get("owasp_category"):
                lines.append(f"**OWASP:** {finding['owasp_category']}\n")
            lines.append(f"\n{finding.get('description', '')}\n\n")
            if finding.get("remediation"):
                lines.append(f"**Remediation:** {finding['remediation']}\n\n")
            lines.append(f"---\n\n")
        with open(file_path, "w") as f:
            f.writelines(lines)
    elif params.format == "html":
        fname = f"redforge_scan_{scan_id}_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}.html"
        file_path = str(output_dir / fname)
        target_name = scan_data["target"].get("domain", "Unknown")
        sev_colors = {"critical": "#FF2D55", "high": "#FF6B2B", "medium": "#FFCC00", "low": "#00E5FF", "info": "#7B8CA0"}
        rows = ""
        for f_data in scan_data["findings"]:
            sev = f_data.get("severity", "info")
            color = sev_colors.get(sev, "#7B8CA0")
            rows += f"<tr><td style='color:{color};font-weight:700'>{sev.upper()}</td><td>{f_data.get('module')}</td><td>{f_data.get('title')}</td><td>{f_data.get('cvss_score', 'N/A')}</td><td>{f_data.get('description', '')[:300]}</td></tr>\n"
        html = f"""<!DOCTYPE html><html><head><meta charset='utf-8'><title>RedForge Report - {target_name}</title>
<style>body{{font-family:Inter,sans-serif;background:#0A0E15;color:#E6ECF4;padding:40px}}h1{{color:#FF2D55}}table{{width:100%;border-collapse:collapse;margin-top:20px}}th,td{{padding:12px;text-align:left;border-bottom:1px solid #1C2940}}th{{background:#121A26;color:#7B8CA0;text-transform:uppercase;font-size:0.8rem}}tr:hover td{{background:#17202E}}.stats{{display:flex;gap:20px;margin:20px 0}}.stat{{background:#121A26;padding:20px;border-radius:10px;border:1px solid #1C2940}}</style></head>
<body><h1>🔴 RedForge Security Report</h1><p>Target: <strong>{target_name}</strong> | Scan #{scan_id} | {scan_data['scan'].get('started_at', 'N/A')}</p>
<div class='stats'><div class='stat'><strong>{len(scan_data['findings'])}</strong><br>Total Findings</div></div>
<table><tr><th>Severity</th><th>Module</th><th>Title</th><th>CVSS</th><th>Description</th></tr>{rows}</table>
</body></html>"""
        with open(file_path, "w") as f:
            f.write(html)
    elif params.format == "sarif":
        import json as json_lib
        fname = f"redforge_scan_{scan_id}_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}.sarif"
        file_path = str(output_dir / fname)
        sarif_results = []
        for f_data in scan_data["findings"]:
            sev_map = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
            sarif_results.append({
                "ruleId": f_data.get("module", "unknown"),
                "level": sev_map.get(f_data.get("severity", "info"), "note"),
                "message": {"text": f_data.get("title", "")},
                "properties": {
                    "severity": f_data.get("severity"),
                    "cvssScore": f_data.get("cvss_score"),
                    "owaspCategory": f_data.get("owasp_category"),
                },
            })
        sarif = {
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": {"driver": {"name": "RedForge", "version": "1.2.0"}},
                "results": sarif_results,
            }],
        }
        with open(file_path, "w") as f:
            json_lib.dump(sarif, f, indent=2, default=str)
    else:
        raise HTTPException(status_code=400, detail=f"Unsupported format: {params.format}")

    # Save report record
    db_report = Report(scan_id=scan_id, format=params.format, file_path=file_path)
    db.add(db_report)
    await db.flush()
    await db.refresh(db_report)

    audit = AuditLog(
        action="REPORT_GENERATED",
        target=scan.target.domain,
        details=f"Report {db_report.id} ({params.format}) for scan {scan_id}",
    )
    db.add(audit)

    return db_report.to_dict()


@router.get("/reports", response_model=list[ReportResponse])
async def list_reports(db: AsyncSession = Depends(get_db)):
    """List all generated reports."""
    result = await db.execute(select(Report).order_by(desc(Report.generated_at)))
    reports = result.scalars().all()
    return [r.to_dict() for r in reports]


@router.get("/reports/{report_id}/download")
async def download_report(report_id: int, db: AsyncSession = Depends(get_db)):
    """Download a generated report file."""
    from fastapi.responses import FileResponse

    result = await db.execute(select(Report).where(Report.id == report_id))
    report = result.scalar_one_or_none()
    if not report:
        raise HTTPException(status_code=404, detail="Report not found")

    file_path = Path(report.file_path)
    if not file_path.exists():
        raise HTTPException(status_code=404, detail="Report file not found on disk")

    media_type = "application/pdf" if report.format == "pdf" else \
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document"

    return FileResponse(
        path=str(file_path),
        media_type=media_type,
        filename=file_path.name,
    )


# ══════════════════════════════════════════════════════════════════════
# MODULE ENDPOINTS
# ══════════════════════════════════════════════════════════════════════

@router.get("/modules", response_model=list[ModuleInfo])
async def list_modules():
    """List all available scan modules with metadata."""
    from backend.main import get_available_modules
    return get_available_modules()


@router.get("/scan-profiles")
async def get_scan_profiles():
    """Get predefined scan profiles."""
    import json
    profiles_path = Path("./config/scan_profiles.json")
    if profiles_path.exists():
        return json.loads(profiles_path.read_text())
    return {"profiles": {}}


# ══════════════════════════════════════════════════════════════════════
# ALL FINDINGS ENDPOINT (cross-scan)
# ══════════════════════════════════════════════════════════════════════

@router.get("/findings", response_model=list[FindingResponse])
async def get_all_findings(
    severity: str | None = None,
    module: str | None = None,
    status: str | None = None,
    target_id: int | None = None,
    limit: int = Query(200, ge=1, le=1000),
    db: AsyncSession = Depends(get_db),
):
    """Get all findings across all scans with optional filters."""
    query = select(Finding).order_by(
        case(
            (Finding.severity == "critical", 0),
            (Finding.severity == "high", 1),
            (Finding.severity == "medium", 2),
            (Finding.severity == "low", 3),
            else_=4,
        )
    ).limit(limit)

    if severity:
        query = query.where(Finding.severity == severity)
    if module:
        query = query.where(Finding.module == module)
    if status:
        query = query.where(Finding.status == status)
    if target_id:
        query = query.join(Scan).where(Scan.target_id == target_id)

    result = await db.execute(query)
    findings = result.scalars().all()
    return [f.to_dict() for f in findings]


# ══════════════════════════════════════════════════════════════════════
# SCAN COMPARISON (DIFF) ENDPOINT
# ══════════════════════════════════════════════════════════════════════

@router.get("/scans/compare/{scan_id_a}/{scan_id_b}")
async def compare_scans(scan_id_a: int, scan_id_b: int, db: AsyncSession = Depends(get_db)):
    """Compare findings between two scans to show new, fixed, and unchanged."""
    result_a = await db.execute(
        select(Scan).options(selectinload(Scan.target), selectinload(Scan.findings))
        .where(Scan.id == scan_id_a)
    )
    result_b = await db.execute(
        select(Scan).options(selectinload(Scan.target), selectinload(Scan.findings))
        .where(Scan.id == scan_id_b)
    )

    scan_a = result_a.scalar_one_or_none()
    scan_b = result_b.scalar_one_or_none()

    if not scan_a or not scan_b:
        raise HTTPException(status_code=404, detail="One or both scans not found")

    def fingerprint(f):
        return f"{f.module}::{f.title}"

    findings_a = {fingerprint(f): f.to_dict() for f in scan_a.findings}
    findings_b = {fingerprint(f): f.to_dict() for f in scan_b.findings}

    keys_a = set(findings_a.keys())
    keys_b = set(findings_b.keys())

    new_findings = [findings_b[k] for k in keys_b - keys_a]
    fixed_findings = [findings_a[k] for k in keys_a - keys_b]
    unchanged = [findings_b[k] for k in keys_a & keys_b]

    sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    return {
        "scan_a": scan_a.to_dict(),
        "scan_b": scan_b.to_dict(),
        "summary": {
            "new": len(new_findings),
            "fixed": len(fixed_findings),
            "unchanged": len(unchanged),
            "total_a": len(findings_a),
            "total_b": len(findings_b),
        },
        "new_findings": sorted(new_findings, key=lambda f: sev_order.get(f.get("severity", "info"), 4)),
        "fixed_findings": sorted(fixed_findings, key=lambda f: sev_order.get(f.get("severity", "info"), 4)),
        "unchanged": unchanged,
    }


# ══════════════════════════════════════════════════════════════════════
# DASHBOARD ENDPOINTS
# ══════════════════════════════════════════════════════════════════════

@router.get("/dashboard/stats", response_model=DashboardStats)
async def get_dashboard_stats(db: AsyncSession = Depends(get_db)):
    """Get aggregate dashboard statistics."""
    # Count scans
    total_scans = (await db.execute(select(func.count(Scan.id)))).scalar() or 0
    active_scans = (await db.execute(
        select(func.count(Scan.id)).where(Scan.status.in_(["pending", "running"]))
    )).scalar() or 0

    # Count findings by severity
    total_findings = (await db.execute(select(func.count(Finding.id)))).scalar() or 0
    critical = (await db.execute(
        select(func.count(Finding.id)).where(Finding.severity == "critical")
    )).scalar() or 0
    high = (await db.execute(
        select(func.count(Finding.id)).where(Finding.severity == "high")
    )).scalar() or 0
    medium = (await db.execute(
        select(func.count(Finding.id)).where(Finding.severity == "medium")
    )).scalar() or 0
    low = (await db.execute(
        select(func.count(Finding.id)).where(Finding.severity == "low")
    )).scalar() or 0
    info = (await db.execute(
        select(func.count(Finding.id)).where(Finding.severity == "info")
    )).scalar() or 0

    # Count targets & reports
    total_targets = (await db.execute(
        select(func.count(Target.id)).where(Target.is_active == True)
    )).scalar() or 0
    total_reports = (await db.execute(select(func.count(Report.id)))).scalar() or 0

    # Recent activity (last 20 audit log entries)
    recent = await db.execute(
        select(AuditLog).order_by(desc(AuditLog.timestamp)).limit(20)
    )
    recent_activity = [a.to_dict() for a in recent.scalars().all()]

    return DashboardStats(
        total_scans=total_scans,
        active_scans=active_scans,
        total_findings=total_findings,
        critical_findings=critical,
        high_findings=high,
        medium_findings=medium,
        low_findings=low,
        info_findings=info,
        total_targets=total_targets,
        total_reports=total_reports,
        recent_activity=recent_activity,
    )


# ══════════════════════════════════════════════════════════════════════
# AUDIT LOG ENDPOINTS
# ══════════════════════════════════════════════════════════════════════

@router.get("/audit-log", response_model=list[AuditLogResponse])
async def get_audit_log(
    limit: int = Query(100, ge=1, le=500),
    action: str | None = None,
    db: AsyncSession = Depends(get_db),
):
    """Get the audit trail."""
    query = select(AuditLog).order_by(desc(AuditLog.timestamp)).limit(limit)
    if action:
        query = query.where(AuditLog.action == action)

    result = await db.execute(query)
    entries = result.scalars().all()
    return [e.to_dict() for e in entries]
