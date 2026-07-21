"""
RedForge — Main Application
FastAPI app factory with CORS, router mounting, startup/shutdown, WebSocket, and scan orchestration.
"""

import asyncio
import logging
from contextlib import asynccontextmanager
from datetime import datetime, timezone

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import select

from backend.config import settings, validate_config
from backend.database.database import init_db, async_session
from backend.database.models import Scan, Finding, Evidence, AuditLog
from backend.core.request_engine import RequestEngine
from backend.core.session_manager import SessionManager
from backend.core.scope_guard import ScopeGuard
from backend.core.plugin_loader import PluginLoader
from backend.core.job_queue import JobQueue, ScanJob
from backend.core.notifications import notification_engine

# ── Logging ────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(name)-30s | %(levelname)-7s | %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("redforge.main")


# ── Global Singletons ─────────────────────────────────────────────────
scope_guard = ScopeGuard(settings.authorized_targets_path)
plugin_loader = PluginLoader()
job_queue = JobQueue(max_concurrent=settings.max_concurrent_scans)
ws_manager = {}  # scan_id -> set of WebSocket connections


# ── WebSocket Manager ──────────────────────────────────────────────────
class ConnectionManager:
    """Manages WebSocket connections for live scan updates."""

    def __init__(self):
        self.active_connections: dict[str, list[WebSocket]] = {}

    async def connect(self, websocket: WebSocket, scan_id: str):
        await websocket.accept()
        if scan_id not in self.active_connections:
            self.active_connections[scan_id] = []
        self.active_connections[scan_id].append(websocket)
        logger.info("WebSocket connected for scan: %s", scan_id)

    def disconnect(self, websocket: WebSocket, scan_id: str):
        if scan_id in self.active_connections:
            self.active_connections[scan_id] = [
                ws for ws in self.active_connections[scan_id] if ws != websocket
            ]
            if not self.active_connections[scan_id]:
                del self.active_connections[scan_id]

    async def broadcast(self, scan_id: str, message: dict):
        """Send a message to all WebSocket clients watching a scan."""
        if scan_id not in self.active_connections:
            return
        dead = []
        for ws in self.active_connections[scan_id]:
            try:
                await ws.send_json(message)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.disconnect(ws, scan_id)


ws_connection_manager = ConnectionManager()


# ── Job Queue Event Handler ───────────────────────────────────────────
async def on_scan_event(event_type: str, data: dict):
    """Forward job queue events to WebSocket clients and persist to database."""
    job_id = data.get("job_id", "")

    # Broadcast to WebSocket clients
    await ws_connection_manager.broadcast(job_id, {"type": event_type, **data})

    # Persist findings in real-time as each module completes
    if event_type == "module_completed":
        try:
            async with async_session() as db:
                result = await db.execute(select(Scan).where(Scan.job_id == job_id))
                scan = result.scalar_one_or_none()
                if not scan:
                    return

                job = job_queue.get_job(job_id)
                if not job:
                    return

                module_name = data.get("module", "")
                # Get findings for this specific module from the job
                module_findings = [
                    f for f in job.findings if f.get("module") == module_name
                ]

                for finding_data in module_findings:
                    # Check if this finding was already persisted (avoid duplicates)
                    existing = await db.execute(
                        select(Finding).where(
                            Finding.scan_id == scan.id,
                            Finding.module == finding_data.get("module", ""),
                            Finding.title == finding_data.get("title", ""),
                        )
                    )
                    if existing.scalar_one_or_none():
                        continue

                    db_finding = Finding(
                        scan_id=scan.id,
                        module=finding_data.get("module", "unknown"),
                        severity=finding_data.get("severity", "info"),
                        cvss_score=finding_data.get("cvss_score"),
                        cvss_vector=finding_data.get("cvss_vector", ""),
                        title=finding_data.get("title", "Untitled"),
                        description=finding_data.get("description", ""),
                        remediation=finding_data.get("remediation", ""),
                        owasp_category=finding_data.get("owasp_category", ""),
                    )
                    db.add(db_finding)
                    await db.flush()

                    # Persist evidence
                    evidence_data = finding_data.get("evidence", {})
                    if evidence_data:
                        db_evidence = Evidence(
                            finding_id=db_finding.id,
                            request_raw=evidence_data.get("request", ""),
                            response_raw=evidence_data.get("response", ""),
                            notes=evidence_data.get("notes", ""),
                        )
                        db.add(db_evidence)

                await db.commit()
                logger.info("Persisted %d findings from module '%s' for scan %d",
                            len(module_findings), module_name, scan.id)

        except Exception as e:
            logger.error("Failed to persist module findings: %s", e)

    # Update scan status on completion/failure
    if event_type in ("scan_completed", "scan_failed"):
        try:
            async with async_session() as db:
                result = await db.execute(select(Scan).where(Scan.job_id == job_id))
                scan = result.scalar_one_or_none()
                if scan:
                    scan.status = "completed" if event_type == "scan_completed" else "failed"
                    scan.completed_at = datetime.now(timezone.utc)

                    # Audit log
                    job = job_queue.get_job(job_id)
                    audit = AuditLog(
                        action="SCAN_COMPLETED" if event_type == "scan_completed" else "SCAN_FAILED",
                        target=job.target_domain if job else "",
                        details=f"Scan job {job_id}: {data.get('total_findings', 0)} findings",
                    )
                    db.add(audit)
                    await db.commit()

            # Send notifications
            job = job_queue.get_job(job_id)
            await notification_engine.notify_scan_completed({
                "target": job.target_domain if job else "Unknown",
                "status": "COMPLETED" if event_type == "scan_completed" else "FAILED",
                "total_findings": data.get("total_findings", 0),
                "duration_seconds": data.get("duration_seconds", 0),
                "job_id": job_id,
            })

        except Exception as e:
            logger.error("Failed to persist scan completion: %s", e)


# Register event handler
job_queue.on_event(on_scan_event)


# ── Module Runner ──────────────────────────────────────────────────────
async def run_module(job: ScanJob, module_name: str, shared_engine: RequestEngine = None) -> list[dict]:
    """Execute a single scan module within a job context."""
    # Use shared engine if provided, otherwise create a new one
    own_engine = shared_engine is None
    request_engine = shared_engine or RequestEngine(
        rate_limit=settings.max_requests_per_second,
        timeout=settings.request_timeout,
        proxy=settings.http_proxy,
    )

    session_manager = SessionManager()

    # Normalize URL — ensure it has a scheme
    target_url = job.target_url.strip()
    if "://" not in target_url:
        target_url = "https://" + target_url

    try:
        if own_engine:
            await request_engine.start()

        module_instance = plugin_loader.create_module_instance(
            module_name, request_engine, session_manager, scope_guard
        )
        if not module_instance:
            logger.error("Module not found: %s", module_name)
            return []

        # Validate target is still in scope
        scope_guard.validate_url(target_url)

        logger.info("Running module '%s' against %s", module_name, target_url)
        findings = await module_instance.run(target_url, job.config)

        # Calculate CVSS scores for findings
        from backend.reporting.cvss_scorer import CVSSScorer
        scorer = CVSSScorer()
        for finding in findings:
            if finding.get("cvss_vector"):
                finding["cvss_score"] = scorer.calculate_score(finding["cvss_vector"])
            elif finding.get("severity"):
                finding["cvss_score"] = scorer.severity_to_score(finding["severity"])

        return findings

    except Exception as e:
        logger.error("Module '%s' failed: %s", module_name, e)
        raise
    finally:
        if own_engine and request_engine._client:
            await request_engine.close()


# ── Public API Functions for Routes ────────────────────────────────────
async def start_scan_job(
    scan_db_id: int, target_url: str, target_domain: str, modules: list[str], config: dict
) -> str:
    """Create and start a scan job. Returns job_id."""
    job = job_queue.create_job(
        target_url=target_url,
        target_domain=target_domain,
        modules=modules,
        config=config,
        scan_db_id=scan_db_id,
    )
    await job_queue.start_job(job.id, run_module)
    return job.id


def get_job_progress(job_id: str) -> dict | None:
    """Get live progress for a running job."""
    summary = job_queue.get_job_summary(job_id)
    if summary:
        return summary.get("module_progress")
    return None


def get_available_modules() -> list[dict]:
    """Return metadata for all registered modules."""
    return plugin_loader.get_module_info()


# ── App Lifecycle ──────────────────────────────────────────────────────
@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application startup and shutdown."""
    # Startup
    logger.info("═" * 60)
    logger.info("  RedForge — Automated Web Exploitation & Reporting")
    logger.info("  Starting up...")
    logger.info("═" * 60)

    await init_db()
    validate_config()
    logger.info("Database initialized, config validated")

    # Mark orphaned scans from previous server runs as interrupted
    try:
        async with async_session() as db:
            result = await db.execute(
                select(Scan).where(Scan.status.in_(["running", "pending"]))
            )
            orphaned = result.scalars().all()
            for scan in orphaned:
                scan.status = "interrupted"
                scan.completed_at = datetime.now(timezone.utc)
                logger.warning("Marked orphaned scan %d (job %s) as interrupted", scan.id, scan.job_id)
            if orphaned:
                await db.commit()
                logger.info("Cleaned up %d orphaned scans", len(orphaned))
    except Exception as e:
        logger.error("Failed to clean orphaned scans: %s", e)

    plugin_loader.discover_modules()
    modules = plugin_loader.get_all_modules()
    logger.info("Loaded %d scan modules: %s", len(modules), list(modules.keys()))

    logger.info("Scope guard loaded with %d authorized targets", len(scope_guard.get_authorized_targets()))

    # Configure notifications from environment
    notification_engine.configure_from_env()

    logger.info("RedForge ready.")

    yield

    # Shutdown
    logger.info("RedForge shutting down...")


# ── FastAPI App ────────────────────────────────────────────────────────
app = FastAPI(
    title="RedForge",
    description="Automated Web Exploitation & Reporting Framework",
    version="1.0.0",
    lifespan=lifespan,
)

# CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=[settings.frontend_url, "http://localhost:5173", "http://localhost:3000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Mount routes
from backend.api.routes import router
app.include_router(router)


# ── WebSocket Endpoint ─────────────────────────────────────────────────
@app.websocket("/ws/scans/{job_id}")
async def websocket_scan_progress(websocket: WebSocket, job_id: str):
    """WebSocket endpoint for live scan progress updates."""
    await ws_connection_manager.connect(websocket, job_id)
    try:
        # Send current job state immediately
        summary = job_queue.get_job_summary(job_id)
        if summary:
            await websocket.send_json({"type": "initial_state", **summary})

        # Keep connection alive until client disconnects
        while True:
            data = await websocket.receive_text()
            # Client can send ping/pong or commands
            if data == "ping":
                await websocket.send_json({"type": "pong"})
    except WebSocketDisconnect:
        ws_connection_manager.disconnect(websocket, job_id)
        logger.info("WebSocket disconnected for scan: %s", job_id)


# ── Health Check ───────────────────────────────────────────────────────
@app.get("/health")
async def health_check():
    return {
        "status": "healthy",
        "service": "RedForge",
        "version": "1.0.0",
        "active_scans": len(job_queue.get_active_jobs()),
        "modules_loaded": len(plugin_loader.get_all_modules()),
    }
