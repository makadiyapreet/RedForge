"""
RedForge — Job Queue
Asyncio-based scan job orchestration with WebSocket event emission.
"""

import asyncio
import logging
import uuid
from datetime import datetime, timezone
from enum import Enum
from dataclasses import dataclass, field
from typing import Any, Callable, Awaitable

logger = logging.getLogger("redforge.job_queue")


class ScanStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


@dataclass
class ModuleProgress:
    """Progress state for a single module within a scan."""
    module_name: str
    status: str = "pending"  # pending, running, completed, failed
    progress: float = 0.0
    findings_count: int = 0
    log_messages: list[str] = field(default_factory=list)
    error: str | None = None
    started_at: datetime | None = None
    completed_at: datetime | None = None


@dataclass
class ScanJob:
    """Represents a single scan job."""
    id: str
    target_url: str
    target_domain: str
    modules: list[str]
    config: dict = field(default_factory=dict)
    status: ScanStatus = ScanStatus.PENDING
    module_progress: dict[str, ModuleProgress] = field(default_factory=dict)
    findings: list[dict] = field(default_factory=list)
    started_at: datetime | None = None
    completed_at: datetime | None = None
    error: str | None = None
    scan_db_id: int | None = None  # links to database Scan record


class JobQueue:
    """
    Asyncio-based task queue for scan job orchestration.
    - Manages scan lifecycle: PENDING → RUNNING → COMPLETED/FAILED
    - Tracks per-module progress
    - Emits events for WebSocket updates
    - Supports configurable parallelism
    """

    def __init__(self, max_concurrent: int = 3, max_parallel_modules: int = 8):
        self._jobs: dict[str, ScanJob] = {}
        self._max_concurrent = max_concurrent
        self._max_parallel_modules = max_parallel_modules
        self._semaphore = asyncio.Semaphore(max_concurrent)
        self._event_callbacks: list[Callable[[str, dict], Awaitable[None]]] = []
        self._running_tasks: dict[str, asyncio.Task] = {}

    def on_event(self, callback: Callable[[str, dict], Awaitable[None]]):
        """Register a callback for scan events (for WebSocket emission)."""
        self._event_callbacks.append(callback)

    async def _emit_event(self, event_type: str, data: dict):
        """Emit an event to all registered callbacks."""
        for callback in self._event_callbacks:
            try:
                await callback(event_type, data)
            except Exception as e:
                logger.error("Event callback error: %s", e)

    def create_job(
        self,
        target_url: str,
        target_domain: str,
        modules: list[str],
        config: dict | None = None,
        scan_db_id: int | None = None,
    ) -> ScanJob:
        """Create a new scan job and add it to the queue."""
        job_id = str(uuid.uuid4())[:8]
        job = ScanJob(
            id=job_id,
            target_url=target_url,
            target_domain=target_domain,
            modules=modules,
            config=config or {},
            scan_db_id=scan_db_id,
        )
        # Initialize module progress
        for mod_name in modules:
            job.module_progress[mod_name] = ModuleProgress(module_name=mod_name)

        self._jobs[job_id] = job
        logger.info("Created scan job %s for %s with modules: %s", job_id, target_url, modules)
        return job

    async def start_job(
        self,
        job_id: str,
        module_runner: Callable[[ScanJob, str], Awaitable[list[dict]]],
    ):
        """
        Start executing a scan job.

        Args:
            job_id: The job to start
            module_runner: Async function that runs a single module and returns findings.
                           Signature: async def runner(job: ScanJob, module_name: str) -> list[dict]
        """
        job = self._jobs.get(job_id)
        if not job:
            raise ValueError(f"Job not found: {job_id}")

        if job.status != ScanStatus.PENDING:
            raise ValueError(f"Job {job_id} is not pending (status: {job.status})")

        # Launch as a background task
        task = asyncio.create_task(self._execute_job(job, module_runner))
        self._running_tasks[job_id] = task

    async def _execute_job(
        self,
        job: ScanJob,
        module_runner: Callable[[ScanJob, str], Awaitable[list[dict]]],
    ):
        """Execute all modules in a scan job with concurrency control."""
        async with self._semaphore:
            job.status = ScanStatus.RUNNING
            job.started_at = datetime.now(timezone.utc)

            await self._emit_event("scan_started", {
                "job_id": job.id,
                "target": job.target_url,
                "modules": job.modules,
            })

            try:
                # Run modules with controlled parallelism
                module_semaphore = asyncio.Semaphore(self._max_parallel_modules)

                async def run_single_module(module_name: str, shared_engine=None):
                    async with module_semaphore:
                        progress = job.module_progress[module_name]
                        progress.status = "running"
                        progress.started_at = datetime.now(timezone.utc)

                        await self._emit_event("module_started", {
                            "job_id": job.id,
                            "module": module_name,
                        })

                        try:
                            findings = await module_runner(job, module_name, shared_engine)
                            progress.status = "completed"
                            progress.progress = 1.0
                            progress.findings_count = len(findings)
                            progress.completed_at = datetime.now(timezone.utc)
                            job.findings.extend(findings)

                            await self._emit_event("module_completed", {
                                "job_id": job.id,
                                "module": module_name,
                                "findings_count": len(findings),
                            })

                            # Emit each finding individually for live stream
                            for finding in findings:
                                await self._emit_event("finding_discovered", {
                                    "job_id": job.id,
                                    "module": module_name,
                                    "finding": finding,
                                })

                        except Exception as e:
                            progress.status = "failed"
                            progress.error = str(e)
                            progress.completed_at = datetime.now(timezone.utc)
                            logger.error("Module %s failed in job %s: %s", module_name, job.id, e)

                            await self._emit_event("module_failed", {
                                "job_id": job.id,
                                "module": module_name,
                                "error": str(e),
                            })

                # Execute all modules with shared engine
                # Import here to avoid circular import
                from backend.core.request_engine import RequestEngine
                from backend.config import settings

                shared_engine = RequestEngine(
                    rate_limit=settings.max_requests_per_second,
                    timeout=15,  # Optimized: lower timeout for speed
                    max_retries=1,  # Optimized: fewer retries for speed
                    proxy=settings.http_proxy,
                )
                try:
                    await shared_engine.start()
                    await asyncio.gather(*[run_single_module(mod, shared_engine) for mod in job.modules])
                finally:
                    await shared_engine.close()

                # Check if any modules failed
                failed_modules = [
                    m for m, p in job.module_progress.items()
                    if p.status == "failed"
                ]
                if failed_modules and len(failed_modules) == len(job.modules):
                    job.status = ScanStatus.FAILED
                    job.error = f"All modules failed: {', '.join(failed_modules)}"
                else:
                    job.status = ScanStatus.COMPLETED

                job.completed_at = datetime.now(timezone.utc)

                await self._emit_event("scan_completed", {
                    "job_id": job.id,
                    "status": job.status.value,
                    "total_findings": len(job.findings),
                    "duration_seconds": (job.completed_at - job.started_at).total_seconds(),
                })

            except Exception as e:
                job.status = ScanStatus.FAILED
                job.error = str(e)
                job.completed_at = datetime.now(timezone.utc)
                logger.error("Scan job %s failed: %s", job.id, e)

                await self._emit_event("scan_failed", {
                    "job_id": job.id,
                    "error": str(e),
                })

            finally:
                self._running_tasks.pop(job.id, None)

    async def cancel_job(self, job_id: str) -> bool:
        """Cancel a running scan job."""
        job = self._jobs.get(job_id)
        if not job:
            return False

        task = self._running_tasks.get(job_id)
        if task and not task.done():
            task.cancel()

        job.status = ScanStatus.CANCELLED
        job.completed_at = datetime.now(timezone.utc)

        await self._emit_event("scan_cancelled", {"job_id": job_id})
        logger.info("Cancelled scan job: %s", job_id)
        return True

    def get_job(self, job_id: str) -> ScanJob | None:
        """Get a job by ID."""
        return self._jobs.get(job_id)

    def get_all_jobs(self) -> list[ScanJob]:
        """Return all jobs."""
        return list(self._jobs.values())

    def get_active_jobs(self) -> list[ScanJob]:
        """Return all running/pending jobs."""
        return [
            j for j in self._jobs.values()
            if j.status in (ScanStatus.PENDING, ScanStatus.RUNNING)
        ]

    def get_job_summary(self, job_id: str) -> dict | None:
        """Get a serializable summary of a job for the API."""
        job = self._jobs.get(job_id)
        if not job:
            return None

        return {
            "id": job.id,
            "target_url": job.target_url,
            "target_domain": job.target_domain,
            "status": job.status.value,
            "modules": job.modules,
            "module_progress": {
                name: {
                    "status": p.status,
                    "progress": p.progress,
                    "findings_count": p.findings_count,
                    "error": p.error,
                }
                for name, p in job.module_progress.items()
            },
            "total_findings": len(job.findings),
            "started_at": job.started_at.isoformat() if job.started_at else None,
            "completed_at": job.completed_at.isoformat() if job.completed_at else None,
            "error": job.error,
        }
