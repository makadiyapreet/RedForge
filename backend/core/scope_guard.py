"""
RedForge — Scope Guard
Authorization and scope enforcement layer.
Blocks all requests to targets not in the authorized allow-list.
"""

import json
import re
import logging
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

logger = logging.getLogger("redforge.scope_guard")


class ScopeViolationError(Exception):
    """Raised when a request targets a domain outside the authorized scope."""
    pass


class ScopeGuard:
    """
    Enforces authorization and scope constraints:
    - Validates URLs/domains against an explicit allow-list
    - Blocks out-of-scope requests with audit logging
    - Requires runtime confirmation for scans
    """

    def __init__(self, authorized_targets_path: str = "./authorized_targets.json"):
        self._targets_path = Path(authorized_targets_path)
        self._authorized_domains: list[dict] = []
        self._audit_log: list[dict] = []
        self._runtime_confirmed: set[str] = set()
        self._load_targets()

    def _load_targets(self):
        """Load authorized targets from the JSON allow-list."""
        if not self._targets_path.exists():
            logger.warning("Authorized targets file not found: %s", self._targets_path)
            self._authorized_domains = []
            return

        try:
            with open(self._targets_path, "r") as f:
                data = json.load(f)
            self._authorized_domains = data.get("authorized_targets", [])
            logger.info(
                "Loaded %d authorized targets from %s",
                len(self._authorized_domains),
                self._targets_path,
            )
        except (json.JSONDecodeError, IOError) as e:
            logger.error("Failed to load authorized targets: %s", e)
            self._authorized_domains = []

    def reload_targets(self):
        """Reload the authorized targets file."""
        self._load_targets()

    def _domain_matches(self, target_domain: str, pattern: str) -> bool:
        """Check if a domain matches a pattern (supports wildcard prefix and global wildcard)."""
        pattern = pattern.lower().strip()
        target_domain = target_domain.lower().strip()

        # Global wildcard — allow any target
        if pattern == "*":
            return True

        if pattern.startswith("*."):
            # Wildcard: match any subdomain
            suffix = pattern[2:]
            return target_domain == suffix or target_domain.endswith("." + suffix)
        else:
            return target_domain == pattern

    def _normalize_url(self, url: str) -> str:
        """Ensure a URL has a scheme. Bare domains get https:// prepended."""
        url = url.strip()
        if not url:
            return url
        if "://" not in url:
            url = "https://" + url
        return url

    def is_target_authorized(self, url: str) -> bool:
        """
        Check if a URL's domain is in the authorized targets list.
        Returns True if the target is authorized, False otherwise.
        """
        try:
            url = self._normalize_url(url)
            parsed = urlparse(url)
            domain = parsed.hostname
            if not domain:
                return False
        except Exception:
            return False

        for target in self._authorized_domains:
            target_domain = target.get("domain", "")
            target_ip = target.get("ip")

            if self._domain_matches(domain, target_domain):
                return True
            if target_ip and domain == target_ip:
                return True

        return False

    def validate_url(self, url: str) -> str:
        """
        Validate a URL against the authorized scope.
        Returns the normalized URL if authorized; raises ScopeViolationError otherwise.
        """
        url = self._normalize_url(url)
        parsed = urlparse(url)
        domain = parsed.hostname

        if not domain:
            self._log_audit("SCOPE_VIOLATION", url, "Invalid URL — no hostname")
            raise ScopeViolationError(f"Invalid URL: {url}")

        if not self.is_target_authorized(url):
            self._log_audit("SCOPE_VIOLATION", url, f"Domain '{domain}' not in authorized targets")
            raise ScopeViolationError(
                f"Target '{domain}' is NOT in the authorized targets list. "
                f"Add it to {self._targets_path} before scanning."
            )

        self._log_audit("SCOPE_CHECK_PASSED", url, f"Domain '{domain}' is authorized")
        return domain

    def confirm_scan(self, target_domain: str, scan_id: str) -> bool:
        """
        Record runtime confirmation for a scan.
        The frontend/CLI must call this before a scan can proceed.
        """
        key = f"{target_domain}:{scan_id}"
        self._runtime_confirmed.add(key)
        self._log_audit(
            "SCAN_CONFIRMED",
            target_domain,
            f"Runtime confirmation received for scan {scan_id}",
        )
        logger.info("Scan confirmed: target=%s, scan_id=%s", target_domain, scan_id)
        return True

    def is_scan_confirmed(self, target_domain: str, scan_id: str) -> bool:
        """Check if a scan has been runtime-confirmed."""
        key = f"{target_domain}:{scan_id}"
        return key in self._runtime_confirmed

    def _log_audit(self, action: str, target: str, details: str):
        """Add an entry to the audit trail."""
        entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "action": action,
            "target": target,
            "details": details,
        }
        self._audit_log.append(entry)
        log_fn = logger.warning if "VIOLATION" in action else logger.info
        log_fn("[AUDIT] %s | %s | %s", action, target, details)

    def get_audit_log(self) -> list[dict]:
        """Return the full audit trail."""
        return list(self._audit_log)

    def get_authorized_targets(self) -> list[dict]:
        """Return the list of authorized targets."""
        return list(self._authorized_domains)

    def add_target(self, domain: str, authorization_reference: str, ip: str | None = None, notes: str = ""):
        """Add a new target to the authorized list and persist."""
        new_target = {
            "domain": domain,
            "ip": ip,
            "authorization_reference": authorization_reference,
            "added_date": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
            "notes": notes,
        }
        self._authorized_domains.append(new_target)
        self._persist_targets()
        self._log_audit("TARGET_ADDED", domain, f"Authorization: {authorization_reference}")

    def remove_target(self, domain: str) -> bool:
        """Remove a target from the authorized list."""
        original_len = len(self._authorized_domains)
        self._authorized_domains = [
            t for t in self._authorized_domains
            if t.get("domain", "").lower() != domain.lower()
        ]
        if len(self._authorized_domains) < original_len:
            self._persist_targets()
            self._log_audit("TARGET_REMOVED", domain, "Removed from authorized list")
            return True
        return False

    def _persist_targets(self):
        """Save current targets back to the JSON file."""
        try:
            with open(self._targets_path, "r") as f:
                data = json.load(f)
        except (FileNotFoundError, json.JSONDecodeError):
            data = {}

        data["authorized_targets"] = self._authorized_domains

        with open(self._targets_path, "w") as f:
            json.dump(data, f, indent=2)
        logger.info("Persisted %d authorized targets", len(self._authorized_domains))
