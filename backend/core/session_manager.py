"""
RedForge — Session Manager
Manages authentication state, cookies, and tokens across requests within a scan.
"""

import logging
from dataclasses import dataclass, field
from typing import Any

logger = logging.getLogger("redforge.session_manager")


@dataclass
class SessionState:
    """Holds all authentication/session state for a target."""
    cookies: dict[str, str] = field(default_factory=dict)
    headers: dict[str, str] = field(default_factory=dict)
    bearer_token: str | None = None
    csrf_token: str | None = None
    auth_type: str | None = None  # "cookie", "bearer", "basic", "api_key", "none"
    is_authenticated: bool = False
    metadata: dict[str, Any] = field(default_factory=dict)


class SessionManager:
    """
    Manages authentication and session state across module executions within a scan.
    Supports cookie-based, bearer token, and custom header authentication.
    """

    def __init__(self):
        self._sessions: dict[str, SessionState] = {}

    def create_session(self, target_id: str) -> SessionState:
        """Create a new session state for a target."""
        session = SessionState()
        self._sessions[target_id] = session
        logger.info("Created new session for target: %s", target_id)
        return session

    def get_session(self, target_id: str) -> SessionState | None:
        """Get existing session state for a target."""
        return self._sessions.get(target_id)

    def get_or_create_session(self, target_id: str) -> SessionState:
        """Get existing session or create a new one."""
        session = self._sessions.get(target_id)
        if session is None:
            session = self.create_session(target_id)
        return session

    def set_cookies(self, target_id: str, cookies: dict[str, str]):
        """Update cookies for a target's session."""
        session = self.get_or_create_session(target_id)
        session.cookies.update(cookies)
        session.auth_type = session.auth_type or "cookie"
        session.is_authenticated = True
        logger.debug("Updated cookies for target %s: %d cookies", target_id, len(session.cookies))

    def set_bearer_token(self, target_id: str, token: str):
        """Set a bearer token for a target's session."""
        session = self.get_or_create_session(target_id)
        session.bearer_token = token
        session.headers["Authorization"] = f"Bearer {token}"
        session.auth_type = "bearer"
        session.is_authenticated = True
        logger.debug("Set bearer token for target %s", target_id)

    def set_custom_headers(self, target_id: str, headers: dict[str, str]):
        """Set custom authentication headers."""
        session = self.get_or_create_session(target_id)
        session.headers.update(headers)
        session.is_authenticated = True
        logger.debug("Set custom headers for target %s: %s", target_id, list(headers.keys()))

    def set_csrf_token(self, target_id: str, token: str):
        """Store a CSRF token discovered during scanning."""
        session = self.get_or_create_session(target_id)
        session.csrf_token = token
        logger.debug("Set CSRF token for target %s", target_id)

    def get_request_headers(self, target_id: str) -> dict[str, str]:
        """Get all headers needed for an authenticated request."""
        session = self.get_session(target_id)
        if not session:
            return {}
        return dict(session.headers)

    def get_request_cookies(self, target_id: str) -> dict[str, str]:
        """Get all cookies for a target's session."""
        session = self.get_session(target_id)
        if not session:
            return {}
        return dict(session.cookies)

    def destroy_session(self, target_id: str):
        """Remove session state for a target."""
        if target_id in self._sessions:
            del self._sessions[target_id]
            logger.info("Destroyed session for target: %s", target_id)

    def list_sessions(self) -> dict[str, SessionState]:
        """List all active sessions."""
        return dict(self._sessions)
