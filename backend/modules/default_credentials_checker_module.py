"""
RedForge — Default Credentials Checker Module
Checks if common admin panels are reachable and exposes default login pages.
OWASP A07:2021 — Identification and Authentication Failures
"""

from backend.core.plugin_loader import BaseModule


class DefaultCredentialsCheckerModule(BaseModule):
    MODULE_NAME = "default_credentials_checker"
    MODULE_CATEGORY = "Authentication Failures"
    MODULE_DESCRIPTION = "Checks for reachable admin login panels and default credential pages"
    OWASP_MAPPING = "A07:2021 Identification and Authentication Failures"
    DEFAULT_SEVERITY = "medium"

    ADMIN_PATHS = [
        # Generic
        ("/admin", "Admin Panel"),
        ("/admin/", "Admin Panel"),
        ("/administrator", "Administrator"),
        ("/admin/login", "Admin Login"),
        ("/admin/login/", "Admin Login"),
        ("/login", "Login Page"),
        ("/signin", "Sign In Page"),
        # CMS-specific
        ("/wp-admin", "WordPress Admin"),
        ("/wp-login.php", "WordPress Login"),
        ("/administrator/index.php", "Joomla Admin"),
        ("/user/login", "Drupal Login"),
        ("/admin/config", "Drupal Admin Config"),
        # Frameworks
        ("/admin/login/?next=/admin/", "Django Admin"),
        ("/api/admin", "API Admin"),
        ("/dashboard/login", "Dashboard Login"),
        ("/manager/html", "Tomcat Manager"),
        ("/console", "Console"),
        # Database/Tools
        ("/phpmyadmin", "phpMyAdmin"),
        ("/phpmyadmin/", "phpMyAdmin"),
        ("/adminer.php", "Adminer"),
        ("/pgadmin", "pgAdmin"),
        ("/redis", "Redis UI"),
        ("/kibana", "Kibana"),
        ("/grafana", "Grafana"),
        ("/jenkins", "Jenkins"),
        ("/portainer", "Portainer"),
        # Development
        ("/_debug", "Debug Panel"),
        ("/debug", "Debug Panel"),
        ("/__debug__", "Debug Toolbar"),
        ("/elmah.axd", "ELMAH Error Log"),
        ("/server-status", "Apache Server Status"),
        ("/server-info", "Apache Server Info"),
        # API docs
        ("/swagger", "Swagger UI"),
        ("/swagger-ui", "Swagger UI"),
        ("/api-docs", "API Docs"),
        ("/docs", "FastAPI Docs"),
        ("/redoc", "ReDoc"),
        ("/graphql", "GraphQL Playground"),
        ("/graphiql", "GraphiQL"),
    ]

    async def run(self, target_url: str, config: dict | None = None) -> list[dict]:
        self.status = "running"
        self._log(f"Starting default credentials check against {target_url}")

        base = target_url.rstrip("/")
        accessible = []
        login_pages = []
        total = len(self.ADMIN_PATHS)
        completed = 0

        for path, name in self.ADMIN_PATHS:
            try:
                response = await self.request_engine.get(f"{base}{path}", allow_redirects=True)
                if response and response.status_code in (200, 401, 403):
                    body = (response.text or "").lower()
                    has_login = any(kw in body for kw in [
                        "password", "login", "sign in", "log in", "username",
                        "authenticate", "credentials", "passwd", "mot de passe",
                    ])

                    entry = {
                        "path": path,
                        "name": name,
                        "status": response.status_code,
                        "has_login_form": has_login,
                        "url": f"{base}{path}",
                        "size": len(response.text or ""),
                    }

                    if response.status_code == 200:
                        accessible.append(entry)
                        if has_login:
                            login_pages.append(entry)
                    elif response.status_code == 401:
                        accessible.append(entry)
                    elif response.status_code == 403:
                        entry["note"] = "Forbidden but exists"
                        accessible.append(entry)

            except Exception:
                pass

            completed += 1
            self.update_progress(completed / total)

        # Generate findings
        if login_pages:
            pages_list = "\n".join(
                f"• **{p['name']}** — `{p['path']}` (HTTP {p['status']})"
                for p in login_pages
            )
            self.add_finding(
                title=f"Exposed Login Pages ({len(login_pages)} found)",
                description=(
                    f"Found {len(login_pages)} accessible login page(s) that could be targets for "
                    f"brute-force or credential stuffing attacks:\n\n{pages_list}\n\n"
                    f"Exposed admin panels increase the attack surface significantly."
                ),
                severity="medium",
                evidence={"login_pages": login_pages},
                remediation=(
                    "Restrict admin panel access by IP whitelist or VPN. "
                    "Use strong passwords and MFA. Implement account lockout policies. "
                    "Consider renaming default admin URLs."
                ),
            )

        # Non-login accessible panels (debug, tools, docs)
        non_login = [a for a in accessible if a not in login_pages]
        debug_panels = [a for a in non_login if any(kw in a["name"].lower() for kw in [
            "debug", "status", "info", "elmah", "console",
        ])]
        api_docs = [a for a in non_login if any(kw in a["name"].lower() for kw in [
            "swagger", "docs", "redoc", "graphql", "graphiql", "api",
        ])]

        if debug_panels:
            panels_list = "\n".join(f"• **{p['name']}** — `{p['path']}`" for p in debug_panels)
            self.add_finding(
                title=f"Debug/Status Panels Exposed ({len(debug_panels)})",
                description=f"Debug or status pages accessible:\n\n{panels_list}",
                severity="high",
                evidence={"panels": debug_panels},
                remediation="Remove or restrict access to debug panels in production.",
            )

        if api_docs:
            docs_list = "\n".join(f"• **{p['name']}** — `{p['path']}`" for p in api_docs)
            self.add_finding(
                title=f"API Documentation Exposed ({len(api_docs)})",
                description=f"API documentation endpoints accessible:\n\n{docs_list}\n\nThese reveal internal API structure.",
                severity="low",
                evidence={"docs": api_docs},
                remediation="Restrict API documentation to internal networks in production.",
            )

        self.status = "completed"
        self.update_progress(1.0)
        self._log(f"Default credentials check complete — {len(self.findings)} findings")
        return self.findings
