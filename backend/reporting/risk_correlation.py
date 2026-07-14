"""
RedForge — Risk Correlation Engine
Cross-references findings for combined risk scoring and attack chain narrative generation.
"""

from backend.reporting.cvss_scorer import CVSSScorer


# Combinations of findings that amplify risk when found together
RISK_COMBINATIONS = [
    {
        "modules": ["idor", "jwt"],
        "title": "IDOR + Weak JWT = Full Account Takeover Risk",
        "description": "An IDOR vulnerability combined with weak JWT security could allow an attacker to forge tokens for any user and access their resources directly.",
        "severity_boost": "critical",
    },
    {
        "modules": ["sqli", "idor"],
        "title": "SQL Injection + IDOR = Database-Wide Data Exfiltration",
        "description": "SQL injection combined with IDOR suggests weak input validation across the application, potentially enabling full database extraction.",
        "severity_boost": "critical",
    },
    {
        "modules": ["xss", "csrf"],
        "title": "XSS + Missing CSRF Protection = Automated Account Compromise",
        "description": "XSS can be leveraged to bypass CSRF protections (or the lack thereof), allowing an attacker to perform authenticated actions on behalf of any user who visits a malicious page.",
        "severity_boost": "high",
    },
    {
        "modules": ["ssrf", "git_leak_scanner"],
        "title": "SSRF + Exposed Credentials = Internal Network Pivot",
        "description": "SSRF combined with exposed credentials or configuration files could allow an attacker to pivot into internal services.",
        "severity_boost": "critical",
    },
    {
        "modules": ["open_redirect", "xss"],
        "title": "Open Redirect + XSS = Phishing Amplification",
        "description": "An open redirect on a trusted domain combined with XSS allows sophisticated phishing attacks that appear to originate from the legitimate site.",
        "severity_boost": "high",
    },
    {
        "modules": ["cors_misconfig", "csrf"],
        "title": "CORS Misconfiguration + CSRF = Cross-Origin Account Takeover",
        "description": "Permissive CORS policy combined with weak CSRF protection allows cross-origin attacks to read sensitive data and perform state-changing actions.",
        "severity_boost": "high",
    },
]


class RiskCorrelationEngine:
    """Cross-references findings to identify amplified combined risks."""

    def __init__(self):
        self.scorer = CVSSScorer()

    def correlate(self, findings: list[dict]) -> list[dict]:
        """
        Analyze findings for dangerous combinations and return correlated risk assessments.
        """
        correlations = []
        modules_with_findings = set(f.get("module") for f in findings if f.get("module"))

        for combo in RISK_COMBINATIONS:
            required_modules = set(combo["modules"])
            if required_modules.issubset(modules_with_findings):
                # Find the actual related findings
                related = [
                    f for f in findings
                    if f.get("module") in required_modules
                ]

                correlations.append({
                    "type": "risk_correlation",
                    "title": combo["title"],
                    "description": combo["description"],
                    "severity": combo["severity_boost"],
                    "cvss_score": self.scorer.severity_to_score(combo["severity_boost"]),
                    "related_modules": list(required_modules),
                    "related_findings": [
                        {"title": f.get("title"), "module": f.get("module"), "severity": f.get("severity")}
                        for f in related
                    ],
                })

        return correlations

    def generate_attack_chain_narrative(self, findings: list[dict]) -> str:
        """
        Generate a narrative description of how findings could be chained.
        For the report's executive summary.
        """
        if not findings:
            return "No findings to analyze for attack chains."

        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        sorted_findings = sorted(findings, key=lambda f: severity_order.get(f.get("severity", "info"), 4))

        critical_high = [f for f in sorted_findings if f.get("severity") in ("critical", "high")]

        if not critical_high:
            return (
                "The assessment found only low-severity and informational findings. "
                "While no immediate critical attack chains were identified, the findings "
                "should still be addressed to reduce the overall attack surface."
            )

        narrative_parts = [
            "Based on the findings, the following theoretical attack chain was identified:\n"
        ]

        for i, finding in enumerate(critical_high[:5], 1):
            narrative_parts.append(
                f"  {i}. An attacker could exploit {finding.get('title', 'a vulnerability')} "
                f"({finding.get('module', 'unknown')} module, {finding.get('severity', 'unknown')} severity) "
                f"to gain initial access or escalate privileges."
            )

        correlations = self.correlate(findings)
        if correlations:
            narrative_parts.append("\nCombined risk assessment:")
            for corr in correlations:
                narrative_parts.append(f"  • {corr['title']}: {corr['description']}")

        return "\n".join(narrative_parts)
