"""
RedForge — CVSS 3.1 Scorer
Calculates CVSS base scores from vector strings and maps severities.
"""

import re
import math


class CVSSScorer:
    """CVSS 3.1 Base Score Calculator."""

    # Metric value mappings per CVSS 3.1 specification
    METRIC_VALUES = {
        "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20},
        "AC": {"L": 0.77, "H": 0.44},
        "PR": {
            "N": {"U": 0.85, "C": 0.85},
            "L": {"U": 0.62, "C": 0.68},
            "H": {"U": 0.27, "C": 0.50},
        },
        "UI": {"N": 0.85, "R": 0.62},
        "S": {"U": "unchanged", "C": "changed"},
        "C": {"N": 0.0, "L": 0.22, "H": 0.56},
        "I": {"N": 0.0, "L": 0.22, "H": 0.56},
        "A": {"N": 0.0, "L": 0.22, "H": 0.56},
    }

    def calculate_score(self, vector: str) -> float:
        """
        Calculate CVSS 3.1 base score from a vector string.
        Example: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H → 9.8
        """
        if not vector or not vector.startswith("CVSS:3"):
            return 0.0

        try:
            metrics = self._parse_vector(vector)
            if not metrics:
                return 0.0

            scope = self.METRIC_VALUES["S"].get(metrics.get("S", "U"), "unchanged")
            scope_changed = scope == "changed"

            # Impact Sub Score (ISS)
            c_val = self.METRIC_VALUES["C"].get(metrics.get("C", "N"), 0.0)
            i_val = self.METRIC_VALUES["I"].get(metrics.get("I", "N"), 0.0)
            a_val = self.METRIC_VALUES["A"].get(metrics.get("A", "N"), 0.0)

            iss = 1 - ((1 - c_val) * (1 - i_val) * (1 - a_val))

            # Impact
            if scope_changed:
                impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
            else:
                impact = 6.42 * iss

            if impact <= 0:
                return 0.0

            # Exploitability
            av = self.METRIC_VALUES["AV"].get(metrics.get("AV", "N"), 0.85)
            ac = self.METRIC_VALUES["AC"].get(metrics.get("AC", "L"), 0.77)
            ui = self.METRIC_VALUES["UI"].get(metrics.get("UI", "N"), 0.85)

            pr_key = metrics.get("PR", "N")
            scope_key = "C" if scope_changed else "U"
            pr = self.METRIC_VALUES["PR"].get(pr_key, {}).get(scope_key, 0.85)

            exploitability = 8.22 * av * ac * pr * ui

            # Base Score
            if scope_changed:
                base = min(1.08 * (impact + exploitability), 10.0)
            else:
                base = min(impact + exploitability, 10.0)

            # Round up to 1 decimal
            return math.ceil(base * 10) / 10

        except Exception:
            return 0.0

    def _parse_vector(self, vector: str) -> dict:
        """Parse a CVSS vector string into a dictionary."""
        metrics = {}
        # Remove the CVSS:3.x/ prefix
        parts = vector.split("/")
        for part in parts:
            if ":" in part:
                key, value = part.split(":", 1)
                if key in self.METRIC_VALUES:
                    metrics[key] = value
        return metrics

    def severity_to_score(self, severity: str) -> float:
        """Map a severity label to a representative CVSS score."""
        mapping = {
            "critical": 9.5,
            "high": 7.5,
            "medium": 5.5,
            "low": 3.0,
            "info": 0.0,
        }
        return mapping.get(severity.lower(), 0.0)

    def score_to_severity(self, score: float) -> str:
        """Map a CVSS score to a severity label."""
        if score >= 9.0:
            return "critical"
        elif score >= 7.0:
            return "high"
        elif score >= 4.0:
            return "medium"
        elif score >= 0.1:
            return "low"
        return "info"

    def get_severity_color(self, severity: str) -> str:
        """Get the display color for a severity level."""
        colors = {
            "critical": "#FF3B3B",
            "high": "#FF6B35",
            "medium": "#FFB800",
            "low": "#00D9FF",
            "info": "#8B8B8B",
        }
        return colors.get(severity.lower(), "#8B8B8B")
