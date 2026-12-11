"""
BI Antivirus v2.6.0 — Privacy & Security Advisor (Windows)
Performs a strictly read-only audit of Windows security posture and BI Antivirus privacy/safety
settings, assigning Low / Medium / High risk levels with clear, beginner-friendly explanations
and user-confirmed recommendations.
"""

from __future__ import annotations

from dataclasses import dataclass, asdict
from typing import Any, Dict, List, Optional

from bi_antivirus.config import load_settings
from bi_antivirus.core.vulnerability import VulnerabilityAuditor


@dataclass
class PrivacySecurityFinding:
    finding_id: str
    title: str
    category: str
    risk_level: str  # "LOW", "MEDIUM", "HIGH"
    explanation: str
    recommendation: str
    action_hint: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class PrivacySecurityAdvisor:
    """Read-only Privacy & Security Advisor for Windows."""

    def __init__(self, vuln_auditor: Optional[VulnerabilityAuditor] = None):
        self.vuln_auditor = vuln_auditor or VulnerabilityAuditor()

    def run_audit(self) -> Dict[str, Any]:
        findings: List[PrivacySecurityFinding] = []
        cfg = load_settings()

        # 1. App Protection & Privacy Settings
        if not cfg.get("realtime_protection_enabled", True):
            findings.append(
                PrivacySecurityFinding(
                    finding_id="APP_REALTIME_OFF",
                    title="Real-Time File Protection is Disabled",
                    category="Protection",
                    risk_level="HIGH",
                    explanation="Files downloaded or opened will not be checked automatically.",
                    recommendation="Enable Real-Time Protection in Protection -> Real-Time & Web.",
                    action_hint="open_protection",
                )
            )
        else:
            findings.append(
                PrivacySecurityFinding(
                    finding_id="APP_REALTIME_ON",
                    title="Real-Time File Protection is Active",
                    category="Protection",
                    risk_level="LOW",
                    explanation="BI Antivirus monitors configured folders for suspicious file activity.",
                    recommendation="No action required.",
                    action_hint="none",
                )
            )

        if not cfg.get("web_protection_enabled", True):
            findings.append(
                PrivacySecurityFinding(
                    finding_id="APP_WEB_SHIELD_OFF",
                    title="Web & Phishing Shield is Disabled",
                    category="Web Privacy",
                    risk_level="MEDIUM",
                    explanation="URL reputation and phishing checks are currently turned off.",
                    recommendation="Enable Web Shield in Settings or Protection to inspect suspicious links.",
                    action_hint="open_settings",
                )
            )

        if cfg.get("auto_quarantine_threats", False):
            findings.append(
                PrivacySecurityFinding(
                    finding_id="APP_AUTO_QUARANTINE_ON",
                    title="Automatic Quarantine Without Confirmation Enabled",
                    category="User Control",
                    risk_level="MEDIUM",
                    explanation="Detected files may be moved to the Quarantine Vault without asking first.",
                    recommendation="Disable automatic quarantine in Settings if you prefer explicit confirmation.",
                    action_hint="open_settings",
                )
            )

        if cfg.get("webhook_enabled", False):
            findings.append(
                PrivacySecurityFinding(
                    finding_id="APP_WEBHOOK_OUTBOUND",
                    title="External Automation Webhook is Enabled",
                    category="Privacy",
                    risk_level="MEDIUM",
                    explanation="Alert metadata may be sent to your configured local/automation webhook URL.",
                    recommendation="Verify your webhook destination in Settings if you require strict offline isolation.",
                    action_hint="open_settings",
                )
            )

        # 2. Read-only Windows Security Posture Checks
        try:
            audit = self.vuln_auditor.run_audit()
            for item in audit.get("findings", []):
                sev = str(item.get("severity", "LOW")).upper()
                risk = "HIGH" if sev in ("CRITICAL", "HIGH") else ("MEDIUM" if sev == "MEDIUM" else "LOW")
                findings.append(
                    PrivacySecurityFinding(
                        finding_id=f"WIN_{item.get('id', 'CHECK')}",
                        title=str(item.get("title", "Windows Security Check")),
                        category="Windows Security",
                        risk_level=risk,
                        explanation=str(item.get("description", "")),
                        recommendation=str(item.get("recommendation", "Review in Windows Security settings.")),
                        action_hint="manual_windows",
                    )
                )
        except Exception:
            findings.append(
                PrivacySecurityFinding(
                    finding_id="WIN_AUDIT_LIMITED",
                    title="Windows Security Audit Partially Restricted",
                    category="Windows Security",
                    risk_level="LOW",
                    explanation="Some OS checks require standard Windows Security inspection.",
                    recommendation="Open Windows Security to review firewall and UAC settings.",
                    action_hint="manual_windows",
                )
            )

        high_count = sum(1 for f in findings if f.risk_level == "HIGH")
        med_count = sum(1 for f in findings if f.risk_level == "MEDIUM")
        low_count = sum(1 for f in findings if f.risk_level == "LOW")

        return {
            "total_findings": len(findings),
            "high_risk_count": high_count,
            "medium_risk_count": med_count,
            "low_risk_count": low_count,
            "read_only": True,
            "findings": [f.to_dict() for f in findings],
        }
