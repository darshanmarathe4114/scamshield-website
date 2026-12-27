"""Shared helpers and result formatting for ScamShield scanners."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

# Matches http(s)://... URLs as well as bare www. domains or common suspicious links
URL_REGEX = re.compile(
    r"(?i)(?:https?://[^\s<>'\"()]+|www\.[^\s<>'\"()]+|"
    r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"(?:com|net|org|info|xyz|top|tk|ml|ga|cf|gq|click|link|vip|loan|win|bid|buzz|icu|zip|mov|ru|cn|in|co|io|me|ly|gl|cc|shop|online|site|club)\b(?:/[^\s<>'\"()]*)?)"
)


def classify_risk(score: int) -> tuple[str, str]:
    """Map a 0-100 risk score to (risk_level, verdict_summary)."""
    clamped = max(0, min(100, int(round(score))))
    if clamped >= 40:
        return "High Risk", "Likely fake, scam, or malicious. Do not interact or share personal data."
    if clamped >= 20:
        return "Low Risk", "A few minor signals found. Exercise normal caution."
    return "Safe", "No major scam or spoofing indicators detected by heuristic checks."


def add_finding(
    findings: list[dict[str, Any]],
    *,
    title: str,
    detail: str,
    severity: str = "medium",
    points: int = 0,
) -> None:
    """Append a structured finding explaining why the risk score changed."""
    findings.append(
        {
            "title": title,
            "detail": detail,
            "severity": severity,  # "high" | "medium" | "low" | "info"
            "points": points,
        }
    )


def classify_fake(scan_type: str, score: int) -> tuple[bool, str, str]:
    """Return (is_fake, short_status, display_label) for a 0-100 risk score."""
    clamped = max(0, min(100, int(round(score))))
    noun = "URL" if scan_type == "url" else "MESSAGE"
    if clamped >= 40:
        return True, "FAKE", f"FAKE {noun}"
    return False, "NOT FAKE", f"NOT FAKE ({noun} LOOKS SAFE)"


def build_result(
    *,
    scan_type: str,
    target: str,
    score: int,
    findings: list[dict[str, Any]],
    metadata: dict[str, Any] | None = None,
    recommendations: list[str] | None = None,
) -> dict[str, Any]:
    """Create a normalized scan result dictionary."""
    clamped = max(0, min(100, int(round(score))))
    risk_level, verdict = classify_risk(clamped)
    is_fake, fake_status, fake_label = classify_fake(scan_type, clamped)
    severity_order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    sorted_findings = sorted(
        findings,
        key=lambda f: (severity_order.get(f.get("severity", "info"), 4), -f.get("points", 0)),
    )
    return {
        "scan_type": scan_type,
        "target": target,
        "score": clamped,
        "risk_level": risk_level,
        "is_fake": is_fake,
        "fake_status": fake_status,
        "fake_label": fake_label,
        "verdict": verdict,
        "findings": sorted_findings,
        "metadata": metadata or {},
        "recommendations": recommendations or default_recommendations(scan_type, risk_level),
        "scanned_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }


def extract_urls(text: str) -> list[str]:
    """Extract unique URLs found in a message body."""
    seen: set[str] = set()
    urls: list[str] = []
    for match in URL_REGEX.findall(text):
        cleaned = match.rstrip(".,;:!?)]}\"'")
        key = cleaned.lower()
        if key and key not in seen:
            seen.add(key)
            urls.append(cleaned)
    return urls


def default_recommendations(scan_type: str, risk_level: str) -> list[str]:
    """Return practical safety advice tailored to scan type and risk level."""
    if risk_level == "High Risk":
        base = [
            "Do not click links or reply directly to this message.",
            "Never share OTPs, passwords, PINs, card numbers, or government IDs.",
        ]
        if scan_type == "message":
            base.append("Block the sender and report the message to your provider (e.g., forward SMS to 7726 where supported).")
        else:
            base.append("Visit the official website by typing its address manually instead of following this link.")
        return base

    if risk_level == "Low Risk":
        return [
            "Everything looks mostly benign, but confirm unexpected requests before acting.",
            "Keep your browser, OS, and SMS/email spam filters up to date.",
        ]

    return [
        "No strong threat signals were detected, though heuristic scans cannot guarantee 100% safety.",
        "Continue staying cautious with unsolicited messages and shortened links.",
    ]
