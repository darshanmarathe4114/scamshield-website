"""Heuristic fake, phishing, and spam message (SMS/email/chat) scanner."""

from __future__ import annotations

import re
from typing import Any

from common import add_finding, build_result, extract_urls
from url_scanner import scan_url

# Weighted scam/phishing signal groups: (category_title, severity, base_points, regex_patterns)
SIGNAL_RULES: list[tuple[str, str, int, list[str]]] = [
    (
        "Urgency & threat language",
        "medium",
        16,
        [
            r"\burgent(?:ly)?\b",
            r"\bimmediate(?:ly)?\s+action\b",
            r"\bact\s+now\b",
            r"\bfinal\s+(?:warning|notice|reminder)\b",
            r"\baccount\s+(?:will\s+be|has\s+been|is)\s+(?:suspended|locked|closed|disabled|blocked|frozen)\b",
            r"\bwithin\s+(?:\d+\s*(?:hours?|hrs?|minutes?|mins?)|24h)\b",
            r"\bexpires?\s+(?:today|soon|tonight|in\s+\d+)\b",
            r"\blast\s+chance\b",
        ],
    ),
    (
        "Credential & OTP harvesting",
        "high",
        28,
        [
            r"\bshare\s+(?:your\s+)?(?:otp|pin|password|cvv|passcode)\b",
            r"\bverify\s+(?:your\s+)?(?:account|identity|bank|card|kyc|email|password|number)\b",
            r"\bconfirm\s+(?:your\s+)?(?:identity|credentials|billing|payment|card)\b",
            r"\bone[- ]time\s+(?:password|code|pin)\b",
            r"\b(?:kyc|pan|ssn|social\s+security)\s+(?:update|expired|pending|suspended|verify)\b",
            r"\bsend\s+(?:me\s+)?the\s+(?:\d+[- ]digit\s+)?code\b",
            r"\bupdate\s+your\s+(?:payment|billing|bank|card)\b",
        ],
    ),
    (
        "Lottery, prize & giveaway lure",
        "high",
        26,
        [
            r"\bcongratulations?\b",
            r"\byou(?:'ve|\s+have)\s+won\b",
            r"\bwinner\b",
            r"\blottery\b",
            r"\bclaim\s+your\s+(?:prize|reward|bonus|gift|cash|refund)\b",
            r"\bfree\s+(?:iphone|gift\s*card|money|cash|voucher|bonus|crypto)\b",
            r"\bselected\s+(?:as\s+a|to\s+receive)\b",
            r"\bjackpot\b",
        ],
    ),
    (
        "Financial, crypto & payment bait",
        "medium",
        20,
        [
            r"\bgift\s*cards?\b",
            r"\bwire\s+transfer\b",
            r"\bwestern\s+union\b",
            r"\bbitcoin|\bcrypto\b|\busdt\b|\bethereum\b",
            r"\bguaranteed\s+(?:profit|return|income)\b",
            r"\bdouble\s+your\s+money\b",
            r"\bprocessing\s+fee\b",
            r"\badvance\s+fee\b",
            r"\brefund\s+(?:of|pending|available)\b",
            r"\bunpaid\s+(?:toll|invoice|tax|bill|balance)\b",
            r"\boverdue\b",
        ],
    ),
    (
        "Package delivery & fake courier scam",
        "medium",
        18,
        [
            r"\bpackage\s+(?:is\s+)?(?:on\s+hold|pending|undeliverable|delayed|waiting)\b",
            r"\bdelivery\s+(?:failed|attempt|suspended|fee|reschedule)\b",
            r"\bcustoms\s+(?:fee|duty|clearance)\b",
            r"\b(?:usps|ups|fedex|dhl|royal\s+mail|india\s+post)\b.{0,30}\b(?:parcel|package|delivery|link|address)\b",
            r"\bincorrect\s+(?:shipping\s+)?address\b",
        ],
    ),
    (
        "Fake job / easy money lure",
        "medium",
        20,
        [
            r"\bwork\s+from\s+home\b.{0,40}\b(?:daily|per\s+day|earn|\$?\d{3,})\b",
            r"\bearn\s+\$?\d{3,}\s*(?:daily|per\s+day|a\s+day|weekly)\b",
            r"\bpart[- ]time\s+job\b.{0,30}\b(?:like|review|telegram|whatsapp)\b",
            r"\bcontact\s+(?:us\s+)?on\s+(?:whatsapp|telegram)\b",
            r"\bno\s+experience\s+(?:needed|required)\b",
        ],
    ),
    (
        "Authority impersonation / fear tactic",
        "high",
        24,
        [
            r"\b(?:irs|tax\s+department|income\s+tax|customs|police|fbi|court|warrant|legal\s+action)\b",
            r"\barrest\s+warrant\b",
            r"\blawsuit\b",
            r"\bfraud\s+(?:alert|department|team)\b",
            r"\bunauthorized\s+(?:transaction|login|access|charge|purchase)\b",
            r"\bif\s+this\s+was\s+not\s+you\b",
        ],
    ),
    (
        "Off-platform / click pressure",
        "low",
        10,
        [
            r"\bclick\s+(?:here|the\s+link|below)\b",
            r"\btap\s+(?:here|the\s+link)\b",
            r"\breply\s+(?:yes|stop|urgent|now)\b",
            r"\bdo\s+not\s+(?:share\s+this\s+with\s+anyone\s+else|tell\s+anyone)\b",
        ],
    ),
]


def scan_message(text: str, *, sender: str = "") -> dict[str, Any]:
    """Analyze a text/SMS/email message for fake, spam, or phishing signals."""
    cleaned = text.strip()
    if not cleaned:
        raise ValueError("Please enter a message to scan.")
    if len(cleaned) > 10000:
        raise ValueError("Message exceeds maximum allowed length (10,000 characters).")

    findings: list[dict[str, Any]] = []
    score = 0
    matched_categories: list[str] = []

    # 1. Rule-based keyword/phrase analysis
    for category, severity, points, patterns in SIGNAL_RULES:
        hits: list[str] = []
        for pattern in patterns:
            m = re.search(pattern, cleaned, flags=re.IGNORECASE)
            if m:
                snippet = re.sub(r"\s+", " ", m.group(0)).strip()
                if snippet.lower() not in {h.lower() for h in hits}:
                    hits.append(snippet)
        if hits:
            bonus = min(10, max(0, len(hits) - 1) * 4)
            total_pts = points + bonus
            score += total_pts
            matched_categories.append(category)
            add_finding(
                findings,
                title=category,
                detail=f"Matched phrase(s): {', '.join(repr(h) for h in hits[:4])}.",
                severity=severity,
                points=total_pts,
            )

    # 2. Extract and cross-scan embedded URLs
    urls = extract_urls(cleaned)
    url_results: list[dict[str, Any]] = []
    if urls:
        max_url_score = 0
        for u in urls[:5]:
            try:
                res = scan_url(u, check_live=False)
                url_results.append(
                    {
                        "url": u,
                        "score": res["score"],
                        "risk_level": res["risk_level"],
                    }
                )
                max_url_score = max(max_url_score, res["score"])
            except ValueError:
                continue

        if max_url_score >= 40:
            pts = min(40, int(round(max_url_score * 0.55)))
            score += pts
            add_finding(
                findings,
                title="Suspicious link inside message",
                detail=f"Found {len(urls)} URL(s); highest URL risk score is {max_url_score}/100.",
                severity="high",
                points=pts,
            )
        elif max_url_score >= 20:
            pts = 12
            score += pts
            add_finding(
                findings,
                title="Embedded link requires caution",
                detail=f"Found {len(urls)} URL(s) in the message; verify the destination before clicking.",
                severity="low",
                points=pts,
            )
        else:
            add_finding(
                findings,
                title="Embedded link(s) detected",
                detail=f"Found {len(urls)} URL(s), none flagged high-risk individually.",
                severity="info",
                points=0,
            )

    # 3. Formatting & pressure cues (ALL CAPS, excessive exclamation/dollar symbols)
    letters = [ch for ch in cleaned if ch.isalpha()]
    if len(letters) >= 20:
        upper_ratio = sum(1 for ch in letters if ch.isupper()) / len(letters)
        if upper_ratio >= 0.55:
            score += 12
            add_finding(
                findings,
                title="Excessive ALL CAPS text",
                detail=f"{round(upper_ratio * 100)}% of letters are uppercase — often used to create panic.",
                severity="low",
                points=12,
            )

    excl_count = cleaned.count("!")
    if excl_count >= 3:
        score += 8
        add_finding(
            findings,
            title="Excessive exclamation marks",
            detail=f"Message contains {excl_count} exclamation marks, typical of spam lures.",
            severity="low",
            points=8,
        )

    money_mentions = re.findall(r"(?:\$|€|£|₹|USD|INR|GBP|EUR)\s?\d[\d,]*(?:\.\d{2})?", cleaned, re.IGNORECASE)
    if money_mentions and len(matched_categories) >= 1:
        score += 8
        add_finding(
            findings,
            title="Monetary amount combined with lure/urgency",
            detail=f"Mentions {', '.join(money_mentions[:3])} alongside suspicious wording.",
            severity="low",
            points=8,
        )

    # 4. Optional sender email check
    sender_clean = sender.strip()
    if sender_clean and re.fullmatch(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}", sender_clean):
        domain = sender_clean.split("@", 1)[1].lower()
        free_mail = {"gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "aol.com", "proton.me", "mail.com"}
        mentions_brand = bool(re.search(r"\b(?:bank|paypal|amazon|irs|apple|microsoft|netflix|fedex|ups|usps|dhl)\b", cleaned, re.I))
        if domain in free_mail and mentions_brand:
            score += 22
            add_finding(
                findings,
                title="Official-sounding message from free email provider",
                detail=f"Sender uses '{domain}' while referencing a major brand or institution.",
                severity="high",
                points=22,
            )

    if not findings:
        add_finding(
            findings,
            title="No scam patterns detected",
            detail="Message wording, links, and formatting appear clean under heuristic checks.",
            severity="info",
            points=0,
        )

    metadata: dict[str, Any] = {
        "character_count": len(cleaned),
        "word_count": len(cleaned.split()),
        "sender": sender_clean or "Not provided",
        "categories_triggered": matched_categories,
        "embedded_urls": url_results,
    }

    preview = cleaned if len(cleaned) <= 140 else cleaned[:137] + "..."
    return build_result(
        scan_type="message",
        target=preview,
        score=score,
        findings=findings,
        metadata=metadata,
    )
