"""Heuristic fake, phishing, and lookalike URL scanner."""

from __future__ import annotations

import ipaddress
import math
import re
import socket
import ssl
from collections import Counter
from typing import Any
from urllib.parse import urlparse

from common import add_finding, build_result

# High-abuse / commonly disposable TLDs (not always malicious, just elevated risk)
SUSPICIOUS_TLDS = {
    "xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "link", "vip", "loan",
    "win", "bid", "buzz", "icu", "zip", "mov", "work", "cam", "quest", "sbs",
    "cfd", "rest", "surf", "fit", "support", "party", "date", "review",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "shorturl.at", "rb.gy", "cutt.ly", "tiny.cc", "rebrand.ly", "soo.gd",
    "s2r.co", "clck.ru", "lnkd.in", "bit.do",
}

SUSPICIOUS_KEYWORDS = [
    "login", "signin", "sign-in", "verify", "verification", "update", "secure",
    "account", "password", "passwd", "bank", "banking", "wallet", "crypto",
    "bonus", "free", "gift", "prize", "claim", "winner", "urgent", "suspend",
    "suspended", "locked", "unlock", "confirm", "refund", "invoice", "billing",
    "payment", "otp", "kyc", "tax", "support", "helpdesk", "webscr", "ebayisapi",
]

IMPERSONATED_BRANDS = {
    "paypal": {"paypal.com", "paypal.me"},
    "google": {"google.com", "google.co.in", "google.co.uk", "youtube.com", "gmail.com"},
    "amazon": {"amazon.com", "amazon.in", "amazon.co.uk", "amazon.de", "amzn.to"},
    "apple": {"apple.com", "icloud.com"},
    "microsoft": {"microsoft.com", "live.com", "outlook.com", "office.com", "microsoftonline.com"},
    "netflix": {"netflix.com"},
    "meta": {"facebook.com", "instagram.com", "whatsapp.com", "meta.com"},
    "facebook": {"facebook.com", "fb.com"},
    "instagram": {"instagram.com"},
    "whatsapp": {"whatsapp.com", "wa.me"},
    "chase": {"chase.com"},
    "wellsfargo": {"wellsfargo.com"},
    "bankofamerica": {"bankofamerica.com"},
    "coinbase": {"coinbase.com"},
    "binance": {"binance.com"},
    "dhl": {"dhl.com"},
    "fedex": {"fedex.com"},
    "usps": {"usps.com"},
    "ups": {"ups.com"},
}

LEET_TRANS = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})

TRUSTED_DOMAINS = {d for domains in IMPERSONATED_BRANDS.values() for d in domains}


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _normalize_url(raw_url: str) -> str:
    url = raw_url.strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.\-]*://", url):
        url = "http://" + url
    return url


def _registrable_domain(hostname: str) -> str:
    parts = hostname.lower().strip(".").split(".")
    if len(parts) <= 2:
        return ".".join(parts)
    # Handle common two-part public suffixes like .co.uk, .co.in, .com.au
    two_part = {"co", "com", "org", "net", "gov", "ac", "edu"}
    if len(parts[-1]) == 2 and parts[-2] in two_part and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _is_subdomain_of(hostname: str, domain: str) -> bool:
    host = hostname.lower().strip(".")
    return host == domain or host.endswith("." + domain)


def _check_live_network(hostname: str, scheme: str, port: int | None) -> dict[str, Any]:
    """Perform a fast, optional DNS & TLS certificate check."""
    info: dict[str, Any] = {"dns_resolved": False, "ip_addresses": [], "ssl_valid": None, "ssl_issuer": None}
    try:
        old_timeout = socket.getdefaulttimeout()
        socket.setdefaulttimeout(2.5)
        try:
            addr_info = socket.getaddrinfo(hostname, port or (443 if scheme == "https" else 80))
            ips = sorted({item[4][0] for item in addr_info if item[4]})
            info["dns_resolved"] = bool(ips)
            info["ip_addresses"] = ips[:4]
        finally:
            socket.setdefaulttimeout(old_timeout)
    except OSError as exc:
        info["dns_error"] = str(exc)
        return info

    if scheme == "https":
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((hostname, port or 443), timeout=2.5) as sock:
                with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cert = ssock.getpeercert() or {}
                    issuer = dict(x[0] for x in cert.get("issuer", ()))
                    info["ssl_valid"] = True
                    info["ssl_issuer"] = issuer.get("organizationName") or issuer.get("commonName")
                    info["ssl_expires"] = cert.get("notAfter")
        except ssl.SSLCertVerificationError as exc:
            info["ssl_valid"] = False
            info["ssl_error"] = str(exc)
        except OSError as exc:
            info["ssl_error"] = str(exc)

    return info


def scan_url(raw_url: str, *, check_live: bool = False) -> dict[str, Any]:
    """Analyze a URL for phishing, spoofing, obfuscation, and malware indicators."""
    cleaned = raw_url.strip()
    if not cleaned:
        raise ValueError("Please provide a URL to scan.")
    if len(cleaned) > 2048:
        raise ValueError("URL exceeds maximum allowed length (2048 characters).")

    had_scheme = bool(re.match(r"^[a-zA-Z][a-zA-Z0-9+.\-]*://", cleaned))
    normalized = _normalize_url(cleaned)
    parsed = urlparse(normalized)
    scheme = (parsed.scheme or "").lower()
    hostname = (parsed.hostname or "").lower()
    path = parsed.path or ""
    query = parsed.query or ""

    if not hostname or (" " in hostname) or (".") not in hostname and not _is_ip(hostname):
        raise ValueError("That does not look like a valid URL or domain name.")

    findings: list[dict[str, Any]] = []
    score = 0
    reg_domain = _registrable_domain(hostname)

    # 1. Dangerous non-web schemes
    if scheme not in ("http", "https"):
        score += 35
        add_finding(
            findings,
            title="Unusual URL scheme",
            detail=f"Uses '{scheme}://' instead of standard HTTPS/HTTP.",
            severity="high",
            points=35,
        )

    # 2. Missing HTTPS
    if scheme == "http":
        if had_scheme:
            score += 18
            add_finding(
                findings,
                title="Unencrypted HTTP connection",
                detail="The URL explicitly uses HTTP rather than HTTPS, leaving traffic unencrypted.",
                severity="medium",
                points=18,
            )
        else:
            score += 6
            add_finding(
                findings,
                title="Protocol not specified",
                detail="No 'https://' scheme was provided; verify the site uses HTTPS before signing in.",
                severity="low",
                points=6,
            )

    # 3. Raw IP address host
    if _is_ip(hostname):
        score += 35
        add_finding(
            findings,
            title="IP address used instead of domain",
            detail=f"Legitimate sites rarely serve login pages directly from an IP address ({hostname}).",
            severity="high",
            points=35,
        )

    # 4. '@' credential trick in URL
    if "@" in cleaned.split("?")[0].split("#")[0]:
        score += 35
        add_finding(
            findings,
            title="Embedded '@' symbol in URL",
            detail="Everything before '@' can be used as fake user info to disguise the real destination host.",
            severity="high",
            points=35,
        )

    # 5. Punycode / IDN homograph check
    if "xn--" in hostname or any(ord(ch) > 127 for ch in hostname):
        score += 30
        add_finding(
            findings,
            title="Internationalized / Punycode domain",
            detail="Contains non-ASCII or 'xn--' characters that can be used in lookalike homograph attacks.",
            severity="high",
            points=30,
        )

    # 6. URL shortener
    if reg_domain in URL_SHORTENERS or hostname in URL_SHORTENERS:
        score += 22
        add_finding(
            findings,
            title="Shortened URL hides true destination",
            detail=f"'{reg_domain}' masks the final URL. Attackers frequently hide phishing links behind shorteners.",
            severity="medium",
            points=22,
        )

    # 7. Suspicious TLD
    tld = hostname.rsplit(".", 1)[-1] if "." in hostname and not _is_ip(hostname) else ""
    if tld in SUSPICIOUS_TLDS:
        score += 20
        add_finding(
            findings,
            title=f"High-risk top-level domain (.{tld})",
            detail=f"The '.{tld}' TLD is disproportionately abused for spam and throwaway phishing sites.",
            severity="medium",
            points=20,
        )

    # 8. Excessive subdomains
    labels = hostname.split(".") if not _is_ip(hostname) else []
    subdomain_count = max(0, len(labels) - (3 if reg_domain.count(".") == 2 else 2))
    if subdomain_count >= 3:
        score += 18
        add_finding(
            findings,
            title="Excessive subdomains",
            detail=f"Found {subdomain_count} subdomains in '{hostname}', often used to push the real domain out of view.",
            severity="medium",
            points=18,
        )
    elif subdomain_count == 2:
        score += 8
        add_finding(
            findings,
            title="Multiple subdomains",
            detail=f"Found {subdomain_count} subdomains in '{hostname}'. Double-check the root domain '{reg_domain}'.",
            severity="low",
            points=8,
        )

    # 9. Non-standard port
    if parsed.port and parsed.port not in (80, 443):
        score += 15
        add_finding(
            findings,
            title=f"Non-standard port ({parsed.port})",
            detail="Phishing kits and temporary servers commonly host pages on unusual ports.",
            severity="medium",
            points=15,
        )

    # 10. URL length & double slashes in path
    if len(cleaned) > 100:
        score += 12
        add_finding(
            findings,
            title="Unusually long URL",
            detail=f"Length is {len(cleaned)} characters. Long URLs are often used to obscure suspicious parameters.",
            severity="low",
            points=12,
        )
    if "//" in path:
        score += 10
        add_finding(
            findings,
            title="Double slash in URL path",
            detail="Unexpected '//' in the path can indicate an open redirect or obfuscated target.",
            severity="low",
            points=10,
        )

    # 11. Hyphen abuse & digit mixing in host
    host_body = hostname.replace("." + tld, "") if tld else hostname
    hyphen_count = host_body.count("-")
    if hyphen_count >= 3:
        score += 14
        add_finding(
            findings,
            title="Heavy hyphen usage in domain",
            detail=f"Contains {hyphen_count} hyphens in the hostname, a common trait of fake phishing domains.",
            severity="medium",
            points=14,
        )
    elif hyphen_count == 2:
        score += 6
        add_finding(
            findings,
            title="Multiple hyphens in domain",
            detail="Check whether the official site uses hyphens in its domain name.",
            severity="low",
            points=6,
        )

    # 12. Brand impersonation / typosquatting
    leet_host = hostname.translate(LEET_TRANS)
    matched_brand = None
    for brand, official_domains in IMPERSONATED_BRANDS.items():
        if any(_is_subdomain_of(hostname, d) for d in official_domains):
            continue
        if brand in hostname or (brand in leet_host and brand not in hostname):
            matched_brand = brand
            if brand not in hostname:
                score += 32
                add_finding(
                    findings,
                    title=f"Lookalike impersonation of '{brand}'",
                    detail=f"Hostname '{hostname}' uses character substitution to imitate '{brand}' outside its official domain.",
                    severity="high",
                    points=32,
                )
            else:
                score += 28
                add_finding(
                    findings,
                    title=f"Possible '{brand}' brand impersonation",
                    detail=f"Contains '{brand}' but the root domain is '{reg_domain}', not an official {brand.title()} domain.",
                    severity="high",
                    points=28,
                )
            break

    # 13. Suspicious phishing keywords in domain/path/query
    lower_combined = f"{hostname}{path}?{query}".lower()
    matched_keywords = sorted({kw for kw in SUSPICIOUS_KEYWORDS if kw in lower_combined})
    if matched_keywords and reg_domain not in TRUSTED_DOMAINS:
        kw_points = min(28, len(matched_keywords) * 7)
        score += kw_points
        sev = "high" if len(matched_keywords) >= 3 else "medium"
        add_finding(
            findings,
            title="Phishing-related keywords in URL",
            detail=f"Found terms: {', '.join(matched_keywords[:8])}.",
            severity=sev,
            points=kw_points,
        )

    # 14. Domain entropy (randomly generated DGA-like domains)
    sld = reg_domain.split(".")[0] if "." in reg_domain else reg_domain
    entropy = round(_shannon_entropy(sld), 2)
    if not _is_ip(hostname) and len(sld) >= 12 and entropy >= 3.6:
        score += 14
        add_finding(
            findings,
            title="High-randomness domain name",
            detail=f"Domain label '{sld}' has high character entropy ({entropy}), resembling auto-generated domains.",
            severity="medium",
            points=14,
        )

    # 15. Risky file downloads in path
    if re.search(r"\.(?:exe|scr|bat|cmd|vbs|ps1|apk|msi|zip|rar)(?:$|\?)", path.lower()):
        score += 25
        add_finding(
            findings,
            title="Direct executable or archive download",
            detail="The URL points directly to a potentially dangerous file extension.",
            severity="high",
            points=25,
        )

    # Informational note if known official domain
    if reg_domain in TRUSTED_DOMAINS and not matched_brand and score < 20:
        add_finding(
            findings,
            title="Recognized official domain",
            detail=f"Root domain '{reg_domain}' matches a widely known official service.",
            severity="info",
            points=0,
        )

    live_info: dict[str, Any] | None = None
    if check_live:
        live_info = _check_live_network(hostname, scheme, parsed.port)
        if not live_info["dns_resolved"]:
            score += 10
            add_finding(
                findings,
                title="Domain did not resolve in DNS",
                detail="The hostname could not be resolved right now (may be fake, expired, or offline).",
                severity="low",
                points=10,
            )
        elif live_info.get("ssl_valid") is False:
            score += 25
            add_finding(
                findings,
                title="Invalid SSL/TLS certificate",
                detail=f"Certificate verification failed: {live_info.get('ssl_error', 'unknown error')}",
                severity="high",
                points=25,
            )
        elif live_info.get("ssl_valid") is True:
            add_finding(
                findings,
                title="Valid SSL/TLS certificate",
                detail=f"Verified TLS certificate issued by {live_info.get('ssl_issuer') or 'unknown CA'}.",
                severity="info",
                points=0,
            )

    if not findings:
        add_finding(
            findings,
            title="No obvious red flags found",
            detail="URL structure, TLD, and keywords appear normal under offline heuristic checks.",
            severity="info",
            points=0,
        )

    metadata: dict[str, Any] = {
        "normalized_url": normalized,
        "scheme": scheme.upper(),
        "hostname": hostname,
        "root_domain": reg_domain,
        "tld": f".{tld}" if tld else "N/A",
        "path_length": len(path),
        "url_length": len(cleaned),
        "subdomain_count": subdomain_count,
        "domain_entropy": entropy,
    }
    if live_info is not None:
        metadata["live_check"] = live_info

    return build_result(
        scan_type="url",
        target=cleaned,
        score=score,
        findings=findings,
        metadata=metadata,
    )


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip("[]"))
        return True
    except ValueError:
        return False
