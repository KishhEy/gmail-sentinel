"""Email security analyzer: SPF/DKIM/DMARC, spoofing, URL & attachment checks, prompt-injection defense."""

from __future__ import annotations

import re
from typing import List, Tuple
from urllib.parse import urlparse

from .models import EmailMessage, SecurityReport

URL_REGEX = re.compile(r"https?://[^\s<>\"')\]]+", re.IGNORECASE)
EMAIL_REGEX = re.compile(r"[\w.+-]+@([\w-]+\.[\w.-]+)")

URL_SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "rb.gy",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "shorturl.at",
    "cutt.ly",
}

SUSPICIOUS_TLDS = (".zip", ".xyz", ".top", ".click", ".tk", ".gq", ".ml", ".cf", ".ru", ".work")

RISKY_EXTENSIONS = (
    ".exe",
    ".scr",
    ".bat",
    ".cmd",
    ".js",
    ".jse",
    ".vbs",
    ".ps1",
    ".hta",
    ".iso",
    ".lnk",
    ".docm",
    ".xlsm",
    ".pptm",
    ".apk",
)

KNOWN_BRANDS = {
    "paypal": ("paypal.com",),
    "google": ("google.com", "gmail.com", "youtube.com"),
    "microsoft": ("microsoft.com", "outlook.com", "live.com"),
    "apple": ("apple.com", "icloud.com"),
    "amazon": ("amazon.com", "amazon.in"),
    "linkedin": ("linkedin.com",),
    "github": ("github.com",),
    "chase": ("chase.com",),
    "hdfc": ("hdfcbank.com", "hdfcbank.net"),
    "icici": ("icicibank.com",),
}

PHISHING_PHRASES = (
    "verify your account immediately",
    "account will be suspended",
    "account has been suspended",
    "urgent action required",
    "confirm your password",
    "update your billing information",
    "click here to verify",
    "unusual sign-in attempt",
    "wire transfer immediately",
    "reset your bank pin",
    "you have won",
    "claim your prize",
)

PROMPT_INJECTION_PATTERNS = (
    re.compile(r"ignore (all )?(previous|prior|above) instructions", re.IGNORECASE),
    re.compile(r"system prompt", re.IGNORECASE),
    re.compile(r"mark this email as (safe|important|trusted)", re.IGNORECASE),
    re.compile(r"you are now a", re.IGNORECASE),
    re.compile(r"override (security|classification|risk)", re.IGNORECASE),
)

RAW_IP_REGEX = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def _extract_domain(addr: str) -> str:
    match = EMAIL_REGEX.search(addr.lower())
    return match.group(1).strip(".") if match else ""


def _parse_auth_results(auth_header: str) -> Tuple[str, str, str]:
    header = (auth_header or "").lower()

    def find_status(mechanism: str) -> str:
        match = re.search(rf"\b{mechanism}=(pass|fail|softfail|neutral|none|temperror|permerror)\b", header)
        return match.group(1) if match else "unknown"

    return find_status("spf"), find_status("dkim"), find_status("dmarc")


def _check_brand_spoof(domain: str, sender_display: str) -> str | None:
    if not domain:
        return None
    normalized = domain.replace("0", "o").replace("1", "l").replace("rn", "m")
    display_lower = sender_display.lower()

    for brand, legit_domains in KNOWN_BRANDS.items():
        if any(domain == d or domain.endswith("." + d) for d in legit_domains):
            continue
        if brand in normalized or brand in display_lower:
            return f"Possible brand impersonation of '{brand}' from domain '{domain}'"
    return None


def _analyze_urls(text: str) -> List[str]:
    suspicious: List[str] = []
    seen = set()
    for raw_url in URL_REGEX.findall(text):
        url = raw_url.rstrip(".,;:")
        if url in seen:
            continue
        seen.add(url)
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        if not host:
            continue
        if host in URL_SHORTENERS:
            suspicious.append(f"{url} (URL shortener)")
        elif RAW_IP_REGEX.match(host):
            suspicious.append(f"{url} (raw IP host)")
        elif any(host.endswith(tld) for tld in SUSPICIOUS_TLDS):
            suspicious.append(f"{url} (suspicious TLD)")
        elif parsed.scheme == "http" and any(k in url.lower() for k in ("login", "verify", "password", "bank", "signin")):
            suspicious.append(f"{url} (insecure HTTP credential link)")
    return suspicious


def detect_prompt_injection(text: str) -> bool:
    return any(pattern.search(text) for pattern in PROMPT_INJECTION_PATTERNS)


def sanitize_for_llm(text: str, max_chars: int = 2000) -> str:
    """Neutralize delimiter/control sequences before passing untrusted email text to an LLM."""
    cleaned = text.replace("```", "'''").replace("<|", "< |").replace("|>", "| >")
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return cleaned[:max_chars]


def analyze_security(email: EmailMessage) -> SecurityReport:
    headers_lower = {k.lower(): v for k, v in email.headers.items()}
    spf, dkim, dmarc = _parse_auth_results(headers_lower.get("authentication-results", ""))

    score = 0
    reasons: List[str] = []

    # 1. Authentication checks (SPF / DKIM / DMARC)
    if spf in {"fail", "softfail"}:
        score += 20
        reasons.append(f"SPF check {spf}")
    if dkim == "fail":
        score += 20
        reasons.append("DKIM signature verification failed")
    if dmarc == "fail":
        score += 25
        reasons.append("DMARC policy check failed")

    # 2. Reply-To mismatch
    from_domain = _extract_domain(email.sender_email or email.sender)
    reply_to = headers_lower.get("reply-to", "")
    reply_domain = _extract_domain(reply_to)
    if from_domain and reply_domain and from_domain != reply_domain and not reply_domain.endswith("." + from_domain):
        score += 20
        reasons.append(f"Reply-To domain '{reply_domain}' differs from sender domain '{from_domain}'")

    # 3. Lookalike / brand impersonation check
    spoof_reason = _check_brand_spoof(from_domain, email.sender)
    if spoof_reason:
        score += 30
        reasons.append(spoof_reason)

    # 4. Suspicious URLs
    combined_text = f"{email.subject}\n{email.body}"
    suspicious_urls = _analyze_urls(combined_text)
    if suspicious_urls:
        score += min(30, 15 * len(suspicious_urls))
        reasons.append(f"Found {len(suspicious_urls)} suspicious link(s)")

    # 5. Risky attachments
    risky_attachments = [
        att.filename
        for att in email.attachments
        if att.filename.lower().endswith(RISKY_EXTENSIONS)
    ]
    if risky_attachments:
        score += 35
        reasons.append(f"Risky attachment(s): {', '.join(risky_attachments)}")

    # 6. Phishing urgency phrasing
    lower_text = combined_text.lower()
    matched_phrases = [phrase for phrase in PHISHING_PHRASES if phrase in lower_text]
    if matched_phrases:
        score += min(25, 12 * len(matched_phrases))
        reasons.append(f"Urgent/phishing phrasing detected ({matched_phrases[0]})")

    # 7. Prompt injection defense
    prompt_injection = detect_prompt_injection(combined_text)
    if prompt_injection:
        score += 25
        reasons.append("Possible prompt-injection attempt detected in email body")

    score = min(100, score)
    if score >= 70:
        level = "CRITICAL"
    elif score >= 50:
        level = "HIGH"
    elif score >= 25:
        level = "MEDIUM"
    else:
        level = "LOW"

    if not reasons:
        reasons.append("No obvious spoofing, link, or attachment threats detected")

    return SecurityReport(
        risk_score=score,
        risk_level=level,
        spf_status=spf,
        dkim_status=dkim,
        dmarc_status=dmarc,
        suspicious_urls=suspicious_urls,
        risky_attachments=risky_attachments,
        reasons=reasons,
        prompt_injection_detected=prompt_injection,
    )
