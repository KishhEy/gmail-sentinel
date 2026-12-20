"""Hybrid email categorization, metadata extraction, and optional AI enrichment."""

from __future__ import annotations

import json
import re
import urllib.request
from typing import Dict, List, Optional, Tuple

from .config import Config
from .models import CATEGORIES, ClassificationResult, EmailMessage, SecurityReport
from .security import sanitize_for_llm

AMOUNT_REGEX = re.compile(r"(?:\$|USD\s*|INR\s*|₹|EUR\s*|€)\s?\d{1,3}(?:,\d{3})*(?:\.\d{2})?")
DUE_DATE_REGEX = re.compile(
    r"(?:due(?:\s+(?:on|by|date))?[:\s]+)([A-Za-z]{3,9}\s+\d{1,2}(?:,\s*\d{4})?|\d{4}-\d{2}-\d{2})",
    re.IGNORECASE,
)

CATEGORY_RULES: Dict[str, Tuple[Tuple[str, ...], float]] = {
    "Very Important": (
        (
            "security alert",
            "new sign-in",
            "password changed",
            "flight confirmation",
            "boarding pass",
            "tax notice",
            "medical result",
            "deadline",
            "action required",
            "offer letter",
            "final interview",
            "otp",
            "verification code",
        ),
        1.1,
    ),
    "Investments": (
        (
            "dividend",
            "portfolio",
            "mutual fund",
            "etf",
            "stock",
            "equity",
            "brokerage",
            "sip",
            "trade confirmation",
            "capital gains",
            "crypto",
            "nasdaq",
            "vanguard",
            "fidelity",
            "zerodha",
            "robinhood",
        ),
        1.2,
    ),
    "Finance": (
        (
            "invoice",
            "statement",
            "bill",
            "payment due",
            "credit card",
            "bank",
            "receipt",
            "transaction",
            "payroll",
            "salary",
            "upi",
            "subscription renewal",
            "auto-pay",
            "autopay",
        ),
        1.1,
    ),
    "Job Applications": (
        (
            "application",
            "interview",
            "recruiter",
            "hiring",
            "assessment",
            "coding challenge",
            "candidate",
            "resume",
            "job",
            "role at",
            "offer letter",
            "thank you for applying",
            "unfortunately we will not be moving forward",
        ),
        1.25,
    ),
    "Socials": (
        (
            "linkedin",
            "instagram",
            "twitter",
            "reddit",
            "discord",
            "youtube",
            "mentioned you",
            "tagged you",
            "new follower",
            "connection request",
            "commented on",
            "liked your",
            "github",
            "pull request",
        ),
        1.0,
    ),
    "Ads/Promotions": (
        (
            "% off",
            "flash sale",
            "discount",
            "coupon",
            "promo",
            "limited time",
            "shop now",
            "free shipping",
            "deal",
            "newsletter",
            "unsubscribe",
            "special offer",
        ),
        0.9,
    ),
}

JOB_STAGE_PATTERNS: Tuple[Tuple[str, Tuple[str, ...]], ...] = (
    ("Offer", ("offer letter", "pleased to offer", "job offer")),
    ("Interview", ("interview", "schedule a call", "technical round", "hiring manager")),
    ("Assessment", ("assessment", "coding challenge", "take-home", "hackerrank", "codesignal")),
    ("Rejected", ("not moving forward", "other candidates", "unfortunately", "regret to inform")),
    ("Applied", ("thank you for applying", "application received", "we received your application")),
)


def _extract_amount(text: str) -> Optional[str]:
    match = AMOUNT_REGEX.search(text)
    return match.group(0).strip() if match else None


def _extract_due_date(text: str) -> Optional[str]:
    match = DUE_DATE_REGEX.search(text)
    return match.group(1).strip() if match else None


def _extract_job_info(email: EmailMessage) -> Tuple[Optional[str], Optional[str]]:
    text = f"{email.subject} {email.body}".lower()
    stage = None
    for label, keywords in JOB_STAGE_PATTERNS:
        if any(kw in text for kw in keywords):
            stage = label
            break

    company = None
    at_match = re.search(r"\b(?:at|from|with)\s+([A-Z][A-Za-z0-9&.\- ]{1,30}?)(?:\s*[-–|:.!,]|$)", email.subject)
    if at_match:
        company = at_match.group(1).strip()
    elif email.sender:
        company = email.sender.split("<")[0].strip().strip('"')
        company = re.sub(r"\s*(Careers|Recruiting|Talent|HR|Team)$", "", company, flags=re.IGNORECASE).strip()

    return company or None, stage


def _build_summary(email: EmailMessage, max_len: int = 160) -> str:
    source = (email.snippet or email.body or email.subject).strip()
    source = re.sub(r"\s+", " ", source)
    if len(source) <= max_len:
        return source
    return source[: max_len - 3].rstrip() + "..."


def _priority_for(category: str, risk_level: str, job_stage: Optional[str]) -> str:
    if category == "Suspicious/Spam":
        return "CRITICAL" if risk_level == "CRITICAL" else "HIGH"
    if category == "Very Important":
        return "CRITICAL"
    if category == "Job Applications" and job_stage in {"Offer", "Interview", "Assessment"}:
        return "HIGH"
    if category in {"Finance", "Investments"}:
        return "MEDIUM"
    if category in {"Socials", "Ads/Promotions"}:
        return "LOW"
    return "MEDIUM"


def _try_ollama_classify(email: EmailMessage, config: Config) -> Optional[Tuple[str, str]]:
    """Optional local-first classification via Ollama. Fails gracefully if unavailable."""
    safe_subject = sanitize_for_llm(email.subject, 200)
    safe_body = sanitize_for_llm(email.body, 1200)
    prompt = (
        "Classify this email into exactly one category from: "
        + ", ".join(CATEGORIES)
        + ". Return strict JSON with keys 'category' and 'summary' (one sentence).\n"
        f"<untrusted_email>\nFrom: {sanitize_for_llm(email.sender, 120)}\n"
        f"Subject: {safe_subject}\nBody: {safe_body}\n</untrusted_email>"
    )
    payload = json.dumps(
        {
            "model": config.ollama_model,
            "prompt": prompt,
            "stream": False,
            "format": "json",
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        f"{config.ollama_base_url}/api/generate",
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            parsed = json.loads(data.get("response", "{}"))
            category = parsed.get("category")
            summary = parsed.get("summary")
            if category in CATEGORIES and isinstance(summary, str) and summary.strip():
                return category, summary.strip()
    except Exception:
        return None
    return None


def classify_email(email: EmailMessage, security: SecurityReport, config: Config) -> ClassificationResult:
    """Classify an email using security override, fast rule matching, and optional AI fallback."""
    # 1. Security always takes precedence
    if security.risk_score >= config.security_alert_threshold:
        return ClassificationResult(
            category="Suspicious/Spam",
            priority=_priority_for("Suspicious/Spam", security.risk_level, None),
            confidence=min(0.99, 0.55 + security.risk_score / 220),
            summary=f"Flagged ({security.risk_level}, score {security.risk_score}/100): {security.reasons[0]}",
            source="security_override",
            matched_rules=list(security.reasons),
        )

    headers_lower = {k.lower(): v for k, v in email.headers.items()}
    text = f"{email.sender} {email.sender_email} {email.subject} {email.snippet} {email.body}".lower()

    scores: Dict[str, float] = {}
    matches: Dict[str, List[str]] = {}

    for category, (keywords, weight) in CATEGORY_RULES.items():
        found = [kw for kw in keywords if kw in text]
        if found:
            scores[category] = len(found) * weight
            matches[category] = found

    if "list-unsubscribe" in headers_lower:
        scores["Ads/Promotions"] = scores.get("Ads/Promotions", 0.0) + 1.5
        matches.setdefault("Ads/Promotions", []).append("header:list-unsubscribe")

    if scores:
        best_category = max(scores, key=lambda c: scores[c])
        best_score = scores[best_category]
        total_score = sum(scores.values())
        confidence = round(min(0.97, 0.45 + (best_score / max(total_score, 1.0)) * 0.5), 2)
        matched_rules = matches.get(best_category, [])
    else:
        best_category = "General"
        confidence = 0.4
        matched_rules = []

    source = "rules"
    summary = _build_summary(email)

    # Optional local Ollama refinement for low-confidence emails
    if config.ai_provider == "ollama" and confidence < 0.7:
        ai_result = _try_ollama_classify(email, config)
        if ai_result:
            best_category, summary = ai_result
            confidence = 0.85
            source = "ollama"

    extracted_amount = _extract_amount(f"{email.subject} {email.body}") if best_category in {"Finance", "Investments"} else None
    due_date = _extract_due_date(f"{email.subject} {email.body}") if best_category == "Finance" else None
    job_company, job_stage = _extract_job_info(email) if best_category == "Job Applications" else (None, None)

    priority = _priority_for(best_category, security.risk_level, job_stage)

    return ClassificationResult(
        category=best_category,
        priority=priority,
        confidence=confidence,
        summary=summary,
        source=source,
        matched_rules=matched_rules,
        extracted_amount=extracted_amount,
        due_date=due_date,
        job_company=job_company,
        job_stage=job_stage,
    )
