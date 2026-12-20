"""Data models shared across the Gmail Sentinel pipeline."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional


CATEGORIES = (
    "Very Important",
    "Finance",
    "Investments",
    "Job Applications",
    "Socials",
    "Ads/Promotions",
    "Suspicious/Spam",
    "General",
)


@dataclass(frozen=True)
class AttachmentInfo:
    filename: str
    mime_type: str = ""
    size_bytes: int = 0


@dataclass
class EmailMessage:
    message_id: str
    thread_id: str
    sender: str
    sender_email: str
    subject: str
    snippet: str
    body: str
    received_at: str  # ISO-8601 string
    headers: Dict[str, str] = field(default_factory=dict)
    attachments: List[AttachmentInfo] = field(default_factory=list)
    labels: List[str] = field(default_factory=list)
    is_unread: bool = True


@dataclass
class SecurityReport:
    risk_score: int  # 0 to 100
    risk_level: str  # LOW, MEDIUM, HIGH, CRITICAL
    spf_status: str  # pass, fail, softfail, unknown
    dkim_status: str  # pass, fail, unknown
    dmarc_status: str  # pass, fail, unknown
    suspicious_urls: List[str] = field(default_factory=list)
    risky_attachments: List[str] = field(default_factory=list)
    reasons: List[str] = field(default_factory=list)
    prompt_injection_detected: bool = False


@dataclass
class ClassificationResult:
    category: str
    priority: str  # CRITICAL, HIGH, MEDIUM, LOW
    confidence: float  # 0.0 to 1.0
    summary: str
    source: str  # "rules", "gemini", "ollama", "security_override"
    matched_rules: List[str] = field(default_factory=list)
    extracted_amount: Optional[str] = None
    due_date: Optional[str] = None
    job_company: Optional[str] = None
    job_stage: Optional[str] = None  # Applied, Assessment, Interview, Offer, Rejected


@dataclass
class AnalyzedEmail:
    email: EmailMessage
    security: SecurityReport
    classification: ClassificationResult
