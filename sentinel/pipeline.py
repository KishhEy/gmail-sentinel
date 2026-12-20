"""End-to-end processing pipeline for Gmail Sentinel."""

from __future__ import annotations

from pathlib import Path
from typing import List, Tuple

from .classifier import classify_email
from .config import Config
from .demo_data import load_demo_emails
from .gmail_client import GmailClient
from .models import AnalyzedEmail, EmailMessage
from .reporter import write_report
from .security import analyze_security
from .storage import SentinelStorage


def run_pipeline(
    config: Config,
    mode: str | None = None,
    query: str = "is:unread",
    max_results: int = 25,
    report_format: str = "both",
    force_reprocess: bool = False,
) -> Tuple[List[AnalyzedEmail], List[Path]]:
    active_mode = (mode or config.mode).lower()
    gmail_client = None

    if active_mode == "demo":
        emails: List[EmailMessage] = load_demo_emails()[:max_results]
    elif active_mode == "live":
        gmail_client = GmailClient(
            credentials_file=config.credentials_file,
            token_file=config.token_file,
            enable_labeling=config.enable_labeling,
        )
        emails = gmail_client.fetch_messages(query=query, max_results=max_results)
    else:
        raise ValueError(f"Unsupported mode '{active_mode}'. Use 'demo' or 'live'.")

    analyzed: List[AnalyzedEmail] = []
    with SentinelStorage(config.db_path) as storage:
        for em in emails:
            if not force_reprocess and storage.is_processed(em.message_id):
                continue

            security = analyze_security(em)
            classification = classify_email(em, security, config)
            item = AnalyzedEmail(email=em, security=security, classification=classification)

            if gmail_client and config.enable_labeling:
                gmail_client.apply_label(em.message_id, classification.category)
                storage.log_action(
                    action="LABEL_APPLIED",
                    message_id=em.message_id,
                    details={"label": f"Sentinel/{classification.category}"},
                )

            storage.save_analyzed_email(item)
            analyzed.append(item)

    report_paths = write_report(analyzed, config.reports_dir, fmt=report_format) if analyzed else []
    return analyzed, report_paths
