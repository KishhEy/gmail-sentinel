"""SQLite persistence layer for deduplication, history, job tracking, and audit logs."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

from .models import AnalyzedEmail


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


class SentinelStorage:
    def __init__(self, db_path: Path | str) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.db_path))
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS processed_emails (
                message_id TEXT PRIMARY KEY,
                thread_id TEXT,
                sender TEXT,
                sender_email TEXT,
                subject TEXT,
                received_at TEXT,
                processed_at TEXT NOT NULL,
                category TEXT NOT NULL,
                priority TEXT NOT NULL,
                confidence REAL NOT NULL,
                summary TEXT NOT NULL,
                classifier_source TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                risk_level TEXT NOT NULL,
                spf_status TEXT,
                dkim_status TEXT,
                dmarc_status TEXT,
                security_reasons_json TEXT,
                extracted_amount TEXT,
                due_date TEXT,
                job_company TEXT,
                job_stage TEXT
            );

            CREATE TABLE IF NOT EXISTS job_applications (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                message_id TEXT UNIQUE NOT NULL,
                company TEXT NOT NULL,
                stage TEXT NOT NULL,
                subject TEXT NOT NULL,
                received_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                FOREIGN KEY (message_id) REFERENCES processed_emails(message_id)
            );

            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                action TEXT NOT NULL,
                message_id TEXT,
                details_json TEXT
            );
            """
        )
        self._conn.commit()

    def is_processed(self, message_id: str) -> bool:
        row = self._conn.execute(
            "SELECT 1 FROM processed_emails WHERE message_id = ?",
            (message_id,),
        ).fetchone()
        return row is not None

    def save_analyzed_email(self, item: AnalyzedEmail) -> None:
        now = _utc_now_iso()
        em = item.email
        sec = item.security
        clf = item.classification

        self._conn.execute(
            """
            INSERT OR REPLACE INTO processed_emails (
                message_id, thread_id, sender, sender_email, subject, received_at,
                processed_at, category, priority, confidence, summary, classifier_source,
                risk_score, risk_level, spf_status, dkim_status, dmarc_status,
                security_reasons_json, extracted_amount, due_date, job_company, job_stage
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                em.message_id,
                em.thread_id,
                em.sender,
                em.sender_email,
                em.subject,
                em.received_at,
                now,
                clf.category,
                clf.priority,
                clf.confidence,
                clf.summary,
                clf.source,
                sec.risk_score,
                sec.risk_level,
                sec.spf_status,
                sec.dkim_status,
                sec.dmarc_status,
                json.dumps(sec.reasons),
                clf.extracted_amount,
                clf.due_date,
                clf.job_company,
                clf.job_stage,
            ),
        )

        if clf.category == "Job Applications" and clf.job_stage:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO job_applications (
                    message_id, company, stage, subject, received_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    em.message_id,
                    clf.job_company or em.sender,
                    clf.job_stage,
                    em.subject,
                    em.received_at,
                    now,
                ),
            )

        self.log_action(
            action="EMAIL_ANALYZED",
            message_id=em.message_id,
            details={
                "category": clf.category,
                "priority": clf.priority,
                "risk_score": sec.risk_score,
                "risk_level": sec.risk_level,
                "source": clf.source,
            },
        )
        self._conn.commit()

    def log_action(self, action: str, message_id: str | None = None, details: Dict[str, Any] | None = None) -> None:
        self._conn.execute(
            """
            INSERT INTO audit_logs (timestamp, action, message_id, details_json)
            VALUES (?, ?, ?, ?)
            """,
            (_utc_now_iso(), action, message_id, json.dumps(details or {})),
        )
        self._conn.commit()

    def get_stats(self) -> Dict[str, Any]:
        total = self._conn.execute("SELECT COUNT(*) FROM processed_emails").fetchone()[0]
        by_category_rows = self._conn.execute(
            "SELECT category, COUNT(*) AS cnt FROM processed_emails GROUP BY category ORDER BY cnt DESC"
        ).fetchall()
        high_risk = self._conn.execute(
            "SELECT COUNT(*) FROM processed_emails WHERE risk_score >= 50"
        ).fetchone()[0]
        jobs_count = self._conn.execute("SELECT COUNT(*) FROM job_applications").fetchone()[0]
        return {
            "total_processed": total,
            "high_risk_flagged": high_risk,
            "job_applications_tracked": jobs_count,
            "by_category": {row["category"]: row["cnt"] for row in by_category_rows},
        }

    def get_job_applications(self) -> List[Dict[str, Any]]:
        rows = self._conn.execute(
            """
            SELECT company, stage, subject, received_at
            FROM job_applications
            ORDER BY received_at DESC
            """
        ).fetchall()
        return [dict(row) for row in rows]

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> "SentinelStorage":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()
