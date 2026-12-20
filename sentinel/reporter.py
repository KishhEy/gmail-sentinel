"""Digest report generators (Markdown & HTML) for Gmail Sentinel."""

from __future__ import annotations

import html
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List

from .models import CATEGORIES, AnalyzedEmail

PRIORITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}

CATEGORY_BADGES = {
    "Suspicious/Spam": "#dc2626",
    "Very Important": "#ea580c",
    "Job Applications": "#2563eb",
    "Finance": "#059669",
    "Investments": "#0d9488",
    "Socials": "#7c3aed",
    "Ads/Promotions": "#6b7280",
    "General": "#475569",
}


def _group_by_category(items: List[AnalyzedEmail]) -> Dict[str, List[AnalyzedEmail]]:
    grouped: Dict[str, List[AnalyzedEmail]] = defaultdict(list)
    for item in items:
        grouped[item.classification.category].append(item)
    for cat in grouped:
        grouped[cat].sort(
            key=lambda x: (
                PRIORITY_ORDER.get(x.classification.priority, 99),
                -x.security.risk_score,
            )
        )
    return grouped


def generate_markdown_report(items: List[AnalyzedEmail]) -> str:
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    grouped = _group_by_category(items)
    flagged = [i for i in items if i.security.risk_score >= 50]
    jobs = [i for i in items if i.classification.category == "Job Applications"]
    finances = [i for i in items if i.classification.category in {"Finance", "Investments"} and i.classification.extracted_amount]

    lines: List[str] = [
        "# Gmail Sentinel — Daily Categorized Digest",
        f"_Generated at {generated_at}_",
        "",
        "## Overview",
        f"- **Total emails analyzed:** {len(items)}",
        f"- **Security threats flagged (risk ≥ 50):** {len(flagged)}",
        f"- **Job application updates:** {len(jobs)}",
        f"- **Finance/Investment items with amounts:** {len(finances)}",
        "",
        "| Category | Count |",
        "| :--- | ---: |",
    ]
    for cat in CATEGORIES:
        if grouped.get(cat):
            lines.append(f"| {cat} | {len(grouped[cat])} |")

    if flagged:
        lines.extend(["", "## Security Alerts"])
        for item in sorted(flagged, key=lambda x: -x.security.risk_score):
            sec = item.security
            lines.append(
                f"- **[{sec.risk_level} | {sec.risk_score}/100]** `{item.email.subject}` — "
                f"from `{item.email.sender_email}`"
            )
            for reason in sec.reasons:
                lines.append(f"  - {reason}")
            if sec.suspicious_urls:
                lines.append(f"  - Suspicious URLs: {', '.join(sec.suspicious_urls)}")
            if sec.risky_attachments:
                lines.append(f"  - Risky Attachments: {', '.join(sec.risky_attachments)}")

    if jobs:
        lines.extend(
            [
                "",
                "## Job Application Pipeline",
                "| Company | Stage | Subject |",
                "| :--- | :--- | :--- |",
            ]
        )
        for item in jobs:
            company = item.classification.job_company or item.email.sender
            stage = item.classification.job_stage or "Update"
            lines.append(f"| {company} | {stage} | {item.email.subject} |")

    if finances:
        lines.extend(
            [
                "",
                "## Finance & Investment Highlights",
                "| Category | Amount | Due Date | Subject |",
                "| :--- | :--- | :--- | :--- |",
            ]
        )
        for item in finances:
            lines.append(
                f"| {item.classification.category} | {item.classification.extracted_amount or '-'} | "
                f"{item.classification.due_date or '-'} | {item.email.subject} |"
            )

    lines.extend(["", "## Categorized Breakdown"])
    for cat in CATEGORIES:
        cat_items = grouped.get(cat)
        if not cat_items:
            continue
        lines.extend(["", f"### {cat} ({len(cat_items)})"])
        for item in cat_items:
            clf = item.classification
            sec = item.security
            lines.append(
                f"- **[{clf.priority}]** **{item.email.subject}** — *{item.email.sender}*  \n"
                f"  Summary: {clf.summary}  \n"
                f"  Security: `{sec.risk_level}` ({sec.risk_score}/100, SPF={sec.spf_status}, "
                f"DKIM={sec.dkim_status}, DMARC={sec.dmarc_status}) | "
                f"Confidence: `{int(clf.confidence * 100)}%` ({clf.source})"
            )

    return "\n".join(lines) + "\n"


def generate_html_report(items: List[AnalyzedEmail]) -> str:
    generated_at = html.escape(datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"))
    grouped = _group_by_category(items)
    flagged_count = sum(1 for i in items if i.security.risk_score >= 50)

    sections_html: List[str] = []
    for cat in CATEGORIES:
        cat_items = grouped.get(cat)
        if not cat_items:
            continue
        color = CATEGORY_BADGES.get(cat, "#475569")
        cards = []
        for item in cat_items:
            em = item.email
            clf = item.classification
            sec = item.security
            meta_bits = []
            if clf.extracted_amount:
                meta_bits.append(f"Amount: {html.escape(clf.extracted_amount)}")
            if clf.due_date:
                meta_bits.append(f"Due: {html.escape(clf.due_date)}")
            if clf.job_stage:
                meta_bits.append(f"Stage: {html.escape(clf.job_stage)}")
            meta_html = (
                f"<div class='meta'>{' · '.join(meta_bits)}</div>" if meta_bits else ""
            )
            reasons_html = ""
            if sec.risk_score >= 25:
                reasons_li = "".join(f"<li>{html.escape(r)}</li>" for r in sec.reasons)
                reasons_html = f"<ul class='reasons'>{reasons_li}</ul>"

            cards.append(
                f"""
                <div class="card">
                  <div class="card-top">
                    <span class="subject">{html.escape(em.subject)}</span>
                    <span class="pill priority-{html.escape(clf.priority.lower())}">{html.escape(clf.priority)}</span>
                  </div>
                  <div class="sender">{html.escape(em.sender)}</div>
                  <p class="summary">{html.escape(clf.summary)}</p>
                  {meta_html}
                  <div class="footer">
                    Risk: <strong>{html.escape(sec.risk_level)} ({sec.risk_score}/100)</strong> ·
                    SPF: {html.escape(sec.spf_status)} · DKIM: {html.escape(sec.dkim_status)} ·
                    DMARC: {html.escape(sec.dmarc_status)} · Confidence: {int(clf.confidence * 100)}%
                  </div>
                  {reasons_html}
                </div>
                """
            )

        sections_html.append(
            f"""
            <section>
              <h2><span class="dot" style="background:{color}"></span>{html.escape(cat)} ({len(cat_items)})</h2>
              {''.join(cards)}
            </section>
            """
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Gmail Sentinel Digest</title>
  <style>
    body {{ font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 24px; }}
    .wrap {{ max-width: 960px; margin: 0 auto; }}
    h1 {{ margin: 0 0 4px; font-size: 1.75rem; }}
    .sub {{ color: #94a3b8; margin-bottom: 20px; }}
    .stats {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 12px; margin-bottom: 24px; }}
    .stat {{ background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 14px; }}
    .stat-label {{ color: #94a3b8; font-size: 0.85rem; }}
    .stat-value {{ font-size: 1.6rem; font-weight: 700; margin-top: 4px; }}
    section {{ margin-bottom: 26px; }}
    h2 {{ display: flex; align-items: center; gap: 10px; font-size: 1.15rem; margin-bottom: 10px; }}
    .dot {{ width: 10px; height: 10px; border-radius: 999px; display: inline-block; }}
    .card {{ background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 14px; margin-bottom: 10px; }}
    .card-top {{ display: flex; justify-content: space-between; align-items: center; gap: 12px; }}
    .subject {{ font-weight: 600; font-size: 1rem; }}
    .sender {{ color: #94a3b8; font-size: 0.85rem; margin-top: 2px; }}
    .summary {{ margin: 8px 0; line-height: 1.45; }}
    .meta {{ color: #7dd3fc; font-size: 0.85rem; margin-bottom: 6px; }}
    .footer {{ color: #94a3b8; font-size: 0.8rem; border-top: 1px solid #334155; padding-top: 8px; margin-top: 8px; }}
    .reasons {{ margin: 8px 0 0; padding-left: 18px; color: #fca5a5; font-size: 0.85rem; }}
    .pill {{ font-size: 0.72rem; font-weight: 700; padding: 2px 8px; border-radius: 999px; }}
    .priority-critical {{ background: #991b1b; color: #fee2e2; }}
    .priority-high {{ background: #9a3412; color: #ffedd5; }}
    .priority-medium {{ background: #1e40af; color: #dbeafe; }}
    .priority-low {{ background: #334155; color: #cbd5e1; }}
  </style>
</head>
<body>
  <div class="wrap">
    <h1>Gmail Sentinel — Daily Categorized Digest</h1>
    <div class="sub">Generated at {generated_at}</div>
    <div class="stats">
      <div class="stat"><div class="stat-label">Emails Analyzed</div><div class="stat-value">{len(items)}</div></div>
      <div class="stat"><div class="stat-label">Security Threats</div><div class="stat-value" style="color:#f87171">{flagged_count}</div></div>
      <div class="stat"><div class="stat-label">Active Categories</div><div class="stat-value">{len(grouped)}</div></div>
    </div>
    {''.join(sections_html)}
  </div>
</body>
</html>
"""


def write_report(items: List[AnalyzedEmail], reports_dir: Path, fmt: str = "both") -> List[Path]:
    reports_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    written: List[Path] = []

    if fmt in {"md", "both"}:
        md_path = reports_dir / f"digest_{stamp}.md"
        md_path.write_text(generate_markdown_report(items), encoding="utf-8")
        written.append(md_path)

    if fmt in {"html", "both"}:
        html_path = reports_dir / f"digest_{stamp}.html"
        html_path.write_text(generate_html_report(items), encoding="utf-8")
        written.append(html_path)

    return written
