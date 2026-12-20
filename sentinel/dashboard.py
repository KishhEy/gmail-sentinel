"""Zero-dependency local Insights web dashboard for Gmail Sentinel."""

from __future__ import annotations

import json
import re
import sqlite3
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List
from urllib.parse import urlparse

from .models import CATEGORIES

PRIORITY_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


def _single_point_summary(text: str, subject: str = "", max_len: int = 140) -> str:
    """Condense an email summary into a crisp single-line takeaway."""
    cleaned = re.sub(r"\s+", " ", (text or "").strip())
    if not cleaned:
        cleaned = (subject or "No summary available.").strip()
    # Keep first sentence if it's reasonably descriptive
    sentence_match = re.match(r"^(.{20,}?[.!?])(?:\s|$)", cleaned)
    if sentence_match:
        cleaned = sentence_match.group(1).strip()
    if len(cleaned) > max_len:
        cleaned = cleaned[: max_len - 3].rstrip(" ,;:-") + "..."
    return cleaned


def load_dashboard_data(db_path: Path | str) -> Dict[str, Any]:
    """Read analyzed emails, stats, jobs, and audit logs from SQLite for the web UI."""
    path = Path(db_path)
    if not path.is_file():
        return {
            "db_path": str(path),
            "db_exists": False,
            "stats": {
                "total_processed": 0,
                "important_count": 0,
                "high_risk_flagged": 0,
                "job_applications_tracked": 0,
                "finance_count": 0,
                "avg_risk_score": 0,
                "risk_buckets": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0},
                "auth_pass": {"spf": 0, "dkim": 0, "dmarc": 0, "total": 0},
                "by_category": {},
            },
            "emails": [],
            "jobs": [],
            "audit_logs": [],
        }

    conn = sqlite3.connect(str(path))
    conn.row_factory = sqlite3.Row
    try:
        email_rows = conn.execute(
            """
            SELECT message_id, thread_id, sender, sender_email, subject, received_at,
                   processed_at, category, priority, confidence, summary, classifier_source,
                   risk_score, risk_level, spf_status, dkim_status, dmarc_status,
                   security_reasons_json, extracted_amount, due_date, job_company, job_stage
            FROM processed_emails
            """
        ).fetchall()

        job_rows = conn.execute(
            """
            SELECT company, stage, subject, received_at, updated_at
            FROM job_applications
            ORDER BY received_at DESC
            """
        ).fetchall()

        audit_rows = conn.execute(
            """
            SELECT timestamp, action, message_id, details_json
            FROM audit_logs
            ORDER BY id DESC
            LIMIT 25
            """
        ).fetchall()
    finally:
        conn.close()

    emails: List[Dict[str, Any]] = []
    by_category: Dict[str, int] = {}
    risk_buckets = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    auth_pass = {"spf": 0, "dkim": 0, "dmarc": 0, "total": 0}
    risk_sum = 0
    important_count = 0
    high_risk_flagged = 0
    finance_count = 0

    for row in email_rows:
        item = dict(row)
        try:
            reasons = json.loads(item.get("security_reasons_json") or "[]")
            if not isinstance(reasons, list):
                reasons = []
        except json.JSONDecodeError:
            reasons = []

        risk_score = int(item.get("risk_score") or 0)
        risk_level = (item.get("risk_level") or "LOW").upper()
        category = item.get("category") or "General"
        priority = (item.get("priority") or "MEDIUM").upper()

        by_category[category] = by_category.get(category, 0) + 1
        risk_buckets[risk_level] = risk_buckets.get(risk_level, 0) + 1
        risk_sum += risk_score

        if risk_score >= 50:
            high_risk_flagged += 1
        if category == "Very Important" or priority in {"CRITICAL", "HIGH"}:
            important_count += 1
        if category in {"Finance", "Investments"}:
            finance_count += 1

        auth_pass["total"] += 1
        if (item.get("spf_status") or "").lower() == "pass":
            auth_pass["spf"] += 1
        if (item.get("dkim_status") or "").lower() == "pass":
            auth_pass["dkim"] += 1
        if (item.get("dmarc_status") or "").lower() == "pass":
            auth_pass["dmarc"] += 1

        emails.append(
            {
                "message_id": item.get("message_id", ""),
                "sender": item.get("sender") or item.get("sender_email") or "Unknown sender",
                "sender_email": item.get("sender_email") or "",
                "subject": item.get("subject") or "(No Subject)",
                "received_at": item.get("received_at") or "",
                "processed_at": item.get("processed_at") or "",
                "category": category,
                "priority": priority,
                "confidence": round(float(item.get("confidence") or 0.0), 2),
                "summary": item.get("summary") or "",
                "one_liner": _single_point_summary(item.get("summary") or "", item.get("subject") or ""),
                "classifier_source": item.get("classifier_source") or "rules",
                "risk_score": risk_score,
                "risk_level": risk_level,
                "spf_status": (item.get("spf_status") or "unknown").lower(),
                "dkim_status": (item.get("dkim_status") or "unknown").lower(),
                "dmarc_status": (item.get("dmarc_status") or "unknown").lower(),
                "security_reasons": reasons,
                "extracted_amount": item.get("extracted_amount"),
                "due_date": item.get("due_date"),
                "job_company": item.get("job_company"),
                "job_stage": item.get("job_stage"),
            }
        )

    emails.sort(
        key=lambda x: (
            PRIORITY_RANK.get(x["priority"], 99),
            -x["risk_score"],
            x["received_at"] or x["processed_at"],
        )
    )

    ordered_categories = {cat: by_category[cat] for cat in CATEGORIES if cat in by_category}
    for cat, count in by_category.items():
        if cat not in ordered_categories:
            ordered_categories[cat] = count

    jobs = [dict(r) for r in job_rows]
    audit_logs: List[Dict[str, Any]] = []
    for r in audit_rows:
        d = dict(r)
        try:
            d["details"] = json.loads(d.pop("details_json") or "{}")
        except json.JSONDecodeError:
            d["details"] = {}
        audit_logs.append(d)

    total = len(emails)
    return {
        "db_path": str(path),
        "db_exists": True,
        "stats": {
            "total_processed": total,
            "important_count": important_count,
            "high_risk_flagged": high_risk_flagged,
            "job_applications_tracked": len(jobs),
            "finance_count": finance_count,
            "avg_risk_score": round(risk_sum / total, 1) if total else 0,
            "risk_buckets": risk_buckets,
            "auth_pass": auth_pass,
            "by_category": ordered_categories,
        },
        "emails": emails,
        "jobs": jobs,
        "audit_logs": audit_logs,
    }


DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Gmail Sentinel — Insights Dashboard</title>
  <style>
    :root {
      --bg: #f6f8fc;
      --bg-soft: #f8fafc;
      --panel: #ffffff;
      --panel-hover: #f8fbff;
      --border: rgba(15, 23, 42, 0.08);
      --border-strong: rgba(15, 23, 42, 0.16);
      --text: #334155;
      --text-bright: #0f172a;
      --muted: #64748b;
      --accent: #0284c7;
      --accent-soft: rgba(2, 132, 199, 0.1);
      --danger: #dc2626;
      --warn: #d97706;
      --ok: #059669;
      --radius: 16px;
      --shadow: 0 1px 2px rgba(15, 23, 42, 0.04), 0 8px 24px rgba(15, 23, 42, 0.05);
      --shadow-hover: 0 4px 12px rgba(15, 23, 42, 0.06), 0 14px 32px rgba(2, 132, 199, 0.09);
    }

    * { box-sizing: border-box; }
    html, body { margin: 0; padding: 0; background: var(--bg); color: var(--text); font-family: Inter, system-ui, -apple-system, Segoe UI, Roboto, sans-serif; }
    body {
      min-height: 100vh;
      background:
        radial-gradient(900px 500px at 8% -8%, rgba(56, 189, 248, 0.18), transparent 60%),
        radial-gradient(800px 480px at 92% 0%, rgba(129, 140, 248, 0.16), transparent 58%),
        radial-gradient(700px 450px at 50% 100%, rgba(52, 211, 153, 0.09), transparent 60%),
        linear-gradient(180deg, #ffffff 0%, #f5f7fb 100%);
    }

    .app { max-width: 1280px; margin: 0 auto; padding: 24px 20px 64px; }

    /* Top Header */
    .topbar {
      display: flex; flex-wrap: wrap; gap: 16px;
      align-items: center; justify-content: space-between;
      margin-bottom: 24px;
    }
    .brand { display: flex; align-items: center; gap: 12px; }
    .logo {
      width: 42px; height: 42px; border-radius: 12px;
      display: grid; place-items: center;
      background: linear-gradient(135deg, #0ea5e9, #6366f1);
      box-shadow: 0 8px 24px rgba(14, 165, 233, 0.25);
      color: #fff; font-weight: 800; font-size: 1.05rem;
    }
    .brand h1 { margin: 0; font-size: 1.35rem; color: var(--text-bright); letter-spacing: -0.02em; }
    .brand p { margin: 2px 0 0; font-size: 0.84rem; color: var(--muted); }

    .top-actions { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
    .search-box {
      display: flex; align-items: center; gap: 8px;
      background: var(--panel); border: 1px solid var(--border-strong);
      border-radius: 11px; padding: 8px 12px; min-width: 240px;
      box-shadow: 0 1px 2px rgba(15, 23, 42, 0.04);
    }
    .search-box input {
      background: transparent; border: none; outline: none;
      color: var(--text-bright); width: 100%; font-size: 0.9rem;
    }
    .btn {
      background: var(--panel); color: var(--text-bright);
      border: 1px solid var(--border-strong); border-radius: 10px;
      padding: 9px 14px; font-size: 0.86rem; font-weight: 600;
      cursor: pointer; transition: all 0.15s ease;
    }
    .btn:hover { background: var(--panel-hover); border-color: var(--accent); }
    .btn-primary {
      background: linear-gradient(135deg, #0284c7, #4f46e5);
      border-color: transparent; color: #fff;
    }
    .btn-primary:hover { filter: brightness(1.1); }

    /* Nav Tabs */
    .tabs {
      display: flex; gap: 6px; flex-wrap: wrap;
      border-bottom: 1px solid var(--border);
      margin-bottom: 22px; padding-bottom: 8px;
    }
    .tab {
      background: transparent; color: var(--muted); border: none;
      padding: 8px 14px; border-radius: 9px; font-size: 0.9rem;
      font-weight: 600; cursor: pointer; transition: all 0.15s ease;
    }
    .tab:hover { color: var(--text-bright); background: rgba(148, 163, 184, 0.08); }
    .tab.active { color: var(--accent); background: var(--accent-soft); }

    /* KPI Strip */
    .kpis {
      display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
      gap: 14px; margin-bottom: 22px;
    }
    .kpi {
      background: var(--panel);
      border: 1px solid var(--border); border-radius: var(--radius);
      padding: 18px 20px;
      box-shadow: var(--shadow);
    }
    .kpi-label { font-size: 0.78rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.05em; font-weight: 600; }
    .kpi-value { font-size: 1.95rem; font-weight: 800; color: var(--text-bright); margin-top: 6px; letter-spacing: -0.02em; }
    .kpi-sub { font-size: 0.78rem; color: var(--muted); margin-top: 4px; }

    /* Insights Grid */
    .insights-grid {
      display: grid; grid-template-columns: 1.15fr 0.85fr; gap: 16px;
      margin-bottom: 22px;
    }
    @media (max-width: 900px) { .insights-grid { grid-template-columns: 1fr; } }

    .panel {
      background: var(--panel); border: 1px solid var(--border);
      border-radius: var(--radius); padding: 20px 22px;
      box-shadow: var(--shadow);
    }
    .panel-title {
      display: flex; align-items: center; justify-content: space-between;
      margin: 0 0 14px; font-size: 1rem; font-weight: 700; color: var(--text-bright);
    }
    .panel-sub { font-size: 0.78rem; color: var(--muted); font-weight: 500; }

    .donut-layout { display: flex; gap: 20px; align-items: center; flex-wrap: wrap; }
    .donut-wrap { position: relative; width: 170px; height: 170px; flex-shrink: 0; }
    .donut-center {
      position: absolute; inset: 0; display: grid; place-content: center; text-align: center;
      pointer-events: none;
    }
    .donut-center strong { font-size: 1.6rem; color: var(--text-bright); line-height: 1; }
    .donut-center span { font-size: 0.72rem; color: var(--muted); margin-top: 4px; }
    .legend { flex: 1; min-width: 190px; display: grid; gap: 8px; }
    .legend-row {
      display: flex; align-items: center; justify-content: space-between;
      font-size: 0.86rem; padding: 5px 8px; border-radius: 8px; cursor: pointer;
      transition: background 0.12s;
    }
    .legend-row:hover { background: rgba(15, 23, 42, 0.04); }
    .legend-left { display: flex; align-items: center; gap: 8px; }
    .dot { width: 10px; height: 10px; border-radius: 999px; flex-shrink: 0; }

    /* Bars */
    .bar-row { margin-bottom: 12px; }
    .bar-head { display: flex; justify-content: space-between; font-size: 0.82rem; margin-bottom: 5px; font-weight: 600; color: var(--text-bright); }
    .bar-track { height: 9px; border-radius: 999px; background: rgba(15, 23, 42, 0.07); overflow: hidden; }
    .bar-fill { height: 100%; border-radius: 999px; transition: width 0.35s ease; }

    .auth-pills { display: flex; gap: 8px; flex-wrap: wrap; margin-top: 14px; padding-top: 12px; border-top: 1px solid var(--border); }
    .auth-pill {
      font-size: 0.76rem; padding: 5px 10px; border-radius: 999px;
      background: rgba(5, 150, 105, 0.08); color: #047857;
      border: 1px solid rgba(5, 150, 105, 0.22); font-weight: 600;
    }

    /* Spotlight Tabbed Single-Line Briefing */
    .brief-tabs {
      display: flex; flex-wrap: wrap; gap: 6px;
      margin-bottom: 14px; padding-bottom: 10px;
      border-bottom: 1px solid var(--border);
    }
    .brief-tab {
      display: inline-flex; align-items: center; gap: 6px;
      background: #f8fafc; color: var(--muted);
      border: 1px solid var(--border); border-radius: 999px;
      padding: 6px 12px; font-size: 0.79rem; font-weight: 600;
      cursor: pointer; transition: all 0.14s ease;
    }
    .brief-tab:hover { color: var(--text-bright); border-color: var(--border-strong); background: #ffffff; }
    .brief-tab.active {
      background: var(--accent-soft); color: var(--accent);
      border-color: rgba(2, 132, 199, 0.45);
    }
    .brief-count {
      font-size: 0.7rem; font-weight: 700; padding: 1px 6px;
      border-radius: 999px; background: rgba(15, 23, 42, 0.06); color: var(--muted);
    }
    .brief-tab.active .brief-count { background: rgba(2, 132, 199, 0.16); color: var(--accent); }

    .brief-list { display: grid; gap: 6px; }
    .brief-row {
      display: grid;
      grid-template-columns: auto minmax(170px, 0.9fr) 1.4fr auto;
      gap: 12px; align-items: center;
      background: #fcfdff; border: 1px solid var(--border);
      border-radius: 11px; padding: 10px 14px; cursor: pointer;
      transition: background 0.12s ease, border-color 0.14s ease, box-shadow 0.14s ease;
    }
    .brief-row:hover {
      background: #ffffff; border-color: rgba(2, 132, 199, 0.4);
      box-shadow: 0 2px 10px rgba(2, 132, 199, 0.08);
    }
    .brief-subject {
      font-weight: 700; color: var(--text-bright); font-size: 0.86rem;
      white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
    }
    .brief-summary {
      font-size: 0.83rem; color: #475569;
      white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
    }
    .brief-summary::before { content: "• "; color: var(--accent); font-weight: 800; }
    .brief-risk { display: flex; align-items: center; justify-content: flex-end; gap: 6px; white-space: nowrap; }
    .status-circle {
      display: inline-block; width: 11px; height: 11px; border-radius: 999px;
      flex-shrink: 0;
    }
    .gmail-link {
      display: inline-flex; align-items: center; gap: 5px;
      font-size: 0.75rem; font-weight: 600;
      color: var(--accent); background: var(--accent-soft);
      border: 1px solid rgba(2, 132, 199, 0.28);
      border-radius: 999px; padding: 5px 10px;
      text-decoration: none; white-space: nowrap;
      transition: all 0.14s ease;
    }
    .gmail-link:hover {
      background: var(--accent); color: #ffffff;
      border-color: var(--accent);
    }
    .demo-tag {
      font-size: 0.72rem; font-weight: 600; color: var(--muted);
      background: #f1f5f9; border: 1px solid var(--border);
      border-radius: 999px; padding: 4px 9px; white-space: nowrap;
    }
    .cat-label {
      display: inline-flex; align-items: center; gap: 6px;
      font-size: 0.76rem; font-weight: 600; color: var(--muted);
      white-space: nowrap;
    }
    @media (max-width: 820px) {
      .brief-row { grid-template-columns: 1fr auto; gap: 4px 10px; }
      .brief-row > .brief-summary { grid-column: 1 / -1; }
    }

    /* Filter Chips */
    .filters {
      display: flex; flex-wrap: wrap; gap: 8px; align-items: center;
      margin-bottom: 14px;
    }
    .chip {
      background: var(--panel); color: var(--muted); border: 1px solid var(--border-strong);
      border-radius: 999px; padding: 6px 13px; font-size: 0.8rem; font-weight: 600;
      cursor: pointer; transition: all 0.15s ease;
    }
    .chip:hover { color: var(--text-bright); border-color: var(--accent); }
    .chip.active { background: var(--accent-soft); color: var(--accent); border-color: rgba(2, 132, 199, 0.45); }

    /* Email List Cards */
    .email-list { display: grid; gap: 10px; }
    .email-card {
      display: grid; grid-template-columns: 1fr auto; gap: 14px; align-items: center;
      background: var(--panel); border: 1px solid var(--border); border-radius: 14px;
      padding: 15px 18px; cursor: pointer; transition: all 0.15s ease;
      box-shadow: 0 1px 2px rgba(15, 23, 42, 0.03);
    }
    .email-card:hover { background: var(--panel-hover); border-color: rgba(2, 132, 199, 0.35); box-shadow: var(--shadow-hover); }
    .email-badges { display: flex; gap: 6px; flex-wrap: wrap; align-items: center; margin-bottom: 6px; }
    .badge {
      font-size: 0.7rem; font-weight: 700; padding: 3px 9px; border-radius: 999px;
      letter-spacing: 0.02em; white-space: nowrap;
    }
    .p-critical { background: #fef2f2; color: #b91c1c; border: 1px solid #fecaca; }
    .p-high { background: #fff7ed; color: #c2410c; border: 1px solid #fed7aa; }
    .p-medium { background: #eff6ff; color: #1d4ed8; border: 1px solid #bfdbfe; }
    .p-low { background: #f1f5f9; color: #475569; border: 1px solid #e2e8f0; }

    .email-subject { font-size: 0.98rem; font-weight: 700; color: var(--text-bright); margin: 0 0 3px; }
    .email-sender { font-size: 0.8rem; color: var(--muted); margin-bottom: 6px; }
    .email-point {
      font-size: 0.87rem; color: #1e293b; margin: 0; padding-left: 13px; position: relative; line-height: 1.45;
    }
    .email-point::before { content: "•"; position: absolute; left: 0; color: var(--accent); font-weight: 800; }
    .risk-box { text-align: right; min-width: 82px; }
    .risk-num { font-size: 1.2rem; font-weight: 800; }
    .risk-lbl { font-size: 0.7rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.05em; font-weight: 600; }

    /* Tables */
    table { width: 100%; border-collapse: collapse; font-size: 0.88rem; }
    th, td { text-align: left; padding: 11px 12px; border-bottom: 1px solid var(--border); }
    th { color: var(--muted); font-size: 0.76rem; text-transform: uppercase; letter-spacing: 0.05em; }
    tr:hover td { background: rgba(15, 23, 42, 0.025); }

    /* Drawer Modal */
    .drawer-backdrop {
      position: fixed; inset: 0; background: rgba(15, 23, 42, 0.3); backdrop-filter: blur(4px);
      display: none; justify-content: flex-end; z-index: 50;
    }
    .drawer-backdrop.open { display: flex; }
    .drawer {
      width: min(480px, 100%); height: 100%; background: #ffffff;
      border-left: 1px solid var(--border-strong); padding: 24px; overflow-y: auto;
      box-shadow: -16px 0 40px rgba(15, 23, 42, 0.14);
    }
    .drawer-head { display: flex; justify-content: space-between; align-items: start; gap: 12px; margin-bottom: 16px; }
    .drawer h2 { margin: 0; font-size: 1.15rem; color: var(--text-bright); }
    .close-btn { background: #f8fafc; border: 1px solid var(--border-strong); color: var(--text-bright); border-radius: 8px; padding: 6px 10px; cursor: pointer; }
    .kv { display: grid; grid-template-columns: 120px 1fr; gap: 8px; font-size: 0.85rem; margin-bottom: 8px; }
    .kv span:first-child { color: var(--muted); }
    .section-box {
      background: #f8fafc; border: 1px solid var(--border); border-radius: 12px;
      padding: 14px; margin-top: 14px;
    }
    .section-box h3 { margin: 0 0 8px; font-size: 0.78rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.05em; }
    .reasons-list { margin: 0; padding-left: 18px; font-size: 0.85rem; line-height: 1.5; color: #b91c1c; }

    .empty { text-align: center; padding: 48px 20px; color: var(--muted); }
    .hidden { display: none !important; }
    .status-dot { display: inline-block; width: 8px; height: 8px; border-radius: 999px; background: var(--ok); margin-right: 6px; box-shadow: 0 0 8px var(--ok); }
  </style>
</head>
<body>
  <div class="app">
    <header class="topbar">
      <div class="brand">
        <div class="logo">GS</div>
        <div>
          <h1>Gmail Sentinel Insights</h1>
          <p><span class="status-dot"></span><span id="dbStatus">Loading local inbox database...</span></p>
        </div>
      </div>
      <div class="top-actions">
        <div class="search-box">
          <span style="color:var(--muted)">⌕</span>
          <input id="searchInput" type="search" placeholder="Search subject, sender, summary..." />
        </div>
        <button class="btn" id="refreshBtn">↻ Refresh</button>
      </div>
    </header>

    <nav class="tabs" id="navTabs">
      <button class="tab active" data-tab="overview">Briefing</button>
      <button class="tab" data-tab="emails">All Emails</button>
      <button class="tab" data-tab="jobs">Job Pipeline</button>
    </nav>

    <section class="kpis" id="kpiStrip"></section>

    <!-- OVERVIEW TAB -->
    <div id="tab-overview">
      <div class="insights-grid">
        <div class="panel">
          <h2 class="panel-title">Inbox by Category <span class="panel-sub">Click a category to filter</span></h2>
          <div class="donut-layout">
            <div class="donut-wrap">
              <svg id="donutSvg" viewBox="0 0 180 180" width="170" height="170"></svg>
              <div class="donut-center">
                <strong id="donutTotal">0</strong>
                <span>emails</span>
              </div>
            </div>
            <div class="legend" id="categoryLegend"></div>
          </div>
        </div>
        <div class="panel">
          <h2 class="panel-title">Security Posture <span class="panel-sub" id="avgRiskText">Avg risk: 0/100</span></h2>
          <div id="riskBars"></div>
          <div class="auth-pills" id="authPills"></div>
        </div>
      </div>

      <div class="panel">
        <h2 class="panel-title">Mail Briefing <span class="panel-sub">Quick single-line summaries by category</span></h2>
        <div class="brief-tabs" id="briefTabs"></div>
        <div class="brief-list" id="spotlightGrid"></div>
      </div>
    </div>

    <!-- ALL EMAILS TAB -->
    <div id="tab-emails" class="hidden">
      <div class="filters" id="categoryChips"></div>
      <div class="email-list" id="emailList"></div>
    </div>

    <!-- JOBS TAB -->
    <div id="tab-jobs" class="hidden">
      <div class="panel">
        <h2 class="panel-title">Job Application Pipeline <span class="panel-sub">Auto-extracted companies & stages</span></h2>
        <div style="overflow-x:auto">
          <table>
            <thead><tr><th>Company</th><th>Stage</th><th>Subject</th><th>Received</th></tr></thead>
            <tbody id="jobsBody"></tbody>
          </table>
        </div>
      </div>
    </div>
  </div>

  <!-- Detail Drawer -->
  <div class="drawer-backdrop" id="drawerBackdrop">
    <aside class="drawer" id="drawerContent"></aside>
  </div>

  <script>
    const CAT_COLORS = {
      "Very Important": "#ea580c",
      "Important": "#ea580c",
      "Finance": "#059669",
      "Investments": "#0d9488",
      "Job Applications": "#2563eb",
      "Socials": "#7c3aed",
      "Ads/Promotions": "#64748b",
      "Suspicious/Spam": "#dc2626",
      "General": "#475569"
    };

    const CAT_LABELS = {
      "Very Important": "Important"
    };

    function displayCat(cat) {
      return CAT_LABELS[cat] || cat;
    }

    const RISK_COLORS = {
      "CRITICAL": "#dc2626",
      "HIGH": "#ea580c",
      "MEDIUM": "#d97706",
      "LOW": "#059669"
    };

    let state = { data: null, activeTab: "overview", category: "All", briefTab: "Priority", query: "" };

    function esc(str) {
      return String(str ?? "").replace(/[&<>"']/g, s => ({
        "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
      }[s]));
    }

    function gmailButton(e) {
      const id = String(e.message_id || "");
      if (!id || id.startsWith("demo-")) {
        return `<span class="demo-tag">Demo</span>`;
      }
      const url = `https://mail.google.com/mail/u/0/#all/${encodeURIComponent(id)}`;
      return `<a class="gmail-link" href="${url}" target="_blank" rel="noopener noreferrer" onclick="event.stopPropagation()">Open in Gmail ↗</a>`;
    }

    function catBadge(cat) {
      const c = CAT_COLORS[cat] || "#64748b";
      return `<span class="cat-label"><span class="status-circle" style="width:8px;height:8px;background:${c}"></span>${esc(displayCat(cat))}</span>`;
    }

    function prioBadge(p) {
      return `<span class="badge p-${esc((p || "medium").toLowerCase())}">${esc(p)}</span>`;
    }

    function riskColor(score) {
      if (score >= 70) return "#dc2626";
      if (score >= 50) return "#ea580c";
      if (score >= 25) return "#d97706";
      return "#059669";
    }

    function formatDate(raw) {
      if (!raw) return "—";
      const d = new Date(raw);
      if (isNaN(d.getTime())) return String(raw).slice(0, 22);
      return d.toLocaleDateString(undefined, { month: "short", day: "numeric", year: "numeric" });
    }

    function filteredEmails(list) {
      const q = state.query.trim().toLowerCase();
      return list.filter(e => {
        if (state.category !== "All" && e.category !== state.category) return false;
        if (!q) return true;
        return [e.subject, e.sender, e.sender_email, e.category, e.one_liner, e.summary]
          .some(v => (v || "").toLowerCase().includes(q));
      });
    }

    function renderKpis(stats) {
      const el = document.getElementById("kpiStrip");
      const cards = [
        { label: "Total Analyzed", value: stats.total_processed, sub: "Deduplicated in SQLite" },
        { label: "Important Mail", value: stats.important_count, sub: "High & critical priority" },
        { label: "Security Alerts", value: stats.high_risk_flagged, sub: "Risk score ≥ 50", color: stats.high_risk_flagged ? "var(--danger)" : "var(--ok)" },
        { label: "Job Applications", value: stats.job_applications_tracked, sub: "Tracked pipeline updates", color: "#2563eb" },
        { label: "Finance & Invest", value: stats.finance_count, sub: "Statements & dividends", color: "#059669" }
      ];
      el.innerHTML = cards.map(c => `
        <div class="kpi">
          <div class="kpi-label">${esc(c.label)}</div>
          <div class="kpi-value" style="${c.color ? `color:${c.color}` : ""}">${c.value}</div>
          <div class="kpi-sub">${esc(c.sub)}</div>
        </div>
      `).join("");
    }

    function renderDonut(byCategory, total) {
      const svg = document.getElementById("donutSvg");
      document.getElementById("donutTotal").textContent = total;
      const legend = document.getElementById("categoryLegend");
      const entries = Object.entries(byCategory);
      if (!entries.length || !total) {
        svg.innerHTML = `<circle cx="90" cy="90" r="64" fill="none" stroke="rgba(15,23,42,0.08)" stroke-width="24"/>`;
        legend.innerHTML = `<div class="empty" style="padding:12px">No emails yet. Run <code>python main.py --mode demo</code> first.</div>`;
        return;
      }

      const r = 64;
      const circ = 2 * Math.PI * r;
      let offset = 0;
      const circles = entries.map(([cat, count]) => {
        const frac = count / total;
        const len = frac * circ;
        const color = CAT_COLORS[cat] || "#64748b";
        const seg = `<circle cx="90" cy="90" r="${r}" fill="none" stroke="${color}" stroke-width="24"
          stroke-dasharray="${len.toFixed(2)} ${circ.toFixed(2)}" stroke-dashoffset="${(-offset).toFixed(2)}"
          transform="rotate(-90 90 90)" style="cursor:pointer" data-cat="${esc(cat)}"/>`;
        offset += len;
        return seg;
      }).join("");
      svg.innerHTML = `<circle cx="90" cy="90" r="${r}" fill="none" stroke="rgba(15,23,42,0.06)" stroke-width="24"/>${circles}`;

      legend.innerHTML = entries.map(([cat, count]) => {
        const pct = Math.round((count / total) * 100);
        const color = CAT_COLORS[cat] || "#64748b";
        return `
          <div class="legend-row" data-cat="${esc(cat)}">
            <div class="legend-left"><span class="dot" style="background:${color}"></span><span>${esc(displayCat(cat))}</span></div>
            <span style="color:var(--muted)"><strong>${count}</strong> · ${pct}%</span>
          </div>
        `;
      }).join("");

      svg.querySelectorAll("[data-cat]").forEach(n => n.addEventListener("click", () => jumpToCategory(n.dataset.cat)));
      legend.querySelectorAll("[data-cat]").forEach(n => n.addEventListener("click", () => jumpToCategory(n.dataset.cat)));
    }

    function renderSecurityPanel(stats) {
      document.getElementById("avgRiskText").textContent = `Avg risk: ${stats.avg_risk_score}/100`;
      const total = stats.total_processed || 1;
      document.getElementById("riskBars").innerHTML = ["CRITICAL", "HIGH", "MEDIUM", "LOW"].map(lvl => {
        const cnt = stats.risk_buckets[lvl] || 0;
        const pct = Math.round((cnt / total) * 100);
        return `
          <div class="bar-row">
            <div class="bar-head"><span>${lvl}</span><span style="color:var(--muted)">${cnt} (${pct}%)</span></div>
            <div class="bar-track"><div class="bar-fill" style="width:${pct}%;background:${RISK_COLORS[lvl]}"></div></div>
          </div>
        `;
      }).join("");

      const ap = stats.auth_pass;
      const tot = ap.total || 1;
      document.getElementById("authPills").innerHTML = `
        <span class="auth-pill">SPF Pass: ${Math.round(ap.spf / tot * 100)}%</span>
        <span class="auth-pill">DKIM Pass: ${Math.round(ap.dkim / tot * 100)}%</span>
        <span class="auth-pill">DMARC Pass: ${Math.round(ap.dmarc / tot * 100)}%</span>
      `;
    }

    function renderSpotlight(emails) {
      const tabDefs = [
        { key: "Priority", filter: e => e.category === "Very Important" || e.priority === "CRITICAL" || e.priority === "HIGH" || e.risk_score >= 50 },
        { key: "Important", filter: e => e.category === "Very Important" },
        { key: "Jobs", filter: e => e.category === "Job Applications" },
        { key: "Finance", filter: e => e.category === "Finance" },
        { key: "Investments", filter: e => e.category === "Investments" },
        { key: "Security", filter: e => e.category === "Suspicious/Spam" || e.risk_score >= 50 },
        { key: "Socials", filter: e => e.category === "Socials" },
        { key: "General", filter: e => e.category === "General" }
      ];

      const tabsWrap = document.getElementById("briefTabs");
      tabsWrap.innerHTML = tabDefs.map(t => {
        const count = emails.filter(t.filter).length;
        const active = state.briefTab === t.key ? "active" : "";
        return `<button class="brief-tab ${active}" data-brief="${esc(t.key)}">${esc(t.key)} <span class="brief-count">${count}</span></button>`;
      }).join("");
      tabsWrap.querySelectorAll(".brief-tab").forEach(btn => {
        btn.addEventListener("click", () => {
          state.briefTab = btn.dataset.brief;
          renderSpotlight(state.data.emails);
        });
      });

      const currentDef = tabDefs.find(t => t.key === state.briefTab) || tabDefs[0];
      const rows = emails.filter(currentDef.filter).slice(0, 15);
      const grid = document.getElementById("spotlightGrid");
      if (!rows.length) {
        grid.innerHTML = `<div class="empty" style="padding:24px">No emails in <strong>${esc(currentDef.key)}</strong>.</div>`;
        return;
      }
      grid.innerHTML = rows.map(e => `
        <div class="brief-row" data-id="${esc(e.message_id)}" title="${esc(e.sender)} — click for details">
          <div>${catBadge(e.category)}</div>
          <div class="brief-subject">${esc(e.subject)}</div>
          <div class="brief-summary">${esc(e.one_liner)}</div>
          <div class="brief-risk">${gmailButton(e)}</div>
        </div>
      `).join("");
      grid.querySelectorAll(".brief-row").forEach(el => el.addEventListener("click", () => openDrawer(el.dataset.id)));
    }

    function renderCategoryChips(byCategory) {
      const cats = ["All", ...Object.keys(byCategory)];
      const wrap = document.getElementById("categoryChips");
      wrap.innerHTML = cats.map(c => {
        const count = c === "All" ? state.data.stats.total_processed : (byCategory[c] || 0);
        return `<button class="chip ${state.category === c ? "active" : ""}" data-cat="${esc(c)}">${esc(displayCat(c))} (${count})</button>`;
      }).join("");
      wrap.querySelectorAll(".chip").forEach(btn => btn.addEventListener("click", () => {
        state.category = btn.dataset.cat;
        renderAll();
      }));
    }

    function renderEmailCards(containerId, emails) {
      const wrap = document.getElementById(containerId);
      if (!emails.length) {
        wrap.innerHTML = `<div class="empty">No matching emails found.</div>`;
        return;
      }
      wrap.innerHTML = emails.map(e => {
        const extras = [
          e.extracted_amount ? `Amount: ${esc(e.extracted_amount)}` : "",
          e.due_date ? `Due: ${esc(e.due_date)}` : "",
          e.job_stage ? `Stage: ${esc(e.job_stage)}` : ""
        ].filter(Boolean).map(t => `<span class="badge p-low">${t}</span>`).join("");

        return `
          <article class="email-card" data-id="${esc(e.message_id)}">
            <div>
              <div class="email-badges">${catBadge(e.category)}${extras}</div>
              <h3 class="email-subject">${esc(e.subject)}</h3>
              <div class="email-sender">${esc(e.sender)} · ${formatDate(e.received_at)}</div>
              <p class="email-point">${esc(e.one_liner)}</p>
            </div>
            <div class="risk-box" style="display:flex;align-items:center;justify-content:flex-end">
              ${gmailButton(e)}
            </div>
          </article>
        `;
      }).join("");
      wrap.querySelectorAll(".email-card").forEach(el => el.addEventListener("click", () => openDrawer(el.dataset.id)));
    }

    function renderJobs(jobs) {
      const body = document.getElementById("jobsBody");
      if (!jobs.length) {
        body.innerHTML = `<tr><td colspan="4" class="empty">No job applications tracked yet.</td></tr>`;
        return;
      }
      body.innerHTML = jobs.map(j => `
        <tr>
          <td><strong>${esc(j.company)}</strong></td>
          <td><span class="badge p-high">${esc(j.stage)}</span></td>
          <td>${esc(j.subject)}</td>
          <td style="color:var(--muted)">${formatDate(j.received_at)}</td>
        </tr>
      `).join("");
    }

    function openDrawer(messageId) {
      const e = state.data.emails.find(x => x.message_id === messageId);
      if (!e) return;
      const reasonsHtml = (e.security_reasons || []).map(r => `<li>${esc(r)}</li>`).join("") || "<li>No threats detected.</li>";
      document.getElementById("drawerContent").innerHTML = `
        <div class="drawer-head">
          <div>
            <div class="email-badges">${catBadge(e.category)} ${gmailButton(e)}</div>
            <h2>${esc(e.subject)}</h2>
          </div>
          <button class="close-btn" id="closeDrawerBtn">✕</button>
        </div>

        <div class="section-box">
          <h3>Single-Point Summary</h3>
          <p class="email-point" style="color:var(--text-bright)">${esc(e.one_liner)}</p>
        </div>

        <div class="section-box">
          <h3>Details</h3>
          <div class="kv"><span>Sender</span><span>${esc(e.sender)}</span></div>
          <div class="kv"><span>Email</span><span>${esc(e.sender_email || "—")}</span></div>
          <div class="kv"><span>Received</span><span>${formatDate(e.received_at)}</span></div>
          <div class="kv"><span>Confidence</span><span>${Math.round(e.confidence * 100)}% (${esc(e.classifier_source)})</span></div>
          ${e.extracted_amount ? `<div class="kv"><span>Amount</span><span>${esc(e.extracted_amount)}</span></div>` : ""}
          ${e.due_date ? `<div class="kv"><span>Due Date</span><span>${esc(e.due_date)}</span></div>` : ""}
          ${e.job_company ? `<div class="kv"><span>Company</span><span>${esc(e.job_company)}</span></div>` : ""}
          ${e.job_stage ? `<div class="kv"><span>Job Stage</span><span>${esc(e.job_stage)}</span></div>` : ""}
        </div>

        <div class="section-box">
          <h3>Security Check (${e.risk_score}/100 · ${esc(e.risk_level)})</h3>
          <div class="kv"><span>SPF</span><span>${esc(e.spf_status)}</span></div>
          <div class="kv"><span>DKIM</span><span>${esc(e.dkim_status)}</span></div>
          <div class="kv"><span>DMARC</span><span>${esc(e.dmarc_status)}</span></div>
          <ul class="reasons-list" style="margin-top:10px">${reasonsHtml}</ul>
        </div>
      `;
      document.getElementById("drawerBackdrop").classList.add("open");
      document.getElementById("closeDrawerBtn").addEventListener("click", closeDrawer);
    }

    function closeDrawer() {
      document.getElementById("drawerBackdrop").classList.remove("open");
    }

    function jumpToCategory(cat) {
      state.category = cat;
      switchTab("emails");
    }

    function switchTab(tab) {
      state.activeTab = tab;
      document.querySelectorAll(".tab").forEach(b => b.classList.toggle("active", b.dataset.tab === tab));
      ["overview", "emails", "jobs"].forEach(name => {
        document.getElementById(`tab-${name}`).classList.toggle("hidden", name !== tab);
      });
      renderAll();
    }

    function renderAll() {
      if (!state.data) return;
      const { stats, emails, jobs } = state.data;
      document.getElementById("dbStatus").textContent = state.data.db_exists
        ? `Connected · ${stats.total_processed} emails indexed`
        : "Database not found yet — run Gmail Sentinel first";

      renderKpis(stats);
      renderDonut(stats.by_category, stats.total_processed);
      renderSecurityPanel(stats);
      renderSpotlight(emails);
      renderCategoryChips(stats.by_category);
      renderEmailCards("emailList", filteredEmails(emails));
      renderJobs(jobs);
    }

    async function fetchData() {
      const res = await fetch("/api/overview");
      state.data = await res.json();
      renderAll();
    }

    document.getElementById("navTabs").querySelectorAll(".tab").forEach(btn => {
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    });
    document.getElementById("searchInput").addEventListener("input", e => {
      state.query = e.target.value;
      if (state.activeTab !== "emails" && state.query.trim()) switchTab("emails");
      else renderAll();
    });
    document.getElementById("refreshBtn").addEventListener("click", fetchData);
    document.getElementById("drawerBackdrop").addEventListener("click", e => {
      if (e.target.id === "drawerBackdrop") closeDrawer();
    });
    document.addEventListener("keydown", e => { if (e.key === "Escape") closeDrawer(); });

    fetchData();
  </script>
</body>
</html>
"""


def make_handler(db_path: Path):
    class DashboardHandler(BaseHTTPRequestHandler):
        def _send(self, status: int, body: bytes, content_type: str) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            if parsed.path in {"/", "/index.html"}:
                self._send(200, DASHBOARD_HTML.encode("utf-8"), "text/html; charset=utf-8")
            elif parsed.path == "/api/overview":
                payload = json.dumps(load_dashboard_data(db_path)).encode("utf-8")
                self._send(200, payload, "application/json; charset=utf-8")
            elif parsed.path == "/api/health":
                self._send(200, b'{"status":"ok"}', "application/json; charset=utf-8")
            else:
                self._send(404, b'{"error":"not found"}', "application/json; charset=utf-8")

        def log_message(self, format: str, *args: object) -> None:  # silence noisy stderr logs
            return

    return DashboardHandler


def serve_dashboard(db_path: Path, host: str = "127.0.0.1", port: int = 8080) -> None:
    server = ThreadingHTTPServer((host, port), make_handler(db_path))
    print(f"Gmail Sentinel Insights running at http://{host}:{port}")
    print(f"Reading SQLite database: {Path(db_path).resolve()}")
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping dashboard...")
    finally:
        server.server_close()
