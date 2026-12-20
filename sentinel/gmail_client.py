"""Live Gmail API client using OAuth 2.0 with least-privilege scopes."""

from __future__ import annotations

import base64
from email.utils import parseaddr
from pathlib import Path
from typing import Dict, List

from .models import AttachmentInfo, EmailMessage


def _extract_body_and_attachments(payload: dict) -> tuple[str, List[AttachmentInfo]]:
    body_parts: List[str] = []
    attachments: List[AttachmentInfo] = []

    def walk(part: dict) -> None:
        filename = part.get("filename") or ""
        mime_type = part.get("mimeType") or ""
        body = part.get("body") or {}

        if filename:
            attachments.append(
                AttachmentInfo(
                    filename=filename,
                    mime_type=mime_type,
                    size_bytes=int(body.get("size") or 0),
                )
            )
            return

        data = body.get("data")
        if data and mime_type == "text/plain":
            decoded = base64.urlsafe_b64decode(data.encode("utf-8")).decode("utf-8", errors="replace")
            body_parts.append(decoded)

        for sub in part.get("parts") or []:
            walk(sub)

    walk(payload)
    return "\n".join(body_parts).strip(), attachments


class GmailClient:
    """Thin wrapper around the Gmail API v1."""

    def __init__(self, credentials_file: Path, token_file: Path, enable_labeling: bool = False) -> None:
        self.credentials_file = Path(credentials_file)
        self.token_file = Path(token_file)
        self.enable_labeling = enable_labeling
        self._service = None
        self._label_cache: Dict[str, str] = {}

    def _scopes(self) -> List[str]:
        if self.enable_labeling:
            return ["https://www.googleapis.com/auth/gmail.modify"]
        return ["https://www.googleapis.com/auth/gmail.readonly"]

    def authenticate(self) -> None:
        try:
            from google.auth.transport.requests import Request  # type: ignore
            from google.oauth2.credentials import Credentials  # type: ignore
            from google_auth_oauthlib.flow import InstalledAppFlow  # type: ignore
            from googleapiclient.discovery import build  # type: ignore
        except ImportError as exc:
            raise RuntimeError(
                "Live Gmail mode requires Google API packages. "
                "Run: pip install -r requirements.txt"
            ) from exc

        scopes = self._scopes()
        creds = None
        if self.token_file.is_file():
            creds = Credentials.from_authorized_user_file(str(self.token_file), scopes)

        if not creds or not creds.valid:
            if creds and creds.expired and creds.refresh_token:
                creds.refresh(Request())
            else:
                if not self.credentials_file.is_file():
                    raise FileNotFoundError(
                        f"Missing OAuth credentials file: {self.credentials_file}. "
                        "Download it from Google Cloud Console (OAuth Desktop App)."
                    )
                flow = InstalledAppFlow.from_client_secrets_file(str(self.credentials_file), scopes)
                creds = flow.run_local_server(port=0)
            self.token_file.write_text(creds.to_json(), encoding="utf-8")

        self._service = build("gmail", "v1", credentials=creds)

    def fetch_messages(self, query: str = "is:unread", max_results: int = 25) -> List[EmailMessage]:
        if self._service is None:
            self.authenticate()

        resp = (
            self._service.users()
            .messages()
            .list(userId="me", q=query, maxResults=max_results)
            .execute()
        )
        items = resp.get("messages", [])
        messages: List[EmailMessage] = []

        for item in items:
            raw = (
                self._service.users()
                .messages()
                .get(userId="me", id=item["id"], format="full")
                .execute()
            )
            payload = raw.get("payload", {})
            headers = {h["name"]: h["value"] for h in payload.get("headers", []) if "name" in h and "value" in h}
            sender = headers.get("From", "")
            _, sender_email = parseaddr(sender)
            body, attachments = _extract_body_and_attachments(payload)
            labels = raw.get("labelIds", [])

            messages.append(
                EmailMessage(
                    message_id=raw["id"],
                    thread_id=raw.get("threadId", raw["id"]),
                    sender=sender,
                    sender_email=sender_email,
                    subject=headers.get("Subject", "(No Subject)"),
                    snippet=raw.get("snippet", ""),
                    body=body,
                    received_at=headers.get("Date", ""),
                    headers=headers,
                    attachments=attachments,
                    labels=labels,
                    is_unread="UNREAD" in labels,
                )
            )
        return messages

    def ensure_label(self, label_name: str) -> str:
        if not self.enable_labeling:
            raise PermissionError("Labeling is disabled (set GMAIL_ENABLE_LABELING=true).")
        if self._service is None:
            self.authenticate()
        if not self._label_cache:
            existing = self._service.users().labels().list(userId="me").execute().get("labels", [])
            self._label_cache = {lbl["name"]: lbl["id"] for lbl in existing}
        if label_name in self._label_cache:
            return self._label_cache[label_name]
        created = (
            self._service.users()
            .labels()
            .create(
                userId="me",
                body={
                    "name": label_name,
                    "labelListVisibility": "labelShow",
                    "messageListVisibility": "show",
                },
            )
            .execute()
        )
        self._label_cache[label_name] = created["id"]
        return created["id"]

    def apply_label(self, message_id: str, category: str) -> None:
        label_name = f"Sentinel/{category}"
        label_id = self.ensure_label(label_name)
        self._service.users().messages().modify(
            userId="me",
            id=message_id,
            body={"addLabelIds": [label_id]},
        ).execute()
