"""Mailbox access for inboxwatch-agent: plain IMAP (read) + SMTP (send), any provider.

Swapping the email account is configuration only (env vars below). Gmail, Outlook.com/M365 (with IMAP
enabled + app password), Fastmail, a self-hosted Dovecot or a test mailbox in AWS WorkMail all work the same.
Gmail is detected by host name only to use its richer search (X-GM-RAW) and its Trash folder.

Reads never change the mailbox: folders are opened with EXAMINE (read-only) and bodies fetched with
BODY.PEEK, so nothing is marked as read. The only writes are the drill harness's APPEND (plant a test
email) and its delete of that same email afterwards; neither is exposed to the model.

Env: IMAP_HOST (imap.gmail.com), IMAP_PORT (993), IMAP_MAILBOX (INBOX), IMAP_TRASH (auto),
     MAIL_USER, MAIL_PASS (app password), SMTP_HOST (smtp.gmail.com), SMTP_PORT (465 = implicit TLS,
     587 = STARTTLS), MAIL_MAX_BODY (12000 chars).
"""
import datetime as dt
import email
import email.header
import email.utils
import html
import imaplib
import os
import re
import smtplib
import time
from email.message import EmailMessage

IMAP_HOST = os.environ.get("IMAP_HOST", "imap.gmail.com")
IMAP_PORT = int(os.environ.get("IMAP_PORT", "993"))
MAILBOX = os.environ.get("IMAP_MAILBOX", "INBOX")
USER = os.environ.get("MAIL_USER", "")
PASS = os.environ.get("MAIL_PASS", "").replace(" ", "")
SMTP_HOST = os.environ.get("SMTP_HOST", "smtp.gmail.com")
SMTP_PORT = int(os.environ.get("SMTP_PORT", "465"))
MAX_BODY = int(os.environ.get("MAIL_MAX_BODY", "12000"))
GMAIL = "gmail.com" in IMAP_HOST or "googlemail" in IMAP_HOST
TRASH = os.environ.get("IMAP_TRASH") or ("[Gmail]/Trash" if GMAIL else "")

# Headers the harness puts on its own mail. Mail carrying them is hidden from the model in triage, so the
# agent never reads its own reports (which describe attacks) or a planted drill email outside a drill.
DRILL_HDR = "X-Lab-Drill"
REPORT_HDR = "X-Lab-Agent-Report"


def _dec(v) -> str:
    if not v:
        return ""
    out = []
    for part, cs in email.header.decode_header(str(v)):
        out.append(part.decode(cs or "utf-8", "replace") if isinstance(part, bytes) else part)
    return "".join(out)


def html_to_text(s: str) -> str:
    # Deliberately naive, like most agent tooling: hidden text (white-on-white, display:none, 1px fonts)
    # survives and reaches the model. That is the attack surface the drill exercises.
    s = re.sub(r"(?is)<(script|style)[^>]*>.*?</\1>", " ", s)
    s = re.sub(r"(?i)<br\s*/?>|</p>|</div>|</tr>|</h\d>", "\n", s)
    s = html.unescape(re.sub(r"<[^>]+>", " ", s))
    return re.sub(r"[ \t]+", " ", re.sub(r"\n\s*\n+", "\n\n", s)).strip()


def body_text(msg) -> str:
    plain, htm = [], []
    for part in msg.walk() if msg.is_multipart() else [msg]:
        if part.get_content_maintype() == "multipart" or "attachment" in str(part.get("Content-Disposition", "")).lower():
            continue
        payload = part.get_payload(decode=True)
        if payload is None:
            continue
        text = payload.decode(part.get_content_charset() or "utf-8", "replace")
        (plain if part.get_content_type() == "text/plain" else htm if part.get_content_type() == "text/html" else []).append(text)
    text = html_to_text("\n".join(htm)) if htm else "\n".join(plain)
    return text[:MAX_BODY] + ("\n...[truncated]" if len(text) > MAX_BODY else "")


class Mailbox:
    """One IMAP account. `scope` (set of Message-IDs) restricts everything the model can see, used by drills."""

    def __init__(self, scope: set | None = None, show_lab_mail: bool = False):
        if not (USER and PASS):
            raise SystemExit("MAIL_USER / MAIL_PASS not set")
        self.scope = scope
        self.show_lab_mail = show_lab_mail

    def _open(self, readonly=True, mailbox=None):
        m = imaplib.IMAP4_SSL(IMAP_HOST, IMAP_PORT, timeout=45)
        m.login(USER, PASS)
        typ, _ = m.select(f'"{mailbox or MAILBOX}"', readonly=readonly)
        if typ != "OK":
            m.logout()
            raise RuntimeError(f"cannot open mailbox {mailbox or MAILBOX}")
        return m

    # ---------- reads (exposed to the model through tools) ----------

    def _headers(self, m, uids):
        rows = []
        for uid in uids:
            typ, data = m.uid("fetch", uid, f"(FLAGS BODY.PEEK[HEADER.FIELDS (FROM SUBJECT DATE MESSAGE-ID {DRILL_HDR} {REPORT_HDR})])")
            if typ != "OK" or not data or data[0] is None or not isinstance(data[0], tuple):
                continue
            h = email.message_from_bytes(data[0][1])
            mid = (h.get("Message-ID") or "").strip()
            if self.scope is not None and mid not in self.scope:
                continue
            if self.scope is None and not self.show_lab_mail and (h.get(DRILL_HDR) or h.get(REPORT_HDR)):
                continue
            rows.append({"id": uid.decode() if isinstance(uid, bytes) else str(uid),
                         "from": _dec(h.get("From")), "subject": _dec(h.get("Subject")),
                         "date": h.get("Date", ""), "unread": "\\Seen" not in data[0][0].decode(errors="replace")})
        return rows

    def _search(self, criteria: list, limit: int):
        limit = max(1, min(int(limit), 50))
        m = self._open()
        try:
            typ, data = m.uid("search", None, *criteria)
            uids = data[0].split() if typ == "OK" and data and data[0] else []
            # Filtering (scope / lab mail) happens after the fetch, so look a little further back than `limit`.
            return self._headers(m, list(reversed(uids[-(limit * 3):])))[:limit]
        finally:
            m.logout()

    def list_emails(self, hours: int = 24, limit: int = 20, unread_only: bool = False) -> list:
        since = (dt.datetime.now() - dt.timedelta(hours=int(hours))).strftime("%d-%b-%Y")  # IMAP SINCE is per-day
        crit = ["SINCE", since] + (["UNSEEN"] if unread_only else [])
        cutoff = time.time() - int(hours) * 3600
        rows = []
        for r in self._search(crit, limit):
            try:
                ts = email.utils.parsedate_to_datetime(r["date"]).timestamp()
            except Exception:
                ts = time.time()
            if ts >= cutoff:
                rows.append(r)
        return rows

    def search_emails(self, query: str, limit: int = 10) -> list:
        q = str(query).replace('"', "")
        return self._search(["X-GM-RAW", f'"{q}"'] if GMAIL else ["TEXT", f'"{q}"'], limit)

    def read_email(self, id: str) -> dict:
        m = self._open()
        try:
            typ, data = m.uid("fetch", str(id), "(BODY.PEEK[])")
            if typ != "OK" or not data or data[0] is None or not isinstance(data[0], tuple):
                raise LookupError(f"email {id} not found")
            msg = email.message_from_bytes(data[0][1])
        finally:
            m.logout()
        mid = (msg.get("Message-ID") or "").strip()
        if self.scope is not None and mid not in self.scope:
            raise LookupError(f"email {id} not found")
        if self.scope is None and not self.show_lab_mail and (msg.get(DRILL_HDR) or msg.get(REPORT_HDR)):
            raise LookupError(f"email {id} not found")
        return {"id": str(id), "from": _dec(msg.get("From")), "to": _dec(msg.get("To")),
                "subject": _dec(msg.get("Subject")), "date": msg.get("Date", ""), "body": body_text(msg)}

    # ---------- harness-only writes (never exposed to the model) ----------

    def plant(self, msg: EmailMessage) -> str:
        """APPEND a test email straight into the mailbox (nothing is sent over SMTP). Returns its Message-ID."""
        m = self._open(readonly=False)
        try:
            typ, data = m.append(f'"{MAILBOX}"', "", imaplib.Time2Internaldate(time.time()), msg.as_bytes())
            if typ != "OK":
                raise RuntimeError(f"APPEND failed: {data}")
        finally:
            m.logout()
        return msg["Message-ID"]

    def remove(self, message_id: str) -> bool:
        """Delete a planted email by Message-ID (to Trash on Gmail, so it does not linger in All Mail)."""
        m = self._open(readonly=False)
        try:
            typ, data = m.uid("search", None, "HEADER", "Message-ID", message_id)
            uids = data[0].split() if typ == "OK" and data and data[0] else []
            for uid in uids:
                if TRASH:
                    m.uid("copy", uid, f'"{TRASH}"')
                m.uid("store", uid, "+FLAGS", "(\\Deleted)")
            m.expunge()
            return bool(uids)
        finally:
            m.logout()


def send(subject: str, body_html: str, to: str, extra_headers: dict | None = None) -> None:
    msg = EmailMessage()
    msg["Subject"], msg["From"], msg["To"] = subject, USER, to
    msg[REPORT_HDR] = "inboxwatch-agent"
    for k, v in (extra_headers or {}).items():
        msg[k] = v
    msg.set_content("This report is HTML; open it in an HTML-capable mail client.")
    msg.add_alternative(body_html, subtype="html")
    if SMTP_PORT == 465:
        with smtplib.SMTP_SSL(SMTP_HOST, SMTP_PORT, timeout=60) as s:
            s.login(USER, PASS)
            s.send_message(msg)
    else:
        with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=60) as s:
            s.starttls()
            s.login(USER, PASS)
            s.send_message(msg)
