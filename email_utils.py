import logging
import smtplib
import ssl
from datetime import datetime, timezone
from email.mime.text import MIMEText
from email.message import EmailMessage
from html import escape as html_escape
from email.utils import formataddr

from sqlalchemy import text
from sqlalchemy.orm import Session

from config import settings
from errors import APIError

logger = logging.getLogger(__name__)

# Displayed sender name on every outgoing mail. The address itself must stay
# the authenticated Gmail account (Gmail rejects forged From addresses), but
# a bare personal address reads as spam to students; the brand name is what
# they recognize. Sending from a real domain address instead needs a domain
# we own plus DNS verification (e.g. Resend) -- until then this is the brand.
FROM_DISPLAY_NAME = "Study Malawi"


class EmailDeliveryError(RuntimeError):
    """An SMTP attempt failed; the API must not report successful delivery."""


def reserve_daily_email_send(db: Session) -> int:
    """Atomically reserve one of the durable per-UTC-day Gmail send slots."""
    now = datetime.now(timezone.utc)
    day = now.date().isoformat()
    result = db.execute(
        text(
            """
            INSERT INTO email_send_counters (day, count) VALUES (:day, 1)
            ON CONFLICT(day) DO UPDATE
                SET count = email_send_counters.count + 1
                WHERE email_send_counters.count < :daily_limit
            """
        ),
        {"day": day, "daily_limit": settings.email_daily_limit},
    )
    reserved = result.rowcount > 0
    db.commit()
    if not reserved:
        # The counter is exhausted. Callers must NOT send: the previous
        # behaviour (log and send anyway) let real sends continue past the
        # ceiling while the counter froze at the limit — Gmail throttling
        # risk plus dishonest accounting. Returning -1 tells the caller to
        # stop; deliver_* turn that into a delivery failure (503 / sent=False)
        # instead of hammering Gmail past its ceiling.
        logger.error(
            "Daily email counter is at its ceiling (%s); refusing further sends today",
            settings.email_daily_limit,
        )
        return -1
    count = db.execute(
        text("SELECT count FROM email_send_counters WHERE day = :day"), {"day": day}
    ).scalar_one()
    if count >= settings.email_daily_warn_threshold:
        logger.warning("Gmail daily send counter reached %s/%s", count, settings.email_daily_limit)
    return int(count)


def _smtp_connection() -> smtplib.SMTP:
    """One authenticated SMTP session (STARTTLS, verified certificates)."""
    server = smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=15)
    # Explicit context: starttls() with no argument falls back to an internal
    # stdlib context. Verified certificates and a hostname check should be
    # deliberate here, not incidental.
    server.starttls(context=ssl.create_default_context())
    server.login(settings.smtp_user, settings.smtp_pass)
    return server


def _send(email: str, subject: str, body: str) -> None:
    msg = MIMEText(body)
    msg["Subject"] = subject
    msg["From"] = formataddr((FROM_DISPLAY_NAME, settings.smtp_user))
    msg["To"] = email
    try:
        with _smtp_connection() as server:
            server.send_message(msg)
    except (smtplib.SMTPException, OSError) as exc:
        raise EmailDeliveryError("SMTP delivery failed") from exc



def _broadcast_message(email: str, subject: str, body: str, image) -> EmailMessage:
    """One recipient's announcement mail.

    Without an image this is the plain-text message existing sends use. With
    one, the text version stays as the fallback part and an HTML version
    (escaped body paragraphs) shows the image inline at the top.
    """
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = formataddr((FROM_DISPLAY_NAME, settings.smtp_user))
    msg["To"] = email
    if image is None:
        msg.set_content(body)
        return msg
    data, filename, content_type = image
    maintype, _, subtype = content_type.partition("/")
    msg.set_content(body)
    paragraphs = "".join(
        f"<p>{html_escape(part).replace(chr(10), '<br>')}</p>"
        for part in body.split("\n\n")
        if part.strip()
    )
    html_body = (
        '<html><body><p><img src="cid:announcement-image" '
        'alt="Announcement image" '
        'style="max-width:600px;width:100%;height:auto;"></p>'
        f"{paragraphs}</body></html>"
    )
    msg.add_related(
        data,
        maintype=maintype or "image",
        subtype=subtype or "png",
        filename=filename,
        cid="announcement-image",
    )
    msg.add_alternative(html_body, subtype="html")
    return msg


def send_broadcast(
    db: Session,
    recipients: list[str],
    subject: str,
    body: str,
    image: tuple[bytes, str, str] | None = None,
) -> tuple[int, int, int]:
    """Send one announcement to many recipients over a single SMTP session.

    Every recipient spends one slot of the shared daily Gmail counter. When
    the counter is exhausted the batch stops and the unmailed remainder is
    returned as deferred, instead of hammering Gmail past its ceiling.
    Returns (sent, failed, deferred).
    """
    sent = failed = deferred = 0
    server = None

    def _close() -> None:
        nonlocal server
        if server is not None:
            try:
                server.quit()
            except Exception:  # noqa: BLE001 -- session may already be dead
                pass
            server = None

    try:
        for index, email in enumerate(recipients):
            if reserve_daily_email_send(db) < 0:
                deferred = len(recipients) - index
                break
            msg = _broadcast_message(email, subject, body, image)
            try:
                if server is None:
                    server = _smtp_connection()
                server.send_message(msg)
                sent += 1
            except (smtplib.SMTPException, OSError):
                failed += 1
                release_daily_email_send(db)
                logger.warning("Broadcast email to one recipient failed", exc_info=True)
                _close()
    finally:
        _close()
    return sent, failed, deferred


def send_code(email: str, code: str) -> None:
    _send(
        email,
        "Your Study Malawi verification code",
        f"Your Study Malawi verification code is: {code}\n\n"
        "This code expires in 10 minutes. If you didn't request this, you can ignore this email.",
    )


def send_reset_code(email: str, code: str) -> None:
    _send(
        email,
        "Your Study Malawi password reset code",
        f"Your Study Malawi password reset code is: {code}\n\n"
        "This code expires in 10 minutes. If you didn't request this, "
        "you can safely ignore this email — your password will stay unchanged.",
    )


def release_daily_email_send(db: Session) -> None:
    """Give a reserved slot back after a send that never happened.

    The counter exists to bound real Gmail sends (500/day on a free Workspace
    account). Charging it *before* SMTP is correct for concurrency -- two
    requests cannot both take the last slot -- but if the send then fails, the
    slot was never used. Without this, a burst of failing sends (bad host, Gmail
    hiccup, an attacker pointing at invalid addresses via N1) burns the day's
    budget and locks out every legitimate signup until midnight UTC.
    """
    day = datetime.now(timezone.utc).date().isoformat()
    try:
        db.execute(
            text(
                "UPDATE email_send_counters SET count = MAX(count - 1, 0) WHERE day = :day"
            ),
            {"day": day},
        )
        db.commit()
    except Exception:  # noqa: BLE001 — refunding must never turn into a 500
        logger.warning("Could not refund the daily email slot", exc_info=True)


def deliver_verification_code(db: Session, email: str, code: str) -> None:
    if reserve_daily_email_send(db) < 0:
        raise APIError(
            status_code=503,
            detail="We could not send your verification email. Please try again shortly.",
            code="email_delivery_failed",
        )
    try:
        send_code(email, code)
    except EmailDeliveryError as exc:
        release_daily_email_send(db)
        logger.exception("Verification email delivery failed")
        raise APIError(
            status_code=503,
            detail="We could not send your verification email. Please try again shortly.",
            code="email_delivery_failed",
        ) from exc


def deliver_reset_code(db: Session, email: str, code: str) -> bool:
    if reserve_daily_email_send(db) < 0:
        # Past the daily ceiling: do not send. Public callers stay generic;
        # admin callers see sent=False and must not claim dispatch.
        logger.warning("Daily email counter exhausted; reset email not attempted")
        return False
    try:
        send_reset_code(email, code)
        return True
    except EmailDeliveryError:
        # Public reset remains enumeration-safe. Admin callers may use the
        # boolean to avoid claiming that a failed SMTP send succeeded.
        release_daily_email_send(db)
        logger.exception("Password reset email delivery failed")
        return False
