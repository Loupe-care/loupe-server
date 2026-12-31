from __future__ import annotations

import html
import logging
import smtplib
from email.message import EmailMessage
from urllib.parse import quote

import httpx

from loupe_api.config import Settings

logger = logging.getLogger(__name__)


def send_email(
    settings: Settings,
    *,
    to_email: str,
    subject: str,
    text_body: str,
    html_body: str | None = None,
) -> bool:
    """Send a transactional email via Postal HTTP API (preferred) or SMTP fallback.

    Returns True when dispatched, False when email is unconfigured.
    Raises on transport errors (use `send_email_safe` inside background tasks).
    """
    postal_url = settings.postal_api_url.strip()
    postal_key = settings.postal_api_key.strip()
    if postal_url and postal_key:
        endpoint = f"{postal_url.rstrip('/')}/send/message"
        payload: dict[str, object] = {
            "to": [to_email],
            "from": settings.smtp_from,
            "subject": subject,
            "plain_body": text_body,
        }
        if html_body:
            payload["html_body"] = html_body
        resp = httpx.post(
            endpoint,
            json=payload,
            headers={"X-Server-API-Key": postal_key},
            timeout=10.0,
        )
        resp.raise_for_status()
        return True

    smtp_host = settings.smtp_host.strip()
    if smtp_host:
        msg = EmailMessage()
        msg["From"] = settings.smtp_from
        msg["To"] = to_email
        msg["Subject"] = subject
        msg.set_content(text_body)
        if html_body:
            msg.add_alternative(html_body, subtype="html")

        with smtplib.SMTP(smtp_host, settings.smtp_port, timeout=10.0) as server:
            server.ehlo()
            if settings.smtp_use_tls and settings.smtp_port != 25:
                server.starttls()
                server.ehlo()
            if settings.smtp_user and settings.smtp_pass:
                server.login(settings.smtp_user, settings.smtp_pass)
            server.send_message(msg)
        return True

    return False


def send_email_safe(
    settings: Settings,
    *,
    to_email: str,
    subject: str,
    text_body: str,
    html_body: str | None = None,
) -> bool:
    """Non-raising wrapper around `send_email` for FastAPI BackgroundTasks."""
    try:
        return send_email(
            settings,
            to_email=to_email,
            subject=subject,
            text_body=text_body,
            html_body=html_body,
        )
    except Exception:
        logger.exception("Failed to send transactional email to %s (%s)", to_email, subject)
        return False


def send_welcome_email(
    settings: Settings,
    *,
    to_email: str,
    display_name: str | None = None,
) -> bool:
    greeting = f"Hi {display_name}," if display_name else "Hi,"
    subject = "Welcome to Loupe"
    text_body = (
        f"{greeting}\n\n"
        "Your Loupe account is ready. Connect your optical skin instrument via USB-C or "
        "Wi-Fi to capture, verify, and track cosmetic skin appearance trends.\n\n"
        f"Manage your account: {settings.app_base_url.rstrip('/')}\n"
    )
    html_greeting = html.escape(greeting)
    html_url = html.escape(settings.app_base_url.rstrip("/"))
    html_body = (
        f"<p>{html_greeting}</p>"
        "<p>Your Loupe account is ready. Connect your optical skin instrument via USB-C or "
        "Wi-Fi to capture, verify, and track cosmetic skin appearance trends.</p>"
        f'<p><a href="{html_url}">Open Loupe</a></p>'
    )
    return send_email_safe(
        settings,
        to_email=to_email,
        subject=subject,
        text_body=text_body,
        html_body=html_body,
    )


def send_password_reset_email(
    settings: Settings,
    *,
    to_email: str,
    reset_token: str,
) -> bool:
    reset_url = (
        f"{settings.app_base_url.rstrip('/')}/reset-password?token={quote(reset_token, safe='')}"
    )
    subject = "Reset your Loupe password"
    text_body = (
        "We received a request to reset your Loupe account password.\n\n"
        f"Reset link (expires in {settings.password_reset_expire_minutes} minutes):\n"
        f"{reset_url}\n\n"
        "If you did not request this change, you can safely ignore this email.\n"
    )
    safe_url = html.escape(reset_url)
    html_body = (
        "<p>We received a request to reset your Loupe account password.</p>"
        f'<p><a href="{safe_url}">Reset password</a> '
        f"(expires in {settings.password_reset_expire_minutes} minutes).</p>"
        "<p>If you did not request this change, you can safely ignore this email.</p>"
    )
    return send_email_safe(
        settings,
        to_email=to_email,
        subject=subject,
        text_body=text_body,
        html_body=html_body,
    )


def send_order_confirmation_email(
    settings: Settings,
    *,
    to_email: str,
    order_id: str,
    customer_name: str | None = None,
    currency: str = "EUR",
    amount_total_cents: int = 0,
) -> bool:
    greeting = f"Hi {customer_name}," if customer_name else "Hi,"
    amount_str = f"{amount_total_cents / 100:.2f} {currency.upper()}"
    subject = f"Loupe order confirmed ({order_id[:8]})"
    text_body = (
        f"{greeting}\n\n"
        f"Thank you for your order! Your payment of {amount_str} has been received.\n"
        f"Order reference: {order_id}\n\n"
        "We will send another email with tracking details as soon as your Loupe ships.\n"
    )
    html_body = (
        f"<p>{html.escape(greeting)}</p>"
        f"<p>Thank you for your order! Your payment of <strong>{html.escape(amount_str)}</strong> has been received.</p>"
        f"<p>Order reference: <code>{html.escape(order_id)}</code></p>"
        "<p>We will send another email with tracking details as soon as your Loupe ships.</p>"
    )
    return send_email_safe(
        settings,
        to_email=to_email,
        subject=subject,
        text_body=text_body,
        html_body=html_body,
    )


def send_order_shipped_email(
    settings: Settings,
    *,
    to_email: str,
    order_id: str,
    carrier: str,
    tracking_number: str,
    customer_name: str | None = None,
) -> bool:
    greeting = f"Hi {customer_name}," if customer_name else "Hi,"
    subject = f"Your Loupe order has shipped ({order_id[:8]})"
    text_body = (
        f"{greeting}\n\n"
        f"Your Loupe order ({order_id}) has shipped.\n"
        f"Carrier: {carrier}\n"
        f"Tracking number: {tracking_number}\n"
    )
    html_body = (
        f"<p>{html.escape(greeting)}</p>"
        f"<p>Your Loupe order (<code>{html.escape(order_id)}</code>) has shipped.</p>"
        f"<p>Carrier: <strong>{html.escape(carrier)}</strong><br/>"
        f"Tracking number: <code>{html.escape(tracking_number)}</code></p>"
    )
    return send_email_safe(
        settings,
        to_email=to_email,
        subject=subject,
        text_body=text_body,
        html_body=html_body,
    )
