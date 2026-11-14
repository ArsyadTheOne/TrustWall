import ssl
import smtplib
from email.message import EmailMessage

from backend.app.core.config import (
    TRUSTWALL_SMTP_APP_PASSWORD,
    TRUSTWALL_SMTP_FROM_EMAIL,
    TRUSTWALL_SMTP_HOST,
    TRUSTWALL_SMTP_PORT,
    TRUSTWALL_SMTP_TIMEOUT_SECONDS,
    TRUSTWALL_SMTP_USERNAME,
)


class EmailServiceNotConfigured(RuntimeError):
    pass


def email_service_configured() -> bool:
    return bool(
        TRUSTWALL_SMTP_HOST
        and TRUSTWALL_SMTP_PORT
        and TRUSTWALL_SMTP_USERNAME
        and TRUSTWALL_SMTP_APP_PASSWORD
        and TRUSTWALL_SMTP_FROM_EMAIL
    )


def send_password_reset_email(recipient: str, code: str) -> None:
    if not email_service_configured():
        raise EmailServiceNotConfigured("SMTP email belum dikonfigurasi.")

    message = EmailMessage()
    message["Subject"] = "Kode pemulihan akun TrustWall"
    message["From"] = TRUSTWALL_SMTP_FROM_EMAIL
    message["To"] = recipient
    message.set_content(
        "Halo,\n\n"
        "Kami menerima permintaan untuk mengatur ulang password akun TrustWall Anda.\n\n"
        f"Kode verifikasi Anda: {code}\n\n"
        "Kode berlaku selama 10 menit dan hanya dapat digunakan satu kali. "
        "Jangan bagikan kode ini kepada siapa pun.\n\n"
        "Jika Anda tidak meminta pengaturan ulang password, abaikan email ini.\n\n"
        "Tim TrustWall"
    )

    context = ssl.create_default_context()
    with smtplib.SMTP_SSL(
        TRUSTWALL_SMTP_HOST,
        TRUSTWALL_SMTP_PORT,
        timeout=TRUSTWALL_SMTP_TIMEOUT_SECONDS,
        context=context,
    ) as server:
        server.login(TRUSTWALL_SMTP_USERNAME, TRUSTWALL_SMTP_APP_PASSWORD)
        server.send_message(message)
