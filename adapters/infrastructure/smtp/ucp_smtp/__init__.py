"""SMTP adapter for the MessageChannel contract (RFC 5321 submission, RFC 5322 messages), standard library only.

Email goes to an SMTP relay (port 587 with STARTTLS and authentication in production, or a local relay). The
Message-ID this adapter assigns is the provider id that delivery callbacks (DSNs, bounce webhooks) refer to.
Other channels (SMS, push) are separate adapters; this one refuses them rather than silently dropping them.
"""
from __future__ import annotations

import email.message
import email.utils
import smtplib
import ssl

from ucp_contracts import Invalid, MessageChannel, Unavailable


class SmtpMessageChannel(MessageChannel):
    def __init__(self, host: str, port: int = 587, sender: str = "no-reply@localhost", starttls: bool = True,
                 username: str | None = None, password: str | None = None, timeout: float = 10.0,
                 tls_context: ssl.SSLContext | None = None, domain: str | None = None):
        self.host, self.port, self.sender = host, port, sender
        self.starttls, self.username, self.password = starttls, username, password
        self.timeout = timeout
        self.tls_context = tls_context or ssl.create_default_context()
        self.domain = domain or sender.rsplit("@", 1)[-1]

    def send(self, ctx, channel, address, subject, body):
        if channel != "EMAIL":
            raise Invalid(f"the SMTP channel delivers EMAIL only, not {channel}")
        if any(c in address for c in "\r\n") or any(c in subject for c in "\r\n"):
            raise Invalid("header injection: CR/LF in address or subject")
        msg = email.message.EmailMessage()
        msg["From"] = self.sender
        msg["To"] = address
        msg["Subject"] = subject
        msg["Date"] = email.utils.formatdate(usegmt=True)
        mid = email.utils.make_msgid(domain=self.domain)
        msg["Message-ID"] = mid
        msg["X-UCP-Tenant"] = ctx.tenant
        msg.set_content(body)
        try:
            with smtplib.SMTP(self.host, self.port, timeout=self.timeout) as s:
                if self.starttls:
                    s.starttls(context=self.tls_context)
                if self.username:
                    s.login(self.username, self.password or "")
                refused = s.send_message(msg)
        except smtplib.SMTPRecipientsRefused as e:          # permanent: retrying will not help
            raise Invalid(f"relay refused recipient(s): {sorted(e.recipients)}") from e
        except smtplib.SMTPResponseException as e:
            if 500 <= e.smtp_code < 600:
                raise Invalid(f"relay rejected the message: {e.smtp_code}") from e
            raise Unavailable(f"SMTP relay {self.host}:{self.port}: {e.smtp_code}") from e
        except (OSError, smtplib.SMTPException) as e:
            raise Unavailable(f"SMTP relay {self.host}:{self.port}: {e}") from e
        if refused:
            raise Invalid(f"relay refused recipient(s): {sorted(refused)}")
        return mid
