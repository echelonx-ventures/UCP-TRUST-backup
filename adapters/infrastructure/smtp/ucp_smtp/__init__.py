"""SMTP adapter for the MessageChannel contract (RFC 5321 submission, RFC 5322 messages), standard library only.

Email goes to an SMTP relay: port 587 with STARTTLS and authentication (the default), port 465 with TLS from the first byte
(`security="tls"`), or a relay on the same machine without encryption (`security="none"`; credentials are refused then).
Failures that are not the recipient's fault (outages, wrong credentials, a sender address the relay does not accept yet,
"try again later" replies) are `Unavailable`, so the message is retried; a refused recipient is `Invalid`. The
Message-ID this adapter assigns is the provider id that delivery callbacks (DSNs, bounce webhooks) refer to.
Other channels (SMS, push) are separate adapters; this one refuses them rather than silently dropping them.
"""
from __future__ import annotations

import email.message
import email.utils
import os
import smtplib
import ssl

from ucp_contracts import Invalid, MessageChannel, Unavailable


class SmtpMessageChannel(MessageChannel):
    def __init__(self, host: str, port: int = 587, sender: str = "no-reply@localhost", starttls: bool = True,
                 username: str | None = None, password: str | None = None, timeout: float = 10.0,
                 tls_context: ssl.SSLContext | None = None, domain: str | None = None, security: str | None = None):
        address = email.utils.parseaddr(sender)[1]
        if "@" not in address or any(c in sender for c in "\r\n"):
            raise Invalid("the sender must be an email address, optionally with a name: Acme <no-reply@acme.example>")
        self.security = security or ("starttls" if starttls else "none")
        if self.security not in ("starttls", "tls", "none"):
            raise Invalid("SMTP security must be starttls, tls or none")
        if self.security == "none" and username:
            raise Invalid("SMTP credentials are never sent over an unencrypted connection; use starttls or tls")
        self.host, self.port, self.sender = host, port, sender
        self.username, self.password = username, password
        self.timeout = timeout
        self.tls_context = tls_context or ssl.create_default_context()
        self.domain = domain or address.rsplit("@", 1)[-1]

    @classmethod
    def from_env(cls, env=os.environ) -> "SmtpMessageChannel":
        """UCP_SMTP_HOST, UCP_SMTP_FROM, and optionally UCP_SMTP_PORT, _SECURITY, _USERNAME, _PASSWORD, _TIMEOUT."""
        security = env.get("UCP_SMTP_SECURITY") or "starttls"
        user, password = env.get("UCP_SMTP_USERNAME") or None, env.get("UCP_SMTP_PASSWORD") or None
        if not env.get("UCP_SMTP_FROM"):
            raise Invalid("set UCP_SMTP_FROM to the address your messages come from")
        if bool(user) != bool(password):
            raise Invalid("UCP_SMTP_USERNAME and UCP_SMTP_PASSWORD go together")
        try:
            port = int(env.get("UCP_SMTP_PORT") or {"tls": 465, "none": 25}.get(security, 587))
            timeout = float(env.get("UCP_SMTP_TIMEOUT") or 10)
        except ValueError:
            raise Invalid("UCP_SMTP_PORT and UCP_SMTP_TIMEOUT must be numbers") from None
        return cls(env["UCP_SMTP_HOST"], port, sender=env["UCP_SMTP_FROM"], security=security, username=user, password=password, timeout=timeout)

    def _connect(self) -> smtplib.SMTP:
        if self.security == "tls":
            return smtplib.SMTP_SSL(self.host, self.port, timeout=self.timeout, context=self.tls_context)
        return smtplib.SMTP(self.host, self.port, timeout=self.timeout)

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
            with self._connect() as s:
                if self.security == "starttls":
                    s.starttls(context=self.tls_context)
                if self.username:
                    s.login(self.username, self.password or "")
                refused = s.send_message(msg)
        except smtplib.SMTPRecipientsRefused as e:
            if all(400 <= code < 500 for code, _ in e.recipients.values()):       # greylisting: "try again later"
                raise Unavailable("the relay asked to try this recipient again later") from e
            raise Invalid("the relay refused the recipient") from e               # permanent: retrying will not help
        except (smtplib.SMTPAuthenticationError, smtplib.SMTPSenderRefused) as e:     # ours to fix, so keep the message
            what = "credentials" if isinstance(e, smtplib.SMTPAuthenticationError) else "sender address (UCP_SMTP_FROM)"
            raise Unavailable(f"SMTP relay {self.host}:{self.port} did not accept the {what}: {e.smtp_code}") from e
        except smtplib.SMTPResponseException as e:
            if 500 <= e.smtp_code < 600:
                raise Invalid(f"relay rejected the message: {e.smtp_code}") from e
            raise Unavailable(f"SMTP relay {self.host}:{self.port}: {e.smtp_code}") from e
        except (OSError, smtplib.SMTPException) as e:
            raise Unavailable(f"SMTP relay {self.host}:{self.port}: {e}") from e
        if refused:
            raise Invalid("the relay refused the recipient")
        return mid
