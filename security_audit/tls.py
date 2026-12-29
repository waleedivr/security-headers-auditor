"""TLS inspection: certificate identity, validity window and protocol.

Reads the certificate through a normal verified handshake. When verification
fails (expired, wrong host, self-signed) it reconnects without verification so
the report can still show what the certificate actually says.
"""

from __future__ import annotations

import datetime as dt
import socket
import ssl
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from .core_types import Finding

EXPIRY_WARN_DAYS = 30
EXPIRY_CRITICAL_DAYS = 14


@dataclass
class TLSInfo:
    host: str
    port: int
    connected: bool = False
    verified: bool = False
    protocol: Optional[str] = None
    cipher: Optional[str] = None
    key_bits: Optional[int] = None
    subject: Dict[str, str] = field(default_factory=dict)
    issuer: Dict[str, str] = field(default_factory=dict)
    not_before: Optional[str] = None
    not_after: Optional[str] = None
    days_remaining: Optional[int] = None
    san: List[str] = field(default_factory=list)
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "host": self.host,
            "port": self.port,
            "connected": self.connected,
            "verified": self.verified,
            "protocol": self.protocol,
            "cipher": self.cipher,
            "key_bits": self.key_bits,
            "subject": self.subject,
            "issuer": self.issuer,
            "not_before": self.not_before,
            "not_after": self.not_after,
            "days_remaining": self.days_remaining,
            "san": self.san,
            "error": self.error,
        }


def _name_tuple(pairs: Any) -> Dict[str, str]:
    """Flatten ``((('commonName', 'x'),), ...)`` into a dict."""
    flat: Dict[str, str] = {}
    for group in pairs or ():
        for key, value in group:
            flat.setdefault(key, value)
    return flat


def _handshake(host: str, port: int, timeout: float, verify: bool) -> ssl.SSLSocket:
    context = ssl.create_default_context()
    if not verify:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    raw = socket.create_connection((host, port), timeout=timeout)
    return context.wrap_socket(raw, server_hostname=host)


def inspect_tls(host: str, port: int = 443, timeout: float = 10.0) -> TLSInfo:
    info = TLSInfo(host=host, port=port)
    certificate: Dict[str, Any] = {}
    try:
        with _handshake(host, port, timeout, verify=True) as connection:
            info.connected = True
            info.verified = True
            info.protocol = connection.version()
            cipher = connection.cipher()
            if cipher:
                info.cipher, _, info.key_bits = cipher
            certificate = connection.getpeercert() or {}
    except ssl.SSLCertVerificationError as exc:
        info.error = f"certificate verification failed: {exc.verify_message or exc}"
        try:
            with _handshake(host, port, timeout, verify=False) as connection:
                info.connected = True
                info.protocol = connection.version()
                cipher = connection.cipher()
                if cipher:
                    info.cipher, _, info.key_bits = cipher
                certificate = connection.getpeercert() or {}
        except (OSError, ssl.SSLError) as inner:
            info.error = f"{info.error}; could not read the certificate either: {inner}"
            return info
    except (socket.timeout, OSError, ssl.SSLError) as exc:
        info.error = f"TLS connection failed: {exc}"
        return info

    info.subject = _name_tuple(certificate.get("subject"))
    info.issuer = _name_tuple(certificate.get("issuer"))
    info.san = [value for kind, value in certificate.get("subjectAltName", ()) if kind == "DNS"]

    not_before = certificate.get("notBefore")
    not_after = certificate.get("notAfter")
    if not_before:
        info.not_before = _iso(not_before)
    if not_after:
        info.not_after = _iso(not_after)
        try:
            expiry = dt.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=dt.timezone.utc)
            info.days_remaining = (expiry - dt.datetime.now(dt.timezone.utc)).days
        except ValueError:
            info.days_remaining = None
    return info


def _iso(value: str) -> str:
    try:
        parsed = dt.datetime.strptime(value, "%b %d %H:%M:%S %Y %Z")
        return parsed.strftime("%Y-%m-%d %H:%M UTC")
    except ValueError:
        return value


def tls_findings(info: TLSInfo) -> List[Finding]:
    """Turn TLS state into findings."""
    findings: List[Finding] = []
    if not info.connected:
        findings.append(
            Finding(
                name="TLS handshake",
                area="tls",
                status="missing",
                severity="high",
                detail=info.error or "could not establish a TLS connection",
                recommendation="Serve HTTPS with a valid certificate from a public CA.",
            )
        )
        return findings

    if not info.verified:
        findings.append(
            Finding(
                name="Certificate validity",
                area="tls",
                status="weak",
                severity="high",
                detail=info.error or "the certificate did not verify",
                recommendation="Install a certificate that chains to a trusted CA and matches the host name.",
            )
        )

    if info.days_remaining is not None:
        if info.days_remaining <= 0:
            findings.append(
                Finding(
                    name="Certificate expiry",
                    area="tls",
                    status="weak",
                    severity="high",
                    detail=f"the certificate expired {abs(info.days_remaining)} day(s) ago",
                    recommendation="Renew the certificate now and automate renewal.",
                )
            )
        elif info.days_remaining <= EXPIRY_CRITICAL_DAYS:
            findings.append(
                Finding(
                    name="Certificate expiry",
                    area="tls",
                    status="weak",
                    severity="high",
                    detail=f"the certificate expires in {info.days_remaining} day(s)",
                    recommendation="Renew now; browsers will block the site once it expires.",
                )
            )
        elif info.days_remaining <= EXPIRY_WARN_DAYS:
            findings.append(
                Finding(
                    name="Certificate expiry",
                    area="tls",
                    status="weak",
                    severity="medium",
                    detail=f"the certificate expires in {info.days_remaining} day(s)",
                    recommendation="Renew before it expires and automate the renewal.",
                )
            )
        else:
            findings.append(
                Finding(
                    name="Certificate expiry",
                    area="tls",
                    status="present",
                    severity="info",
                    detail=f"valid for another {info.days_remaining} day(s)",
                )
            )

    if info.protocol in {"TLSv1", "TLSv1.1", "SSLv3", "SSLv2"}:
        findings.append(
            Finding(
                name="TLS protocol",
                area="tls",
                status="weak",
                severity="high",
                detail=f"the server negotiated {info.protocol}, which is deprecated",
                recommendation="Disable TLS 1.0 and 1.1; allow TLS 1.2 and 1.3 only.",
            )
        )
    elif info.protocol:
        findings.append(
            Finding(name="TLS protocol", area="tls", status="present", severity="info", detail=f"{info.protocol} negotiated")
        )

    if info.key_bits and info.key_bits < 128:
        findings.append(
            Finding(
                name="Cipher strength",
                area="tls",
                status="weak",
                severity="medium",
                detail=f"the negotiated cipher provides only {info.key_bits} bits",
                recommendation="Remove export and weak ciphers from the server configuration.",
            )
        )
    return findings
