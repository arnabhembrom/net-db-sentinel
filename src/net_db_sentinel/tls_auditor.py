"""Deterministic TLS/SSL Handshake & X.509 Certificate Auditor.

Frameworks & Controls:
    - PTES / NIST SP 800-53 (AC-3): Enforces verified RoE target scope first
    - NIST SP 800-52 Rev. 2 & SP 800-53 (SC-8 / SC-13): TLS 1.2/1.3 & strong crypto
    - MITRE ATT&CK (T1557): Adversary-in-the-Middle / Protocol Downgrade Detection
    - OWASP Secure Coding (CWE-295, CWE-327, CWE-117, CWE-400) & OWASP LLM01
"""

from __future__ import annotations

import os
import re
import socket
import ssl
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone

from .net_probe import sanitize_banner
from .scope_guard import ScopePolicy, assert_target_authorized

DEFAULT_TLS_TIMEOUT_SEC: float = 2.0
EXPIRY_WARN_DAYS: int = 30
APPROVED_TLS_VERSIONS: frozenset[str] = frozenset({"TLSv1.2", "TLSv1.3"})
WEAK_CIPHER_TOKENS: tuple[str, ...] = ("RC4", "3DES", "DES", "NULL", "EXPORT", "MD5")

_PROMPT_INJECTION_RE = re.compile(
    r"(ignore\s+previous\s+instructions|system\s*:|assistant\s*:|<\|im_start\|>|override\s+policy)",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class TlsFinding:
    """Immutable telemetry record for an audited TLS/SSL endpoint."""

    target_ip: str
    port: int
    tls_version: str
    cipher_name: str
    subject_cn: str
    issuer_cn: str
    days_remaining: int | None
    ca_verified: bool
    status: str
    mitre_id: str
    control_ref: str
    details: str


def sanitize_x509_field(raw_value: str) -> str:
    """Sanitize untrusted X.509 fields against log & indirect LLM prompt injection."""
    ascii_clean = sanitize_banner(raw_value.encode("utf-8", errors="replace"))
    redacted = _PROMPT_INJECTION_RE.sub("[REDACTED_INJECTION]", ascii_clean)
    return redacted[:120]


def _extract_rdn_field(rdn_tuple: tuple, field_name: str = "commonName") -> str:
    """Extract and sanitize a Distinguished Name field from X.509 metadata."""
    if not rdn_tuple:
        return "UNKNOWN"
    for rdn in rdn_tuple:
        for key, value in rdn:
            if key == field_name:
                return sanitize_x509_field(str(value))
    return "UNKNOWN"


def _decode_der_certificate(der_bytes: bytes | None) -> dict:
    """Decode raw DER certificate bytes into an X.509 metadata dictionary."""
    if not der_bytes:
        return {}
    pem_text = ssl.DER_cert_to_PEM_cert(der_bytes)
    tmp_path = ""
    try:
        fd, tmp_path = tempfile.mkstemp(prefix="ndb_cert_", suffix=".pem")
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(pem_text)
        return ssl._ssl._test_decode_cert(tmp_path)  # type: ignore[attr-defined]
    except Exception:
        return {}
    finally:
        if tmp_path and os.path.exists(tmp_path):
            os.unlink(tmp_path)


def _parse_cert_days_remaining(cert_dict: dict) -> int | None:
    """Compute integer days until X.509 certificate expiration in UTC."""
    not_after_raw = cert_dict.get("notAfter")
    if not not_after_raw:
        return None
    expiry_dt = datetime.strptime(not_after_raw, "%b %d %H:%M:%S %Y %Z").replace(
        tzinfo=timezone.utc
    )
    return (expiry_dt - datetime.now(timezone.utc)).days


def audit_tls_endpoint(
    target_ip: str,
    port: int,
    policy: ScopePolicy,
    server_hostname: str | None = None,
    timeout: float = DEFAULT_TLS_TIMEOUT_SEC,
) -> TlsFinding:
    """Audit an authorized TLS endpoint for protocol and X.509 hygiene."""
    validated_addr = assert_target_authorized(target_ip, policy)
    ip_str = str(validated_addr)

    if not (1 <= port <= 65535):
        raise ValueError(f"Invalid TCP port number: {port}")

    bounded_timeout = max(0.5, min(float(timeout), 5.0))
    sni_name = server_hostname.strip() if server_hostname else ip_str

    ca_verified = False
    try:
        strict_ctx = ssl.create_default_context()
        with socket.create_connection((ip_str, port), timeout=bounded_timeout) as raw_sock:
            with strict_ctx.wrap_socket(raw_sock, server_hostname=sni_name) as tls_sock:
                ca_verified = True
                tls_version = tls_sock.version() or "UNKNOWN"
                cipher_info = tls_sock.cipher()
                cipher_name = cipher_info[0] if cipher_info else "UNKNOWN"
                cert = tls_sock.getpeercert() or {}
    except ssl.SSLCertVerificationError:
        ca_verified = False
        inspect_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        inspect_ctx.check_hostname = False
        inspect_ctx.verify_mode = ssl.CERT_NONE
        try:
            with socket.create_connection((ip_str, port), timeout=bounded_timeout) as raw_sock:
                with inspect_ctx.wrap_socket(raw_sock, server_hostname=sni_name) as tls_sock:
                    tls_version = tls_sock.version() or "UNKNOWN"
                    cipher_info = tls_sock.cipher()
                    cipher_name = cipher_info[0] if cipher_info else "UNKNOWN"
                    cert = _decode_der_certificate(tls_sock.getpeercert(binary_form=True))
        except (TimeoutError, socket.timeout):
            return TlsFinding(
                ip_str, port, "TIMEOUT", "NONE", "UNKNOWN", "UNKNOWN",
                None, False, "WARN", "T1557", "OWASP-CWE-400",
                f"TLS handshake timed out after {bounded_timeout}s (possible tarpit)",
            )
        except OSError as exc:
            return TlsFinding(
                ip_str, port, "ERROR", "NONE", "UNKNOWN", "UNKNOWN",
                None, False, "WARN", "T1557", "NIST-SC-8",
                f"TLS inspection failed ({exc.__class__.__name__})",
            )
    except (TimeoutError, socket.timeout):
        return TlsFinding(
            ip_str, port, "TIMEOUT", "NONE", "UNKNOWN", "UNKNOWN",
            None, False, "WARN", "T1557", "OWASP-CWE-400",
            f"TLS handshake timed out after {bounded_timeout}s (possible tarpit)",
        )
    except (ssl.SSLError, OSError) as exc:
        return TlsFinding(
            ip_str, port, "NON_TLS_OR_CLOSED", "NONE", "UNKNOWN", "UNKNOWN",
            None, False, "PASS", "T1557", "NIST-SC-8",
            f"No active TLS listener on {port}/tcp ({exc.__class__.__name__})",
        )

    subject_cn = _extract_rdn_field(cert.get("subject", ()))
    issuer_cn = _extract_rdn_field(cert.get("issuer", ()))
    days_remaining = _parse_cert_days_remaining(cert)

    weak_cipher = any(tok in cipher_name.upper() for tok in WEAK_CIPHER_TOKENS)
    if tls_version not in APPROVED_TLS_VERSIONS or weak_cipher:
        return TlsFinding(
            ip_str, port, tls_version, cipher_name, subject_cn, issuer_cn,
            days_remaining, ca_verified, "FAIL", "T1557", "NIST-SC-8",
            f"Weak TLS/cipher negotiated on {port}/tcp ({tls_version} / {cipher_name})",
        )

    if days_remaining is not None and days_remaining < 0:
        return TlsFinding(
            ip_str, port, tls_version, cipher_name, subject_cn, issuer_cn,
            days_remaining, ca_verified, "FAIL", "T1557", "NIST-SC-13",
            f"Expired X.509 certificate on {port}/tcp (expired {abs(days_remaining)}d ago; CN='{subject_cn}')",
        )

    if not ca_verified or (days_remaining is not None and days_remaining <= EXPIRY_WARN_DAYS):
        reason = (
            f"Untrusted/self-signed X.509 certificate (expires in {days_remaining}d)"
            if not ca_verified
            else f"Certificate expires in {days_remaining} days"
        )
        return TlsFinding(
            ip_str, port, tls_version, cipher_name, subject_cn, issuer_cn,
            days_remaining, ca_verified, "WARN", "T1557", "NIST-SC-13",
            f"{reason} on {port}/tcp ({tls_version}, {cipher_name}, CN='{subject_cn}')",
        )

    return TlsFinding(
        ip_str, port, tls_version, cipher_name, subject_cn, issuer_cn,
        days_remaining, ca_verified, "PASS", "T1557", "NIST-SC-13",
        f"Hardened {tls_version} ({cipher_name}) verified on {port}/tcp (CN='{subject_cn}')",
    )
