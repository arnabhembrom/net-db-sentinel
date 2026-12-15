"""Deterministic Database Network Exposure & Encryption-in-Transit Auditor.

Performs authorized, zero-driver, read-only wire handshakes against common
relational and NoSQL database ports (PostgreSQL, MySQL/MariaDB, Redis, MongoDB)
to detect external interface exposure, unauthenticated access, and missing TLS.

Frameworks & Controls:
    - PTES / NIST SP 800-53 (AC-3): Enforces verified RoE target scope first
    - NIST SP 800-53 (AC-3, SC-7, SC-8): Auth enforcement, segmentation & TLS transit
    - MITRE ATT&CK (T1190 & T1040): Exploit Public-Facing App & Cleartext Sniffing
    - OWASP Database Security & CWE Top 25 (CWE-284, CWE-319, CWE-117, CWE-400)
    - OWASP LLM Top 10 (LLM01): Sanitizes database greetings against prompt injection
"""

from __future__ import annotations

import socket
import struct
from dataclasses import dataclass

from .scope_guard import ScopePolicy, assert_target_authorized
from .tls_auditor import sanitize_x509_field

DEFAULT_DB_TIMEOUT_SEC: float = 2.0
MAX_DB_REPLY_BYTES: int = 512
DEFAULT_DB_PORTS: dict[int, str] = {5432: "postgresql", 3306: "mysql", 6379: "redis", 27017: "mongodb"}
_PG_SSL_REQUEST: bytes = struct.pack("!II", 8, 80877103)
_MYSQL_CLIENT_SSL: int = 0x0800

@dataclass(frozen=True)
class DbFinding:
    """Immutable telemetry record for an audited database service port.

    Attributes:
        target_ip: Authorized IPv4/IPv6 target address.
        port: Audited TCP port number.
        engine: Identified database engine name.
        state: Socket reachability state (OPEN, CLOSED, or FILTERED).
        tls_supported: True if TLS-in-transit is enabled, False if disabled, None if unknown.
        auth_required: True if authentication is enforced, False if open, None if unknown.
        banner: Sanitized wire greeting or response string.
        status: Compliance verdict (PASS, WARN, or FAIL).
        mitre_id: Mapped MITRE ATT&CK technique identifier.
        control_ref: Mapped NIST SP 800-53 control identifier.
        details: Human-readable security finding summary.
    """

    target_ip: str
    port: int
    engine: str
    state: str
    tls_supported: bool | None
    auth_required: bool | None
    banner: str
    status: str
    mitre_id: str
    control_ref: str
    details: str

def _probe_postgresql(sock: socket.socket) -> tuple[bool | None, bool | None, str, str, str]:
    """Send PostgreSQL SSLRequest and classify TLS-in-transit support.

    Args:
        sock: Connected TCP socket to target port 5432.

    Returns:
        Tuple of (tls_supported, auth_required, banner, status, details).
    """
    sock.sendall(_PG_SSL_REQUEST)
    reply = sock.recv(16)
    if reply.startswith(b"S"):
        return True, True, "PostgreSQL-SSL-Supported", "WARN", "PostgreSQL 5432/tcp reachable externally (TLS supported; restrict bindIp/ufw)"
    if reply.startswith(b"N"):
        return False, None, "PostgreSQL-SSL-Disabled", "FAIL", "PostgreSQL 5432/tcp accepts cleartext connections (SSL disabled -> 'N')"
    banner = sanitize_x509_field(reply.decode("utf-8", errors="replace"))
    return None, None, banner or "UNKNOWN", "WARN", f"Unexpected service on PostgreSQL 5432/tcp (banner='{banner}')"

def _probe_mysql(sock: socket.socket) -> tuple[bool | None, bool | None, str, str, str]:
    """Parse MySQL HandshakeV10 server greeting for version and CLIENT_SSL flag.

    Args:
        sock: Connected TCP socket to target port 3306.

    Returns:
        Tuple of (tls_supported, auth_required, banner, status, details).
    """
    packet = sock.recv(MAX_DB_REPLY_BYTES)
    if len(packet) < 6:
        banner = sanitize_x509_field(packet.decode("utf-8", errors="replace"))
        return None, None, banner or "EMPTY", "WARN", f"Truncated greeting on MySQL 3306/tcp (banner='{banner}')"
    payload = packet[5:]
    nul_idx = payload.find(b"\x00")
    raw_version = payload[:nul_idx] if nul_idx != -1 else payload[:64]
    version_str = sanitize_x509_field(raw_version.decode("utf-8", errors="replace"))
    tls_flag: bool | None = None
    cap_offset = nul_idx + 1 + 4 + 8 + 1 if nul_idx != -1 else -1
    if cap_offset != -1 and len(payload) >= cap_offset + 2:
        cap_low = struct.unpack("<H", payload[cap_offset : cap_offset + 2])[0]
        tls_flag = bool(cap_low & _MYSQL_CLIENT_SSL)
    if tls_flag is False:
        return False, True, version_str, "FAIL", f"MySQL 3306/tcp exposed without CLIENT_SSL TLS support (version='{version_str}')"
    return tls_flag, True, version_str, "WARN", f"MySQL 3306/tcp reachable externally (TLS={tls_flag}, version='{version_str}')"

def _probe_redis(sock: socket.socket) -> tuple[bool | None, bool | None, str, str, str]:
    """Send read-only RESP PING command to verify Redis authentication enforcement.

    Args:
        sock: Connected TCP socket to target port 6379.

    Returns:
        Tuple of (tls_supported, auth_required, banner, status, details).
    """
    sock.sendall(b"PING\r\n")
    reply = sock.recv(MAX_DB_REPLY_BYTES)
    clean_reply = sanitize_x509_field(reply.decode("utf-8", errors="replace"))
    if reply.startswith(b"+PONG"):
        return False, False, clean_reply, "FAIL", "CRITICAL: Unauthenticated Redis exposed on 6379/tcp (+PONG without NOAUTH)"
    if b"NOAUTH" in reply or b"WRONGPASS" in reply:
        return False, True, clean_reply, "WARN", "Redis 6379/tcp reachable externally (auth required, bind strictly to 127.0.0.1)"
    return None, None, clean_reply or "UNKNOWN", "WARN", f"Unexpected response on Redis 6379/tcp (reply='{clean_reply}')"

def _probe_mongodb(sock: socket.socket) -> tuple[bool | None, bool | None, str, str, str]:
    """Detect externally reachable MongoDB socket (CIS MongoDB bindIp violation).

    Args:
        sock: Connected TCP socket to target port 27017.

    Returns:
        Tuple of (tls_supported, auth_required, banner, status, details).
    """
    return None, None, "MongoDB-Socket-Open", "WARN", "MongoDB 27017/tcp reachable externally (CIS violation: bind strictly to 127.0.0.1)"

def audit_database_port(target_ip: str, port: int, policy: ScopePolicy, timeout: float = DEFAULT_DB_TIMEOUT_SEC) -> DbFinding:
    """Audit a single authorized database port using read-only wire handshakes.

    Args:
        target_ip: Authorized IPv4/IPv6 target address.
        port: Database TCP port number (5432, 3306, 6379, 27017).
        policy: Verified ScopePolicy enforcing Rules-of-Engagement boundaries.
        timeout: Bounded socket timeout in seconds (clamped to 0.5..5.0s; CWE-400).

    Returns:
        DbFinding dataclass summarizing exposure, TLS transit, auth, and compliance status.

    Raises:
        ValueError: If port number is outside valid TCP range 1..65535.
        ScopeViolationError: If target_ip falls outside the verified RoE allowlist.
    """
    ip_str = str(assert_target_authorized(target_ip, policy))
    if not (1 <= port <= 65535):
        raise ValueError(f"Invalid TCP port number: {port}")
    bounded_timeout = max(0.5, min(float(timeout), 5.0))
    engine = DEFAULT_DB_PORTS.get(port, "custom-db")
    try:
        with socket.create_connection((ip_str, port), timeout=bounded_timeout) as sock:
            sock.settimeout(bounded_timeout)
            if port == 5432:
                tls_ok, auth_ok, banner, status, details = _probe_postgresql(sock)
            elif port == 3306:
                tls_ok, auth_ok, banner, status, details = _probe_mysql(sock)
            elif port == 6379:
                tls_ok, auth_ok, banner, status, details = _probe_redis(sock)
            else:
                tls_ok, auth_ok, banner, status, details = _probe_mongodb(sock)
    except ConnectionRefusedError:
        return DbFinding(ip_str, port, engine, "CLOSED", None, None, "", "PASS", "T1190", "NIST-SC-7", f"Database port {port}/tcp ({engine}) closed (RST received)")
    except (TimeoutError, socket.timeout, OSError) as exc:
        return DbFinding(ip_str, port, engine, "FILTERED", None, None, "", "PASS", "T1190", "NIST-SC-7", f"Database port {port}/tcp ({engine}) filtered/unreachable ({exc.__class__.__name__})")
    mitre_id = "T1040" if tls_ok is False and auth_ok is not False else "T1190"
    control_ref = "NIST-AC-3" if auth_ok is False else ("NIST-SC-8" if tls_ok is False else "NIST-SC-7")
    return DbFinding(ip_str, port, engine, "OPEN", tls_ok, auth_ok, banner, status, mitre_id, control_ref, details)

def scan_database_exposure(target_ip: str, policy: ScopePolicy, ports: tuple[int, ...] = tuple(DEFAULT_DB_PORTS.keys()), timeout: float = DEFAULT_DB_TIMEOUT_SEC) -> list[DbFinding]:
    """Audit all configured database ports on an authorized target deterministically.

    Args:
        target_ip: Authorized IPv4/IPv6 target address.
        policy: Verified ScopePolicy enforcing Rules-of-Engagement boundaries.
        ports: Tuple of database TCP ports to inspect.
        timeout: Bounded per-port socket timeout in seconds.

    Returns:
        Port-sorted list of DbFinding telemetry objects.

    Raises:
        ScopeViolationError: If target_ip falls outside the verified RoE allowlist.
    """
    assert_target_authorized(target_ip, policy)
    return [audit_database_port(target_ip, port, policy, timeout=timeout) for port in sorted(set(ports))]
