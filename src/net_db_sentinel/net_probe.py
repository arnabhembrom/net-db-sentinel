"""Deterministic TCP Port, Banner & Cleartext Protocol Auditor.

Performs authorized, resource-bounded TCP connect probes, sanitizes remote
service banners against log injection, and flags cleartext protocols.

Frameworks & Controls:
    - PTES / NIST SP 800-53 (AC-3): Enforces verified RoE target scope first
    - NIST SP 800-53 (CM-7 & SC-8): Least functionality & transmission confidentiality
    - MITRE ATT&CK (T1046 & T1040): Network Service Discovery & Cleartext Sniffing Risk
    - OWASP Secure Coding (CWE-20, CWE-117, CWE-400): Input, log & resource bounds
"""

from __future__ import annotations

import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass

from .scope_guard import ScopePolicy, assert_target_authorized

# Resource & security bounds (CWE-400 / CWE-117)
MAX_CONCURRENT_WORKERS: int = 16
DEFAULT_TIMEOUT_SEC: float = 1.5
MAX_BANNER_BYTES: int = 512

# Default baseline port profile for Linux servers & common cleartext services
DEFAULT_AUDIT_PORTS: tuple[int, ...] = (
    21,    # FTP (Cleartext)
    22,    # SSH
    23,    # Telnet (Cleartext)
    25,    # SMTP
    53,    # DNS
    80,    # HTTP (Cleartext)
    110,   # POP3 (Cleartext)
    143,   # IMAP (Cleartext)
    443,   # HTTPS
    445,   # SMB
    3389,  # RDP
    4444,  # Common rogue listener / reverse shell port
    8080,  # Alternate HTTP (Cleartext)
)

# Ports transmitting credentials/payloads without transport encryption (NIST SC-8)
CLEARTEXT_PORTS: dict[int, str] = {
    21: "FTP",
    23: "Telnet",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    8080: "HTTP-Alt",
}

WELL_KNOWN_SERVICES: dict[int, str] = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    80: "http",
    110: "pop3",
    143: "imap",
    443: "https",
    445: "smb",
    3389: "rdp",
    4444: "custom-listener",
    8080: "http-alt",
}


@dataclass(frozen=True)
class PortFinding:
    """Immutable telemetry record for a single probed TCP port."""

    target_ip: str
    port: int
    protocol: str
    state: str          # OPEN | CLOSED | FILTERED
    service: str
    banner: str
    status: str         # PASS | WARN | FAIL
    mitre_id: str
    control_ref: str
    details: str


def sanitize_banner(raw_bytes: bytes) -> str:
    """Sanitize remote TCP banner bytes to prevent log/CSV injection (CWE-117).

    Strips ANSI escape sequences, control characters, newlines, and commas
    that could corrupt terminal output or forge CSV telemetry fields.

    Args:
        raw_bytes: Raw bytes read from socket (capped at MAX_BANNER_BYTES).

    Returns:
        Clean, single-line printable ASCII string.
    """
    clipped = raw_bytes[:MAX_BANNER_BYTES]
    decoded = clipped.decode("ascii", errors="replace")
    # Keep strictly printable ASCII (0x20..0x7E) and replace CSV commas
    cleaned = "".join(ch if 0x20 <= ord(ch) <= 0x7E else " " for ch in decoded)
    cleaned = cleaned.replace(",", ";")
    return " ".join(cleaned.split())[:200]


def _grab_banner(sock: socket.socket, target_ip: str, port: int) -> str:
    """Attempt server-first banner read, falling back to safe HTTP HEAD probe."""
    sock.settimeout(DEFAULT_TIMEOUT_SEC)
    try:
        initial = sock.recv(MAX_BANNER_BYTES)
        if initial:
            return sanitize_banner(initial)
    except TimeoutError:
        pass
    except OSError:
        return ""

    # Client-first probe strictly for HTTP-like ports
    if port in (80, 8080, 8000, 8888):
        try:
            probe = f"HEAD / HTTP/1.0\r\nHost: {target_ip}\r\nUser-Agent: net-db-sentinel/0.1\r\n\r\n".encode("ascii")
            sock.sendall(probe)
            reply = sock.recv(MAX_BANNER_BYTES)
            return sanitize_banner(reply)
        except OSError:
            return ""

    return ""


def probe_single_port(
    target_ip: str,
    port: int,
    policy: ScopePolicy,
    timeout: float = DEFAULT_TIMEOUT_SEC,
) -> PortFinding:
    """Probe one authorized TCP port and classify its security posture.

    Args:
        target_ip: Target IPv4/IPv6 string.
        port: TCP port integer (1..65535).
        policy: Verified ScopePolicy enforcing RoE boundaries.
        timeout: Bounded socket timeout in seconds (CWE-400).

    Returns:
        PortFinding dataclass describing state, banner, and compliance status.

    Raises:
        ValueError: If port number is outside valid TCP range 1..65535.
        ScopeViolationError: If target_ip violates the RoE allowlist.
    """
    # Always re-verify RoE scope before opening a socket (Defense in Depth)
    validated_addr = assert_target_authorized(target_ip, policy)
    ip_str = str(validated_addr)

    if not (1 <= port <= 65535):
        raise ValueError(f"Invalid TCP port number: {port}")

    bounded_timeout = max(0.2, min(float(timeout), 5.0))
    service_name = WELL_KNOWN_SERVICES.get(port, "unknown")

    try:
        with socket.create_connection((ip_str, port), timeout=bounded_timeout) as sock:
            banner = _grab_banner(sock, ip_str, port)
    except ConnectionRefusedError:
        return PortFinding(
            target_ip=ip_str,
            port=port,
            protocol="tcp",
            state="CLOSED",
            service=service_name,
            banner="",
            status="PASS",
            mitre_id="T1046",
            control_ref="NIST-CM-7",
            details=f"Port {port}/tcp closed (RST received)",
        )
    except (TimeoutError, socket.timeout):
        return PortFinding(
            target_ip=ip_str,
            port=port,
            protocol="tcp",
            state="FILTERED",
            service=service_name,
            banner="",
            status="PASS",
            mitre_id="T1046",
            control_ref="NIST-SC-7",
            details=f"Port {port}/tcp filtered (no response within {bounded_timeout}s)",
        )
    except OSError as exc:
        return PortFinding(
            target_ip=ip_str,
            port=port,
            protocol="tcp",
            state="FILTERED",
            service=service_name,
            banner="",
            status="PASS",
            mitre_id="T1046",
            control_ref="NIST-SC-7",
            details=f"Port {port}/tcp unreachable ({exc.__class__.__name__})",
        )

    # Port is OPEN: evaluate cleartext exposure vs. standard encrypted/expected service
    if port in CLEARTEXT_PORTS:
        proto_label = CLEARTEXT_PORTS[port]
        return PortFinding(
            target_ip=ip_str,
            port=port,
            protocol="tcp",
            state="OPEN",
            service=service_name,
            banner=banner,
            status="FAIL",
            mitre_id="T1040",
            control_ref="NIST-SC-8",
            details=f"Cleartext {proto_label} service exposed on {port}/tcp (banner='{banner}')",
        )

    return PortFinding(
        target_ip=ip_str,
        port=port,
        protocol="tcp",
        state="OPEN",
        service=service_name,
        banner=banner,
        status="WARN" if port == 4444 else "PASS",
        mitre_id="T1046",
        control_ref="NIST-CM-7",
        details=f"Open {service_name} listener on {port}/tcp (banner='{banner}')",
    )


def scan_target_ports(
    target_ip: str,
    policy: ScopePolicy,
    ports: tuple[int, ...] = DEFAULT_AUDIT_PORTS,
    timeout: float = DEFAULT_TIMEOUT_SEC,
) -> list[PortFinding]:
    """Scan an authorized target across a bounded set of TCP ports concurrently.

    Args:
        target_ip: Target IPv4/IPv6 string.
        policy: Verified ScopePolicy instance.
        ports: Tuple of TCP ports to audit.
        timeout: Per-socket timeout in seconds.

    Returns:
        Deterministic, port-sorted list of PortFinding objects.
    """
    assert_target_authorized(target_ip, policy)
    unique_ports = tuple(sorted(set(ports)))
    findings: list[PortFinding] = []

    with ThreadPoolExecutor(max_workers=MAX_CONCURRENT_WORKERS) as executor:
        future_map = {
            executor.submit(probe_single_port, target_ip, port, policy, timeout): port
            for port in unique_ports
        }
        for future in as_completed(future_map):
            findings.append(future.result())

    return sorted(findings, key=lambda item: item.port)
