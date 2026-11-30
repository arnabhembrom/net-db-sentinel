"""Cryptographic Rules-of-Engagement (RoE) Scope Guardrail.

Enforces deterministic network boundary checks before any active socket probe
is permitted to execute.

Frameworks & Controls:
    - PTES (Penetration Testing Execution Standard): Pre-Engagement Scope Lock
    - NIST SP 800-53 Rev. 5 (AC-3 / SC-7): Boundary & Access Enforcement
    - OWASP Secure Coding / CWE-20 & CWE-22: Strict Input & Path Validation
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
from dataclasses import dataclass
from pathlib import Path


class ScopeViolationError(PermissionError):
    """Raised when a target IP/host violates the signed RoE allowlist."""


class ScopeIntegrityError(RuntimeError):
    """Raised when authorized_targets.json fails SHA-256 verification."""


@dataclass(frozen=True)
class ScopePolicy:
    """Immutable, verified Rules-of-Engagement (RoE) network scope policy."""

    engagement_id: str
    authorized_by: str
    allowed_cidrs: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]
    allowed_hosts: tuple[ipaddress.IPv4Address | ipaddress.IPv6Address, ...]
    excluded_hosts: tuple[ipaddress.IPv4Address | ipaddress.IPv6Address, ...]
    policy_sha256: str


def verify_and_load_policy(
    policy_path: Path,
    checksum_path: Path,
    allowed_base_dir: Path,
) -> ScopePolicy:
    """Verify SHA-256 integrity and load the Rules-of-Engagement allowlist.

    Args:
        policy_path: Path to authorized_targets.json.
        checksum_path: Path to authorized_targets.sha256.
        allowed_base_dir: Trusted root directory (prevents CWE-22 path traversal).

    Returns:
        A validated, immutable ScopePolicy instance.

    Raises:
        ScopeIntegrityError: If path traversal is detected or SHA-256 mismatches.
    """
    resolved_base = allowed_base_dir.resolve()
    resolved_policy = policy_path.resolve()
    resolved_checksum = checksum_path.resolve()

    # CWE-22: Ensure policy and checksum files reside strictly inside trusted root
    if not (
        resolved_policy.is_relative_to(resolved_base)
        and resolved_checksum.is_relative_to(resolved_base)
    ):
        raise ScopeIntegrityError(
            "Path traversal detected: policy files must reside inside repository root."
        )

    if not resolved_policy.is_file() or not resolved_checksum.is_file():
        raise ScopeIntegrityError(
            "Missing authorized_targets.json or authorized_targets.sha256."
        )

    raw_bytes = resolved_policy.read_bytes()
    actual_hash = hashlib.sha256(raw_bytes).hexdigest()
    expected_hash = resolved_checksum.read_text(encoding="utf-8").strip().lower()

    if actual_hash != expected_hash:
        raise ScopeIntegrityError(
            f"SHA-256 mismatch on RoE policy (expected {expected_hash}, got {actual_hash})."
        )

    try:
        data = json.loads(raw_bytes.decode("utf-8"))
        allowed_cidrs = tuple(
            ipaddress.ip_network(cidr, strict=True)
            for cidr in data.get("allowed_cidrs", [])
        )
        allowed_hosts = tuple(
            ipaddress.ip_address(host) for host in data.get("allowed_hosts", [])
        )
        excluded_hosts = tuple(
            ipaddress.ip_address(host) for host in data.get("excluded_hosts", [])
        )
    except (ValueError, TypeError, json.JSONDecodeError) as exc:
        raise ScopeIntegrityError(f"Malformed RoE policy schema: {exc}") from exc

    return ScopePolicy(
        engagement_id=str(data.get("engagement_id", "UNSPECIFIED")),
        authorized_by=str(data.get("authorized_by", "UNSPECIFIED")),
        allowed_cidrs=allowed_cidrs,
        allowed_hosts=allowed_hosts,
        excluded_hosts=excluded_hosts,
        policy_sha256=actual_hash,
    )


def assert_target_authorized(
    target_ip: str, policy: ScopePolicy
) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Validate that a target IP is strictly permitted by the signed RoE policy.

    Args:
        target_ip: Candidate IPv4/IPv6 string (hostnames rejected to prevent DNS rebinding).
        policy: Verified ScopePolicy object.

    Returns:
        Parsed IPv4Address or IPv6Address object if authorized.

    Raises:
        ScopeViolationError: If IP is invalid, excluded, or outside allowed ranges.
    """
    # CWE-20: Strictly parse literal IP addresses (rejects unverified DNS names)
    try:
        addr = ipaddress.ip_address(target_ip.strip())
    except ValueError as exc:
        raise ScopeViolationError(
            f"Invalid or non-literal target address rejected: '{target_ip}'"
        ) from exc

    # Deny-list always overrides allow-list
    if addr in policy.excluded_hosts:
        raise ScopeViolationError(
            f"Target {addr} is explicitly excluded in RoE policy ({policy.engagement_id})."
        )

    in_host_list = addr in policy.allowed_hosts
    in_cidr_list = any(addr in net for net in policy.allowed_cidrs)

    if not (in_host_list or in_cidr_list):
        raise ScopeViolationError(
            f"Target {addr} is outside authorized RoE scope ({policy.engagement_id})."
        )

    return addr
