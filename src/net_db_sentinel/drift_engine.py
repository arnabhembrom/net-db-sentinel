"""Deterministic Attack-Surface Baseline & Cryptographic Drift Correlation Engine.

Unifies findings across TCP/banner probes, TLS/X.509 audits, and database wire
handshakes into a canonical schema, signs baselines with SHA-256 (NIST SI-7),
and computes token-compressed state deltas for AI triage agents.

Frameworks & Controls:
    - NIST SP 800-53 (CM-2, CM-3, SI-7, AU-3): Baselines, drift & integrity checks
    - MITRE ATT&CK (T1562.004, T1571, T1046): Impair Defenses & Non-Standard Ports
    - OWASP Secure Coding (CWE-22, CWE-117, CWE-353): Path, CSV & integrity safety
"""

from __future__ import annotations

import csv
import hashlib
import json
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path

from .db_probe import DbFinding
from .net_probe import PortFinding
from .tls_auditor import TlsFinding

class BaselineIntegrityError(RuntimeError):
    """Raised when a baseline JSON file fails SHA-256 verification (CWE-353)."""

@dataclass(frozen=True)
class SentinelEvent:
    """Canonical normalized telemetry record across all network/TLS/DB probes."""

    target_ip: str
    layer: str          # tcp | tls | db
    port: int
    service_or_engine: str
    state: str
    status: str         # PASS | WARN | FAIL
    mitre_id: str
    control_ref: str
    fingerprint: str
    details: str

@dataclass(frozen=True)
class DriftEvent:
    """Deterministic state-change delta between verified baseline and current scan."""

    target_ip: str
    layer: str
    port: int
    drift_type: str
    severity: str
    mitre_id: str
    control_ref: str
    baseline_state: str
    current_state: str
    details: str

def _safe_csv_cell(value: object) -> str:
    """Prevent CSV formula injection (CWE-117) by neutralizing leading trigger chars."""
    text = str(value).replace("\n", " ").replace("\r", " ").strip()
    if text and text[0] in ("=", "+", "-", "@", "\t"):
        return "'" + text
    return text

def _resolve_contained_path(target_path: Path, project_root: Path) -> Path:
    """Ensure output/baseline paths stay strictly inside project_root (CWE-22)."""
    root_resolved = project_root.resolve()
    resolved = target_path.resolve()
    if resolved != root_resolved and root_resolved not in resolved.parents:
        raise ValueError(f"Path traversal blocked outside project root: {resolved}")
    return resolved

def normalize_findings(
    port_findings: list[PortFinding],
    tls_findings: list[TlsFinding],
    db_findings: list[DbFinding],
) -> list[SentinelEvent]:
    """Normalize heterogeneous sensor outputs into sorted SentinelEvent records."""
    events: list[SentinelEvent] = []
    for item in port_findings:
        fp = f"{item.state}|{item.status}|{item.service}|{item.banner}"
        events.append(
            SentinelEvent(
                item.target_ip, "tcp", item.port, item.service, item.state,
                item.status, item.mitre_id, item.control_ref, fp, item.details,
            )
        )
    for item in tls_findings:
        fp = f"{item.tls_version}|{item.status}|{item.cipher_name}|{item.subject_cn}|{item.ca_verified}"
        events.append(
            SentinelEvent(
                item.target_ip, "tls", item.port, "tls-endpoint", item.tls_version,
                item.status, item.mitre_id, item.control_ref, fp, item.details,
            )
        )
    for item in db_findings:
        fp = f"{item.state}|{item.status}|tls={item.tls_supported}|auth={item.auth_required}|{item.banner}"
        events.append(
            SentinelEvent(
                item.target_ip, "db", item.port, item.engine, item.state,
                item.status, item.mitre_id, item.control_ref, fp, item.details,
            )
        )
    return sorted(events, key=lambda e: (e.layer, e.port))

def save_signed_baseline(
    target_ip: str,
    events: list[SentinelEvent],
    baseline_dir: Path,
    project_root: Path,
) -> tuple[Path, str]:
    """Persist a canonical JSON baseline and companion SHA-256 digest (NIST SI-7)."""
    safe_dir = _resolve_contained_path(baseline_dir, project_root)
    safe_dir.mkdir(parents=True, exist_ok=True)
    safe_name = target_ip.replace(":", "_").replace(".", "_")
    json_path = _resolve_contained_path(safe_dir / f"{safe_name}_baseline.json", project_root)
    sha_path = _resolve_contained_path(safe_dir / f"{safe_name}_baseline.sha256", project_root)

    payload = {
        "schema_version": "1.0.0",
        "captured_utc": datetime.now(timezone.utc).isoformat(),
        "target_ip": target_ip,
        "events": [asdict(ev) for ev in events],
    }
    raw_bytes = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
    digest = hashlib.sha256(raw_bytes).hexdigest()

    json_path.write_bytes(raw_bytes)
    sha_path.write_text(f"{digest}  {json_path.name}\n", encoding="utf-8")
    return json_path, digest

def load_verified_baseline(
    target_ip: str,
    baseline_dir: Path,
    project_root: Path,
) -> dict[tuple[str, int], dict]:
    """Load and cryptographically verify a saved baseline before diffing (CWE-353)."""
    safe_dir = _resolve_contained_path(baseline_dir, project_root)
    safe_name = target_ip.replace(":", "_").replace(".", "_")
    json_path = _resolve_contained_path(safe_dir / f"{safe_name}_baseline.json", project_root)
    sha_path = _resolve_contained_path(safe_dir / f"{safe_name}_baseline.sha256", project_root)

    if not json_path.is_file() or not sha_path.is_file():
        raise FileNotFoundError(f"Missing baseline or SHA-256 checksum for {target_ip} in {safe_dir}")

    expected_hash = sha_path.read_text(encoding="utf-8").strip().split()[0].lower()
    actual_hash = hashlib.sha256(json_path.read_bytes()).hexdigest().lower()
    if actual_hash != expected_hash:
        raise BaselineIntegrityError(
            f"Baseline integrity violation for {target_ip}: expected {expected_hash}, got {actual_hash}"
        )

    data = json.loads(json_path.read_text(encoding="utf-8"))
    return {(ev["layer"], int(ev["port"])): ev for ev in data.get("events", [])}

def compute_drift_deltas(
    baseline_map: dict[tuple[str, int], dict],
    current_events: list[SentinelEvent],
) -> list[DriftEvent]:
    """Compute deterministic security state deltas between baseline and current scan."""
    deltas: list[DriftEvent] = []
    for cur in current_events:
        prior = baseline_map.get((cur.layer, cur.port))
        if prior is None:
            if cur.state == "OPEN" or cur.status in ("WARN", "FAIL"):
                deltas.append(
                    DriftEvent(
                        cur.target_ip, cur.layer, cur.port, "NEW_UNBASELINED_SERVICE",
                        "FAIL" if cur.status == "FAIL" else "WARN",
                        "T1571", "NIST-CM-3", "NONE", cur.fingerprint,
                        f"New unbaselined {cur.layer.upper()} service on {cur.port}/tcp: {cur.details}",
                    )
                )
            continue

        if prior["fingerprint"] == cur.fingerprint:
            continue

        if cur.layer == "db" and cur.state == "OPEN":
            dtype, sev, mitre = "DB_EXPOSURE_DRIFT", "FAIL", "T1190"
        elif cur.layer == "tls" and cur.status in ("WARN", "FAIL"):
            dtype, sev, mitre = "TLS_POSTURE_DRIFT", cur.status, "T1557"
        elif prior["state"] != "OPEN" and cur.state == "OPEN":
            dtype, sev, mitre = "NEW_OPEN_PORT", "FAIL" if cur.status == "FAIL" else "WARN", "T1571"
        elif prior["state"] == "OPEN" and cur.state != "OPEN":
            dtype, sev, mitre = "SERVICE_CLOSED", "WARN", "T1562.004"
        else:
            dtype, sev, mitre = "BANNER_OR_STATUS_DRIFT", "FAIL" if cur.status == "FAIL" else "WARN", "T1046"

        deltas.append(
            DriftEvent(
                cur.target_ip, cur.layer, cur.port, dtype, sev, mitre, "NIST-CM-3",
                prior["fingerprint"], cur.fingerprint,
                f"Drift on {cur.layer.upper()} {cur.port}/tcp: {cur.details}",
            )
        )
    return deltas

def export_telemetry_csv(events: list[SentinelEvent], out_path: Path, project_root: Path) -> Path:
    """Export normalized telemetry to a CWE-117 formula-safe CSV file."""
    safe_out = _resolve_contained_path(out_path, project_root)
    safe_out.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "target_ip", "layer", "port", "service_or_engine", "state",
        "status", "mitre_id", "control_ref", "fingerprint", "details",
    ]
    with safe_out.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        for ev in events:
            row = asdict(ev)
            writer.writerow({k: _safe_csv_cell(v) for k, v in row.items()})
    return safe_out
