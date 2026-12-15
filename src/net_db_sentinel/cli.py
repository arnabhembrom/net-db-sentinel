"""Unified Command-Line Interface for `net-db-sentinel`.

Orchestrates RoE scope verification, TCP/banner probing, TLS/X.509 auditing,
database wire exposure scanning, SHA-256 baseline signing, and drift diffing.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path

from .db_probe import scan_database_exposure
from .drift_engine import (
    BaselineIntegrityError,
    compute_drift_deltas,
    export_telemetry_csv,
    load_verified_baseline,
    normalize_findings,
    save_signed_baseline,
)
from .net_probe import DEFAULT_AUDIT_PORTS, scan_target_ports
from .scope_guard import ScopeViolationError, verify_and_load_policy
from .tls_auditor import audit_tls_endpoint

DEFAULT_TLS_PORTS: tuple[int, ...] = (443, 8443)

def build_parser() -> argparse.ArgumentParser:
    """Construct the CLI argument parser for net-db-sentinel."""
    parser = argparse.ArgumentParser(
        prog="net-db-sentinel",
        description="Governance-Bounded Attack-Surface, TLS & Database Drift Auditor",
    )
    parser.add_argument("--version", action="version", version="net-db-sentinel v1.0.0 | Author: Arnab Hembrom (@arnabhembrom)")
    parser.add_argument("--target", required=True, help="Authorized target IPv4/IPv6 address")
    parser.add_argument("--sni", default=None, help="Optional SNI hostname for TLS checks")
    parser.add_argument("--tls-ports", default="443,8443", help="Comma-separated TLS ports")
    parser.add_argument("--save-baseline", action="store_true", help="Save SHA-256 signed baseline")
    parser.add_argument("--compare-baseline", action="store_true", help="Compare against signed baseline")
    parser.add_argument("--baseline-dir", default="baselines", help="Relative baseline directory")
    parser.add_argument("--export-csv", default=None, help="Optional relative CSV output path")
    parser.add_argument("--json-summary", action="store_true", help="Emit compact JSON summary")
    return parser

def main(argv: list[str] | None = None) -> int:
    """Execute an authorized net-db-sentinel audit run."""
    args = build_parser().parse_args(argv)
    project_root = Path(".").resolve()

    try:
        policy = verify_and_load_policy(
            project_root / "configs/authorized_targets.json",
            project_root / "configs/authorized_targets.sha256",
            project_root,
        )
        tls_ports = tuple(int(p.strip()) for p in args.tls_ports.split(",") if p.strip())

        port_res = scan_target_ports(args.target, policy, ports=DEFAULT_AUDIT_PORTS)
        tls_res = [
            audit_tls_endpoint(args.target, p, policy, server_hostname=args.sni)
            for p in sorted(set(tls_ports))
        ]
        db_res = scan_database_exposure(args.target, policy)
        events = normalize_findings(port_res, tls_res, db_res)

        if not args.json_summary:
            print("net-db-sentinel v1.0.0 | Author: Samudra Hembrom (@samudrahembrom) | Authorized Use Only")

        if args.export_csv:
            out_csv = export_telemetry_csv(events, project_root / args.export_csv, project_root)
            if not args.json_summary:
                print(f"[INFO] Exported formula-safe CSV telemetry -> {out_csv}")

        if args.save_baseline:
            b_path, digest = save_signed_baseline(
                args.target, events, project_root / args.baseline_dir, project_root
            )
            if not args.json_summary:
                print(f"[PASS] Saved signed baseline -> {b_path} (SHA256: {digest[:16]}...)")

        deltas = []
        if args.compare_baseline:
            b_map = load_verified_baseline(
                args.target, project_root / args.baseline_dir, project_root
            )
            deltas = compute_drift_deltas(b_map, events)

        if args.json_summary:
            print(json.dumps({
                "target": args.target,
                "total_checks": len(events),
                "drift_count": len(deltas),
                "deltas": [asdict(d) for d in deltas],
            }, indent=2))
        else:
            pass_c = sum(1 for e in events if e.status == "PASS")
            warn_c = sum(1 for e in events if e.status == "WARN")
            fail_c = sum(1 for e in events if e.status == "FAIL")
            print(f"[SUMMARY] Target={args.target} | Total={len(events)} | PASS={pass_c} WARN={warn_c} FAIL={fail_c}")
            if args.compare_baseline:
                print(f"[DRIFT] Detected {len(deltas)} state change(s) against signed baseline")
                for d in deltas:
                    print(f"  -> [{d.severity}] {d.drift_type} ({d.mitre_id}): {d.details}")

        return 1 if any(e.status == "FAIL" for e in events) or any(d.severity == "FAIL" for d in deltas) else 0

    except (ScopeViolationError, BaselineIntegrityError, ValueError, FileNotFoundError) as exc:
        print(f"[BLOCKED/ERROR] {exc}", file=sys.stderr)
        return 2

if __name__ == "__main__":
    raise SystemExit(main())
