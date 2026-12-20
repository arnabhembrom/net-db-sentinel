# `net-db-sentinel` (`v1.0.0`)

[![DOI](https://zenodo.org/badge/github/1497550807.svg)](https://doi.org/10.5281/zenodo.25427958)

**Governance-Bounded External Attack-Surface, TLS/X.509 & Database Exposure Drift Auditor**  
**Author:** Arnab Hembrom (`@arnabhembrom`) | **License:** MIT

`net-db-sentinel` is a zero-dependency Python 3 security sensor designed to audit external TCP services, `TLS 1.2/1.3` & X.509 certificate hygiene, and relational/NoSQL database wire exposure (`PostgreSQL`, `MySQL/MariaDB`, `Redis`, `MongoDB`) under a cryptographically enforced Rules-of-Engagement (`RoE`) boundary. It signs known-good baselines with `SHA-256` (`NIST SP 800-53 SI-7`) and exports token-compressed drift deltas (`CSV` and `JSON`) for autonomous local AI SOC agents.

> **Authorized Use Only:** This tool enforces a mandatory `SHA-256` signed CIDR allowlist (`configs/authorized_targets.json`). Run only against networks and lab systems you own or have explicit written authorization to audit.

---

## System Architecture

```mermaid
flowchart TD
    A[CLI Entrypoint: cli.py] --> B{scope_guard.py<br/>SHA-256 RoE CIDR Gate}
    B -- Out of Scope --> X[BLOCKED: ScopeViolationError]
    B -- Authorized --> C[net_probe.py<br/>13 High-Risk TCP Ports]
    B -- Authorized --> D[tls_auditor.py<br/>TLS 1.2/1.3 & DER X.509]
    B -- Authorized --> E[db_probe.py<br/>Postgres / MySQL / Redis / Mongo]
    C & D & E --> F[Sanitization Layer<br/>OWASP LLM01 & CWE-117]
    F --> G[drift_engine.py<br/>SHA-256 Signed Baseline & Diff]
    G --> H[Token-Compressed CSV & JSON<br/>Ready for Local Ollama SLM]
```

## Key Capabilities
* **Cryptographic `RoE` Scope Guardrail (`scope_guard.py`):** Verifies `configs/authorized_targets.json` against `authorized_targets.sha256` before opening any socket (`NIST AC-3`, `OWASP CWE-22`, `CWE-353`).
* **Bounded TCP & Cleartext Service Probe (`net_probe.py`):** Audits 13 high-risk ports (`21`, `22`, `23`, `25`, `53`, `80`, `110`, `139`, `143`, `445`, `3389`, `5900`, `8080`) with strict `1.0s` timeouts and `<= 512-byte` banner sanitization (`MITRE T1046`, `CWE-400`).
* **Two-Stage TLS & X.509 Auditor (`tls_auditor.py`):** Enforces `TLSv1.2`/`TLSv1.3` only (`NIST SP 800-52 Rev. 2`), decodes untrusted/self-signed binary DER certificates, defeats slow-handshake tarpits (`2.0s` cutoff), and redacts indirect LLM prompt injections inside certificate fields (`OWASP LLM01`, `CWE-117`).
* **Zero-Driver Database Wire Auditor (`db_probe.py`):** Speaks native read-only wire handshakes (`PostgreSQL SSLRequest`, `MySQL HandshakeV10`, `Redis RESP PING`, `MongoDB` external socket check) without heavy third-party drivers (`MITRE T1190`, `T1040`, `NIST SC-8`).
* **SHA-256 Signed Baseline & Drift Engine (`drift_engine.py`):** Detects `NEW_OPEN_PORT`, `DB_EXPOSURE_DRIFT`, `TLS_POSTURE_DRIFT`, and baseline tampering (`BaselineIntegrityError`), exporting `CWE-117` formula-safe CSVs and compact JSON deltas.

---

## Verification & Live Telemetry Screenshots

### 1. CLI Version & Security Unit Test Suite (`5/5 OK`)
![CLI Version & Unit Tests](docs/images/unit_tests_and_cli.png)

### 2. Live Signed Baseline Verification & SHA-256 Tamper Guard (`CWE-353`)
![Signed Baseline & Tamper Guard](docs/images/drift_and_tamper_guard.png)

## Quick-Start User Instructions

### 1. Prerequisites & Installation
* **Requirements:** Python `3.10+` (uses Python standard library only — zero external `pip` dependencies required).

```bash
git clone https://github.com
cd net-db-sentinel
python3 -m unittest discover -s tests -v
```

### 2. Configure Your Authorized Target Scope (`RoE`)
Edit `configs/authorized_targets.json` with your authorized CIDR range(s), then regenerate its companion `SHA-256` checksum so `scope_guard.py` unlocks scanning:

```bash
sha256sum configs/authorized_targets.json > configs/authorized_targets.sha256
```

### 3. Capture a Cryptographically Signed Baseline (Once per Target)
Run this once when onboarding a hardened server (or after an approved maintenance window) to save `baselines/<target>_baseline.json` + `.sha256`:

```bash
PYTHONPATH=src python3 -m net_db_sentinel.cli --target 192.168.56.20 --save-baseline
```

### 4. Continuous Drift Auditing & Telemetry Export
Compare live network, TLS, and database posture against your signed baseline and export formula-safe `CSV` or token-compressed `JSON`:

```bash
# Human-readable summary + drift check
PYTHONPATH=src python3 -m net_db_sentinel.cli --target 192.168.56.20 --compare-baseline

# Export formula-safe CSV + compact JSON delta report for AI triage agents
PYTHONPATH=src python3 -m net_db_sentinel.cli \
  --target 192.168.56.20 \
  --compare-baseline \
  --export-csv samples/latest_audit.csv \
  --json-summary
```

---

## Repository Structure

```text
net-db-sentinel/
├── configs/                  # SHA-256 signed Rules-of-Engagement (RoE) CIDR policy
├── docs/
│   ├── METHODOLOGY.md        # Threat model, NIST/MITRE/OWASP controls & bypass boundaries
│   ├── BENCHMARKS.md         # Dual-Hat two-VM latency & detection benchmarks
│   └── LAB_JOURNAL.md        # Chronological engineering & adversarial testing log
├── samples/                  # Reproducible clean baseline CSV & JSON telemetry outputs
├── src/net_db_sentinel/
│   ├── scope_guard.py        # Cryptographic RoE allowlist & path-containment gate
│   ├── net_probe.py          # Bounded TCP port & banner sanitizer
│   ├── tls_auditor.py        # Two-stage TLS 1.2/1.3 & DER X.509 certificate auditor
│   ├── db_probe.py           # Zero-driver PostgreSQL, MySQL, Redis & MongoDB wire probe
│   ├── drift_engine.py       # SHA-256 baseline signer, drift differ & CSV/JSON exporter
│   └── cli.py                # Unified command-line interface
├── tests/                    # Automated unittest security & regression suite
├── LICENSE                   # MIT License
└── pyproject.toml            # Standard PEP 621 Python package configuration
```

---

## Documentation & Research Context
* **[Methodology & Threat Model (`docs/METHODOLOGY.md`)](docs/METHODOLOGY.md):** Covers the 6-vector network/TLS/database/AI-triage threat model and cross-layer bypass boundaries.
* **[Empirical Benchmarks (`docs/BENCHMARKS.md`)](docs/BENCHMARKS.md):** Full latency, prompt-injection sanitization, tarpit resilience, and token-compression benchmarks.
* **Companion Sensors in the Ecosystem:** [`sec-audit-lab`](https://github.com) (Linux host posture sensor) and `runtime-watchdog` (kernel `auditd` syscall monitor).

---

## Author & Attribution

* **Author:** Arnab Hembrom
* **Project:** Neuro-Symbolic Autonomous Cyber Defense & Purple-Team Research Stack (Layer 2: Network, TLS & Database Exposure Sentinel)
* **License:** Released under the [MIT License](LICENSE).

