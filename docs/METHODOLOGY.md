# Methodology & Threat Model — `net-db-sentinel`

**Author:** Arnab Hembrom (`@arnabhembrom`)  
**Standards & Frameworks:** PTES, NIST SP 800-52 Rev. 2, NIST SP 800-53 (`AC-3`, `CM-2`, `CM-3`, `SC-7`, `SC-8`, `SC-13`, `SI-7`, `AU-3`), MITRE ATT&CK (`T1040`, `T1046`, `T1190`, `T1557`, `T1562.004`, `T1571`), OWASP Top 10 / CWE Top 25, OWASP LLM Top 10 (`LLM01`).

---

## 1. Architectural Pipeline
`net-db-sentinel` is a zero-dependency, governance-bounded external attack-surface, cryptographic transport, and database exposure auditor engineered to supply clean, token-compressed telemetry to autonomous SOC triage agents:

1. **Cryptographic Rules-of-Engagement Gate (`scope_guard.py`):** Verifies `configs/authorized_targets.json` against its companion `SHA-256` digest before opening any network socket (`NIST AC-3`, `OWASP CWE-22`, `CWE-353`).
2. **TCP & Cleartext Service Probe (`net_probe.py`):** Audits 13 high-risk TCP ports (`21`, `22`, `23`, `25`, `53`, `80`, `110`, `139`, `143`, `445`, `3389`, `5900`, `8080`) with bounded `1.0s` timeouts and `<= 512-byte` banner reads (`MITRE T1046`, `CWE-400`).
3. **Two-Stage TLS/SSL & X.509 Auditor (`tls_auditor.py`):** Performs strict CA-verified TLS handshakes followed by binary DER certificate decoding for untrusted/self-signed chains—enforcing `TLSv1.2`/`TLSv1.3` only (`NIST SP 800-52 Rev. 2`), checking UTC expiry, defending against slow-handshake tarpits (`2.0s` cutoff), and neutralizing indirect LLM prompt injections inside X.509 Distinguished Names (`OWASP LLM01`, `CWE-117`).
4. **Zero-Driver Database Wire Auditor (`db_probe.py`):** Executes read-only wire-level handshakes (`PostgreSQL SSLRequest`, `MySQL HandshakeV10`, `Redis RESP PING`, `MongoDB` external socket check) to detect missing TLS-in-transit (`NIST SC-8`) and unauthenticated database exposure (`MITRE T1190`, `NIST AC-3`).
5. **Cryptographic Baseline & Drift Engine (`drift_engine.py` + `cli.py`):** Normalizes all 19 checks into canonical `SentinelEvent` fingerprints, signs baselines with `SHA-256` (`NIST SI-7`), and emits compact `DriftEvent` deltas (`CSV` formula-safe + `JSON`).

---

## 2. Six-Vector Threat Model Covered

| # | Threat Vector | Framework Mapping | Mitigation Inside `net-db-sentinel` |
| :--- | :--- | :--- | :--- |
| **1** | **TLS Protocol Downgrade & Weak Ciphers** | `NIST SP 800-52`, `MITRE T1557`, `CWE-327` | Rejects `< TLSv1.2` and `RC4`/`3DES`/`NULL`/`EXPORT`/`MD5` ciphers (`FAIL`). |
| **2** | **Expired or Untrusted X.509 Chains** | `NIST SC-13`, `CWE-295` | Two-stage verified + binary DER parser checks UTC `notAfter` and trust chain. |
| **3** | **Cleartext Services & Unauthenticated DBs** | `MITRE T1190`, `T1040`, `NIST AC-3`, `SC-8` | Flags unencrypted Telnet/FTP/HTTP, PostgreSQL `'N'`, MySQL `CLIENT_SSL=0`, and Redis `+PONG`. |
| **4** | **Indirect Prompt Injection & CSV Poisoning** | `OWASP LLM01`, `CWE-117` | Strips ANSI/control bytes, replaces commas, redacts injection phrases, escapes `=+-@`. |
| **5** | **Slow-Handshake TLS Tarpit DoS** | `OWASP CWE-400` | Enforces strict bounded socket timeouts (`1.0s`–`2.0s`) and `512-byte` read caps. |
| **6** | **Attack-Surface Drift & Baseline Tampering** | `NIST CM-2`, `CM-3`, `SI-7`, `CWE-353` | Re-verifies `.sha256` before every diff (`BaselineIntegrityError`) and isolates state deltas. |

---

## 3. Known External Sensor Bypass Boundaries (Cross-Layer Justification)
As an external network probe, `net-db-sentinel` intentionally maintains strict scope boundaries and does **not** observe:
1. Unscanned ephemeral/high ports (`> 8444`) unless explicitly passed.
2. Outbound reverse shells (`MITRE T1059` / `T1071`) that open zero inbound listening sockets.
3. Localhost-only (`127.0.0.1`) privilege escalations or SSH local port forwards.
4. Sub-second port-knocking beacons occurring between scheduled scans.
5. C2 traffic tunneled over valid `TLSv1.3` HTTPS endpoints.

In the full neuro-symbolic defense stack, these five blind spots are closed via cross-layer correlation with **`sec-audit-lab`** (internal host configuration) and **`runtime-watchdog`** (kernel `auditd` syscall execution telemetry).
