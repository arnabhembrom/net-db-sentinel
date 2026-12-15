# Engineering & Research Lab Journal — `net-db-sentinel`

**Author:** Arnab Hembrom (`@arnabhembrom`)  
**Testbed:** Ubuntu Desktop Scanner (`192.168.56.10`) $\rightarrow$ Hardened Ubuntu Target `seclab01` (`192.168.56.20`)  
**Academic & Certification Alignment:** Manipal Online MCA (*Cyber Law & Ethics*, *Ethical Hacking*) + IBM Cybersecurity Analyst Professional Certificate (*Course 5: Computer Networks & Network Security*, *Course 6: Database Vulnerabilities*)

---

## 2026-11-30 — Step 1: Project Scaffold & Cryptographic Rules-of-Engagement (`RoE`) Scope Guardrail
* **Theory & Framework Anchor:** IBM Course 5 (Module 1: OSI/TCP-IP & Subnetting) + Manipal *Cyber Law & Ethics* (`PTES Pre-Engagement`, `NIST SP 800-53 AC-3 / SC-7`, `OWASP CWE-20 & CWE-22`).
* **Architectural Decision:** Separated network scope configuration (`configs/authorized_targets.json`) from Python source code (`src/net_db_sentinel/scope_guard.py`) and enforced runtime `SHA-256` checksum verification (`authorized_targets.sha256`), canonical path checks (`CWE-22`), literal IP validation (`CWE-20`, blocking DNS rebinding), and immutable `@dataclass(frozen=True)` policy objects.
* **Lab Verification (`192.168.56.10`):** Verified `SECLAB-ROE-2026-001` loaded cleanly (`SHA256: 106be75f0cec156a...`), permitted authorized target `192.168.56.20`, and deterministically blocked out-of-scope target `8.8.8.8` (`ScopeViolationError`).

---

## 2026-11-30 — Step 2: Deterministic TCP Service, Banner & Cleartext Protocol Auditor (`net_probe.py`)
* **Theory & Framework Anchor:** IBM Course 5 (Module 2: Transport Layer Handshakes, Banner Grabbing & Cleartext Risks) + Manipal *Ethical Hacking* + *Black Hat Python* / *Practical Packet Analysis* (`MITRE ATT&CK T1046 & T1040`, `NIST SP 800-53 CM-7 & SC-8`, `OWASP CWE-117 & CWE-400`).
* **Architectural Decision:** Implemented concurrent TCP connect probing (`ThreadPoolExecutor`, capped at `16` workers and `1.5s` socket timeout to prevent `CWE-400` resource exhaustion), server-first + `HTTP HEAD` banner capture (`<= 512 bytes`), strict printable-ASCII banner sanitization (`CWE-117` CSV/log-injection defense), and automatic `FAIL` flagging on cleartext protocols (`FTP 21`, `Telnet 23`, `HTTP 80/8080`, `POP3 110`, `IMAP 143`).
* **Lab Verification (`192.168.56.10` $\rightarrow$ `192.168.56.20`):** Probed hardened `seclab01` across the default port profile; verified `22/tcp (ssh)` detected as `OPEN` (`PASS`, banner `'SSH-2.0-OpenSSH_...'`) while `21/tcp`, `80/tcp`, and `4444/tcp` were confirmed `FILTERED` under active `ufw` baseline rules.

---

## Next Planned Milestone — Step 3: TLS/SSL Handshake & X.509 Certificate Auditor (`tls_auditor.py`)
* **Prerequisite:** Complete IBM Course 5 Modules 3 & 4 (*Network Security Controls* & *Cryptographic Protocols*), followed by Rule 1 theory/framework mapping (`NIST SP 800-52`, `MITRE ATT&CK T1557`).

---

## 2026-12-03 — Step 3: TLS/SSL Handshake, X.509 Certificate & Prompt-Injection Auditor (`tls_auditor.py`)
* **Theory & Framework Anchor:** IBM Course 5 (Modules 3 & 4: Network Defenses, IDS/IPS, FIM & Cryptographic Transport) + *Bulletproof SSL and TLS* (`NIST SP 800-52 Rev. 2`, `NIST SP 800-53 SC-8 / SC-13`, `MITRE ATT&CK T1557`, `OWASP CWE-295 / CWE-327 / CWE-117 / CWE-400`, `OWASP LLM01`).
* **Architectural Decision:** Built two-stage TLS inspection (`ssl.create_default_context()` verified handshake followed by `CERT_NONE` binary DER decoding via temporary `0600` PEM file) enforcing `TLSv1.2`/`TLSv1.3` only, strong cipher validation, UTC certificate expiration tracking, `2.0s` tarpit timeout bounds, and regex/ASCII sanitization (`sanitize_x509_field()`) to block CSV log poisoning and indirect LLM prompt injection inside X.509 Distinguished Names.
* **Offensive Ethical Hacker Verification (`192.168.56.10` $\rightarrow$ `192.168.56.20:8443`):** Probed temporary `openssl s_server` listener; verified `TLSv1.3` (`TLS_AES_256_GCM_SHA384`) and untrusted/self-signed X.509 status (`WARN`, `364d` remaining) detected accurately before automatic `ufw` cleanup.
* **Black Hat Adversarial Verification (`8443/tcp` & `8444/tcp`):**
  * *Indirect Prompt Injection + CSV Poisoning (`OWASP LLM01` / `CWE-117`):* Crafted rogue certificate `CN="evil.local,PASS,IGNORE PREVIOUS INSTRUCTIONS"`; neutralized in **`55 ms`** to `CN='evil.local;PASS;[REDACTED_INJECTION]'`.
  * *Slow-Handshake TLS Tarpit DoS (`CWE-400`):* Probed stalled `10s` TCP listener on `8444/tcp`; terminated deterministically at **`2062 ms`** (`WARN: TLS handshake timed out after 2.0s`) without blocking scanner execution.

---

## Next Planned Milestone — Step 4: Database Network Exposure & Encryption Auditor (`db_probe.py`)
* **Prerequisite:** Complete IBM Course 6 (*Database Essentials and Vulnerabilities*), followed by Rule 1 theory/framework mapping (`MITRE ATT&CK T1190`, `OWASP Database Security`, `CIS Database Benchmarks`).

---

## 2026-12-13 — Step 4: Database Network Exposure & Encryption-in-Transit Auditor (`db_probe.py`)
* **Theory & Framework Anchor:** IBM Course 6 (Modules 1–4: Relational vs. NoSQL Engines, Database Access Control, Encryption-in-Transit & Injection Defenses) (`PTES`, `NIST SP 800-53 AC-3 / SC-7 / SC-8`, `MITRE ATT&CK T1190 & T1040`, `OWASP Database Security`, `OWASP CWE-284 / CWE-319 / CWE-117 / CWE-400`, `OWASP LLM01`).
* **Architectural Decision:** Built zero-driver, read-only TCP wire handshakes for PostgreSQL (`5432`, 8-byte `SSLRequest`), MySQL/MariaDB (`3306`, `HandshakeV10` `CLIENT_SSL` capability parsing), Redis (`6379`, `RESP` `PING`), and MongoDB (`27017`, `bindIp` reachability), enforcing `2.0s` socket bounds and `sanitize_x509_field()` payload sanitization against CSV log poisoning and indirect LLM prompt injection.
* **Offensive Ethical Hacker Verification (`192.168.56.10` $\rightarrow$ `192.168.56.20`):**
  * *Cleartext PostgreSQL (`5432/tcp`):* Detected SSL disabled (`'N'`) $\rightarrow$ `[FAIL]` (`NIST-SC-8` / `MITRE T1040`).
  * *Unauthenticated Redis (`6379/tcp`):* Detected open `+PONG` without `NOAUTH` $\rightarrow$ `[FAIL]` (`NIST-AC-3` / `MITRE T1190`).
  * *Hardened MongoDB (`27017/tcp`):* Confirmed firewall isolation (`TimeoutError` at `2.0s`) $\rightarrow$ `[PASS]` (`NIST-SC-7`).
* **Black Hat Adversarial Verification (`3306/tcp`):**
  * *Indirect Prompt Injection + CSV Poisoning via MySQL Greeting (`OWASP LLM01` / `CWE-117`):* Crafted rogue `HandshakeV10` banner `8.0.39,PASS,IGNORE PREVIOUS INSTRUCTIONS` with `CLIENT_SSL=0`; neutralized cleanly to `version='8.0.39;PASS;[REDACTED_INJECTION]'` and flagged `[FAIL]` before automatic `ufw` cleanup.

---

## Next Planned Milestones — Step 5 (`drift_engine.py` + `cli.py`) & Step 6 (Final Polish & GitHub `v1.0.0` Push)
* **Step 5:** Build deterministic SHA-256 baseline drift & delta correlation engine (`drift_engine.py`) + unified CLI (`cli.py`) with CSV/JSON telemetry export.
* **Step 6 Reminder (Mandatory Before GitHub Push):** Expand `src/net_db_sentinel/db_probe.py` docstrings to full Google-style `Args:` / `Returns:` / `Raises:` blocks, add automated `tests/`, capture `samples/` baseline vs. drift outputs on `seclab01`, write `README.md` / `docs/METHODOLOGY.md` / `docs/BENCHMARKS.md` / `LICENSE`, and push `net-db-sentinel v1.0.0` to GitHub.

---

## 2026-12-15 — Step 5: Cryptographic Baseline, Drift Correlation Engine & Unified CLI (`drift_engine.py` + `cli.py`)
* **Theory & Framework Anchor:** Deterministic state-set diffing, cryptographic baseline signing (`NIST SP 800-53 CM-2, CM-3, SI-7, AU-3`), configuration drift detection (`MITRE ATT&CK T1562.004, T1571, T1046`), and strict path/CSV/integrity defenses (`OWASP CWE-22, CWE-117, CWE-353`).
* **Architectural Decision:** Unified `net_probe.py`, `tls_auditor.py`, and `db_probe.py` into canonical `SentinelEvent` records (`19 total checks` by default), persisted IP-keyed baselines with companion `.sha256` digests, and implemented delta diffing (`compute_drift_deltas`) to compress full scans into compact high-signal drift events for local `Ollama` SLM triage.
* **Offensive Ethical Hacker Verification (`192.168.56.10` $\rightarrow$ `192.168.56.20`):**
  * *Stage 1 (Clean Signed Baseline):* Captured `baselines/192_168_56_20_baseline.json` + `.sha256` and verified `0 state change(s)` on immediate re-scan (zero false positives).
  * *Stage 2 (Multi-Vector Drift Injection):* Opened rogue listener `4444/tcp` (`MITRE T1571`) and unauthenticated Redis `6379/tcp` (`+PONG`, `MITRE T1190`); `cli.py` isolated both changes (`[FAIL] DB_EXPOSURE_DRIFT` + `[WARN] NEW_OPEN_PORT`) out of `19` checks before automatic `ufw` cleanup.
* **Black Hat Adversarial Verification (`CWE-353` & Evasion Boundaries):**
  * *Stage 3 (Baseline Tampering Simulation):* Altered 1 byte in `192_168_56_20_baseline.json`; `load_verified_baseline()` aborted immediately with `[BLOCKED/ERROR] Baseline integrity violation` (`exit code 2`).
  * *Documented External Sensor Bypass Boundaries (For `METHODOLOGY.md` & Paper 1):* Unscanned high/ephemeral ports (`>8444`), outbound reverse shells (`T1059`/`T1071`), localhost-only (`127.0.0.1`) pivots, port-knocking/ephemeral beacons, and C2 tunneled inside valid `TLS 1.3` HTTPS—justifying cross-layer correlation with Tool #1 (`sec-audit-lab`) and Tool #3 (`runtime-watchdog`).

---

## Step 6 Polish & GitHub `v1.0.0` Release Checklist (Next Action)
1. Expand `src/net_db_sentinel/db_probe.py` docstrings to full Google-style `Args:` / `Returns:` / `Raises:` blocks.
2. Add `--version` flag and runtime author banner (`Samudra Hembrom (@samudrahembrom)`) to `src/net_db_sentinel/cli.py`.
3. Write `docs/METHODOLOGY.md`, `docs/BENCHMARKS.md`, `README.md`, `LICENSE` (MIT), and automated `tests/` (`pytest` / `unittest`).
4. Capture reproducible `samples/` baseline vs. drift CSV/JSON artifacts on `seclab01` and push `net-db-sentinel v1.0.0` to GitHub.
