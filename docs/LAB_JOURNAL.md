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
