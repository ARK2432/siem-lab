# Detection Rules — SIEM Lab
# ============================
# All rules mapped to MITRE ATT&CK Framework v14

## Rule 1 — Brute Force: HTTP Login Endpoint
- **Severity**: HIGH
- **Log source**: Apache access log
- **Trigger**: 5+ HTTP 401 responses to /login from the same IP within the log window
- **MITRE**: T1110 — Brute Force
- **Rationale**: Automated credential stuffing tools generate rapid sequential 401s.
  Normal users rarely fail login more than 2–3 times.
- **False positives**: Misconfigured apps with hardcoded wrong credentials.
- **Remediation**: Block source IP at WAF/firewall, enable CAPTCHA, enforce MFA.

---

## Rule 2 — Brute Force: SSH
- **Severity**: HIGH
- **Log source**: /var/log/auth.log (ssh_auth.log)
- **Trigger**: 5+ "Failed password" events from the same IP
- **MITRE**: T1110.001 — Password Guessing
- **Rationale**: SSH is a common remote access target for automated scanners.
  Fail2ban-style detection catches this early.
- **False positives**: Legitimate users who forgot their password.
- **Remediation**: Disable password auth, use key-based auth only, deploy fail2ban.

---

## Rule 3 — Brute Force Success (Critical)
- **Severity**: CRITICAL
- **Log source**: SSH / Windows Event logs
- **Trigger**: Source IP with 5+ failures followed by a successful login
- **MITRE**: T1110 — Brute Force (successful compromise)
- **Rationale**: A success after many failures strongly indicates credential compromise.
  This is the highest-priority alert — immediate investigation required.
- **Remediation**: Isolate account, reset credentials, review all activity from that IP.

---

## Rule 4 — SQL Injection Attempt
- **Severity**: CRITICAL
- **Log source**: Apache access log
- **Trigger**: SQLi patterns in URI: UNION SELECT, OR '1'='1, AND SLEEP(), DROP TABLE
- **MITRE**: T1190 — Exploit Public-Facing Application
- **Rationale**: These are signatures of sqlmap and manual SQLi testing.
  Even failed attempts should be investigated — attacker is probing for vulnerabilities.
- **False positives**: Security scanners run by your own team (allowlist scanner IPs).
- **Remediation**: Deploy WAF rules, use parameterized queries, patch vulnerable endpoints.

---

## Rule 5 — Directory Traversal / Web Scanner
- **Severity**: HIGH
- **Log source**: Apache access log
- **Trigger**: Requests containing ../, /etc/passwd, .env, wp-admin, server-status
- **MITRE**: T1083 — File and Directory Discovery
- **Rationale**: These patterns indicate automated scanning (Nikto, DirBuster) or
  manual probing for sensitive files.
- **Remediation**: Block scanner IPs, ensure sensitive paths return 403 not 200.

---

## Rule 6 — Privilege Escalation (Windows)
- **Severity**: CRITICAL
- **Log source**: Windows Security Event Log
- **Trigger**: Event IDs 4672 (special privileges), 4732 (added to Administrators)
- **MITRE**: T1078 — Valid Accounts / T1548 — Abuse Elevation Control Mechanism
- **Rationale**: Adding accounts to admin groups or assigning SeDebugPrivilege are
  classic post-exploitation steps after initial access.
- **Remediation**: Review account, remove unauthorized group membership, audit for persistence.

---

## Rule 7 — Persistence: Scheduled Task / New Service
- **Severity**: CRITICAL
- **Log source**: Windows Security / System Event Log
- **Trigger**: Event IDs 4698/4702 (scheduled task), 7045 (new service installed)
- **MITRE**: T1053 — Scheduled Task/Job / T1543 — Create or Modify System Process
- **Rationale**: Attackers create tasks and services to survive reboots.
  Suspicious names (e.g. "WindowsUpdate_Backdoor") and paths in Temp/ are red flags.
- **Remediation**: Delete the task/service, scan system for malware, check for other persistence.

---

## Rule 8 — Suspicious Process Execution
- **Severity**: HIGH
- **Log source**: Windows Security Event Log (Event ID 4688)
- **Trigger**: Process creation of whoami, net user, net localgroup, cat /etc/shadow
- **MITRE**: T1059 — Command and Scripting Interpreter / T1087 — Account Discovery
- **Rationale**: These recon commands are commonly run by attackers immediately after
  gaining access to understand their environment.
- **Remediation**: Investigate parent process, check for lateral movement, isolate host.

---

## MITRE ATT&CK Techniques Covered

| Technique ID | Name | Rules |
|---|---|---|
| T1110 | Brute Force | 1, 2, 3 |
| T1110.001 | Password Guessing | 2 |
| T1190 | Exploit Public-Facing Application | 4 |
| T1083 | File and Directory Discovery | 5 |
| T1595 | Active Scanning | 5 |
| T1078 | Valid Accounts | 6 |
| T1548 | Abuse Elevation Control | 6 |
| T1053 | Scheduled Task/Job | 7 |
| T1543 | Create or Modify System Process | 7 |
| T1059 | Command and Scripting Interpreter | 8 |
| T1087 | Account Discovery | 8 |
| T1550.002 | Pass the Hash | Lateral movement rule |
| T1003.008 | /etc/passwd and /etc/shadow | SSH sensitive file rule |
