#!/usr/bin/env python3
"""
SIEM Log Analyzer — Threat Detection Script
--------------------------------------------
Parses Apache, Windows Event, and SSH auth logs.
Detects: brute force, SQLi, directory traversal, privilege escalation,
         suspicious processes, and post-exploitation activity.

Usage:
    python analyze_logs.py
    python analyze_logs.py --log-dir /path/to/logs
    python analyze_logs.py --export
"""

import re
import json
import csv
import argparse
from collections import defaultdict
from datetime import datetime
import os

# ── Config ────────────────────────────────────────────────────────────────────
BRUTE_FORCE_THRESHOLD = 5       # failed logins from same IP within log window
SCAN_THRESHOLD        = 3       # 404s from same IP = scanner

SQLI_PATTERNS = [
    r"(?i)(union\s+select)",
    r"(?i)(or\s+'1'\s*=\s*'1)",
    r"(?i)(and\s+sleep\s*\()",
    r"(?i)(drop\s+table)",
    r"(?i)(insert\s+into)",
    r"(?i)(benchmark\s*\()",
    r"(?i)(load_file\s*\()",
]

TRAVERSAL_PATTERNS = [
    r"\.\./",
    r"\.\.\\",
    r"/etc/passwd",
    r"/etc/shadow",
    r"\.env",
    r"wp-admin",
    r"server-status",
    r"config\.php",
]

SUSPICIOUS_PROCESSES = [
    "whoami", "net user", "net localgroup", "ipconfig", "ifconfig",
    "cat /etc/shadow", "cat /etc/passwd", "mimikatz", "procdump",
    "wce", "fgdump", "pwdump", "gsecdump",
]

PRIV_ESC_EVENT_IDS = ["4672", "4732", "4728", "4756"]
PERSISTENCE_EVENT_IDS = ["4698", "4702", "7045"]

# ── Helpers ───────────────────────────────────────────────────────────────────

def severity_label(level):
    colors = {"CRITICAL": "\033[91m", "HIGH": "\033[91m",
              "MEDIUM": "\033[93m",   "LOW": "\033[92m",
              "INFO": "\033[94m"}
    reset = "\033[0m"
    return f"{colors.get(level, '')}{level}{reset}"


def print_alert(severity, category, description, source_ip="", mitre=""):
    timestamp = datetime.now().strftime("%H:%M:%S")
    print(f"  [{timestamp}] {severity_label(severity):20s}  {category}")
    print(f"              {description}")
    if source_ip:
        print(f"              Source IP : {source_ip}")
    if mitre:
        print(f"              MITRE ATT&CK : {mitre}")
    print()


# ── Apache log analysis ───────────────────────────────────────────────────────

def analyze_apache(log_path):
    alerts = []
    failed_logins  = defaultdict(int)
    not_found      = defaultdict(int)

    try:
        with open(log_path, "r") as f:
            lines = f.readlines()
    except FileNotFoundError:
        print(f"  [WARN] Apache log not found: {log_path}")
        return alerts

    for line in lines:
        # Extract IP and request
        match = re.match(r'(\S+) .+ "(\w+) ([^"]+) HTTP[^"]*" (\d+)', line)
        if not match:
            continue
        ip, method, path, status = match.groups()
        status = int(status)

        # Brute force on login endpoint
        if "/login" in path and status == 401:
            failed_logins[ip] += 1

        # Directory scanner (many 404s)
        if status == 404:
            not_found[ip] += 1

        # SQLi detection
        for pattern in SQLI_PATTERNS:
            if re.search(pattern, path):
                alerts.append({
                    "severity": "CRITICAL", "category": "SQL Injection Attempt",
                    "description": f"SQLi pattern in request: {path[:80]}",
                    "source_ip": ip, "log": "apache",
                    "mitre": "T1190 — Exploit Public-Facing Application"
                })
                break

        # Directory traversal
        for pattern in TRAVERSAL_PATTERNS:
            if re.search(pattern, path):
                alerts.append({
                    "severity": "HIGH", "category": "Directory Traversal / Recon",
                    "description": f"Traversal pattern detected: {path[:80]}",
                    "source_ip": ip, "log": "apache",
                    "mitre": "T1083 — File and Directory Discovery"
                })
                break

    # Brute force alerts
    for ip, count in failed_logins.items():
        if count >= BRUTE_FORCE_THRESHOLD:
            alerts.append({
                "severity": "HIGH", "category": "Brute Force — HTTP Login",
                "description": f"{count} failed login attempts on /login endpoint",
                "source_ip": ip, "log": "apache",
                "mitre": "T1110 — Brute Force"
            })

    # Scanner detection
    for ip, count in not_found.items():
        if count >= SCAN_THRESHOLD:
            alerts.append({
                "severity": "MEDIUM", "category": "Web Scanner Detected",
                "description": f"{count} HTTP 404 responses — possible automated scan",
                "source_ip": ip, "log": "apache",
                "mitre": "T1595 — Active Scanning"
            })

    return alerts


# ── Windows Event log analysis ────────────────────────────────────────────────

def analyze_windows(log_path):
    alerts = []
    failed_logins = defaultdict(int)

    try:
        with open(log_path, "r") as f:
            lines = f.readlines()
    except FileNotFoundError:
        print(f"  [WARN] Windows event log not found: {log_path}")
        return alerts

    for line in lines:
        parts = line.strip().split(",", 4)
        if len(parts) < 5:
            continue
        timestamp, log_type, event_id, status, description = parts

        ip_match = re.search(r"Source IP: (\S+)", description)
        source_ip = ip_match.group(1) if ip_match else "unknown"

        # Failed logon tracking (Event ID 4625)
        if event_id.strip() == "4625":
            failed_logins[source_ip] += 1

        # Privilege escalation
        if event_id.strip() in PRIV_ESC_EVENT_IDS:
            alerts.append({
                "severity": "CRITICAL", "category": "Privilege Escalation",
                "description": description.strip()[:120],
                "source_ip": source_ip, "log": "windows",
                "mitre": "T1078 — Valid Accounts / T1548 — Abuse Elevation"
            })

        # Persistence mechanisms
        if event_id.strip() in PERSISTENCE_EVENT_IDS:
            alerts.append({
                "severity": "CRITICAL", "category": "Persistence Mechanism",
                "description": description.strip()[:120],
                "source_ip": source_ip, "log": "windows",
                "mitre": "T1053 — Scheduled Task / T1543 — New Service"
            })

        # Suspicious process creation (Event ID 4688)
        if event_id.strip() == "4688":
            for proc in SUSPICIOUS_PROCESSES:
                if proc.lower() in description.lower():
                    alerts.append({
                        "severity": "HIGH", "category": "Suspicious Process Execution",
                        "description": description.strip()[:120],
                        "source_ip": source_ip, "log": "windows",
                        "mitre": "T1059 — Command and Scripting Interpreter"
                    })
                    break

        # Pass-the-hash / lateral movement (Event ID 4648)
        if event_id.strip() == "4648":
            alerts.append({
                "severity": "HIGH", "category": "Lateral Movement — Explicit Credentials",
                "description": description.strip()[:120],
                "source_ip": source_ip, "log": "windows",
                "mitre": "T1550.002 — Pass the Hash / T1021 — Remote Services"
            })

    # Brute force alerts
    for ip, count in failed_logins.items():
        if count >= BRUTE_FORCE_THRESHOLD:
            alerts.append({
                "severity": "HIGH", "category": "Brute Force — Windows Logon",
                "description": f"{count} failed logon attempts (Event 4625)",
                "source_ip": ip, "log": "windows",
                "mitre": "T1110 — Brute Force"
            })

    return alerts


# ── SSH log analysis ──────────────────────────────────────────────────────────

def analyze_ssh(log_path):
    alerts = []
    failed  = defaultdict(int)
    users   = defaultdict(set)
    success_after_fail = {}

    try:
        with open(log_path, "r") as f:
            lines = f.readlines()
    except FileNotFoundError:
        print(f"  [WARN] SSH log not found: {log_path}")
        return alerts

    for line in lines:
        ip_match   = re.search(r"from (\d+\.\d+\.\d+\.\d+)", line)
        user_match = re.search(r"for (?:invalid user )?(\S+) from", line)
        ip   = ip_match.group(1)   if ip_match   else "unknown"
        user = user_match.group(1) if user_match else "unknown"

        if "Failed password" in line or "Invalid user" in line:
            failed[ip] += 1
            users[ip].add(user)

        if "Accepted password" in line or "Accepted publickey" in line:
            if failed[ip] >= BRUTE_FORCE_THRESHOLD:
                success_after_fail[ip] = {
                    "user": user, "attempts": failed[ip],
                    "usernames_tried": list(users[ip])
                }

        # Sudo to read sensitive files
        if "cat /etc/shadow" in line or "cat /etc/passwd" in line:
            alerts.append({
                "severity": "CRITICAL", "category": "Sensitive File Access via sudo",
                "description": line.strip()[:120],
                "source_ip": ip, "log": "ssh",
                "mitre": "T1003.008 — OS Credential Dumping: /etc/passwd and /etc/shadow"
            })

        # Max auth attempts
        if "maximum authentication attempts exceeded" in line:
            alerts.append({
                "severity": "HIGH", "category": "SSH Max Auth Attempts Exceeded",
                "description": line.strip()[:120],
                "source_ip": ip, "log": "ssh",
                "mitre": "T1110 — Brute Force"
            })

    # Brute force
    for ip, count in failed.items():
        if count >= BRUTE_FORCE_THRESHOLD:
            alerts.append({
                "severity": "HIGH", "category": "Brute Force — SSH",
                "description": f"{count} failed attempts, usernames tried: {list(users[ip])}",
                "source_ip": ip, "log": "ssh",
                "mitre": "T1110.001 — Password Guessing"
            })

    # Successful login after brute force
    for ip, data in success_after_fail.items():
        alerts.append({
            "severity": "CRITICAL", "category": "SSH Brute Force — Successful Login",
            "description": f"Login succeeded for '{data['user']}' after {data['attempts']} failures. Tried: {data['usernames_tried']}",
            "source_ip": ip, "log": "ssh",
            "mitre": "T1110 — Brute Force (successful)"
        })

    return alerts


# ── Report export ─────────────────────────────────────────────────────────────

def export_json(alerts, path="report/alerts.json"):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        json.dump({
            "generated": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "total_alerts": len(alerts),
            "critical": sum(1 for a in alerts if a["severity"] == "CRITICAL"),
            "high":     sum(1 for a in alerts if a["severity"] == "HIGH"),
            "medium":   sum(1 for a in alerts if a["severity"] == "MEDIUM"),
            "alerts":   alerts
        }, f, indent=2)
    print(f"  JSON report → {path}")


def export_csv(alerts, path="report/alerts.csv"):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fields = ["severity", "category", "description", "source_ip", "log", "mitre"]
    with open(path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(alerts)
    print(f"  CSV report  → {path}")


# ── Main ──────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="SIEM Log Analyzer — Threat Detection")
    parser.add_argument("--log-dir", default="sample-logs", help="Directory containing log files")
    parser.add_argument("--export", action="store_true", help="Export alerts to JSON and CSV")
    args = parser.parse_args()

    print("\n\033[1mSIEM Log Analyzer — Threat Detection\033[0m")
    print("=" * 60)

    log_dir = args.log_dir
    all_alerts = []

    # Apache
    print("\n\033[1m[1/3] Analyzing Apache access logs …\033[0m")
    apache_alerts = analyze_apache(os.path.join(log_dir, "apache_access.log"))
    all_alerts.extend(apache_alerts)
    for a in apache_alerts:
        print_alert(a["severity"], a["category"], a["description"], a["source_ip"], a["mitre"])

    # Windows Events
    print("\033[1m[2/3] Analyzing Windows Event logs …\033[0m")
    win_alerts = analyze_windows(os.path.join(log_dir, "windows_events.log"))
    all_alerts.extend(win_alerts)
    for a in win_alerts:
        print_alert(a["severity"], a["category"], a["description"], a["source_ip"], a["mitre"])

    # SSH
    print("\033[1m[3/3] Analyzing SSH auth logs …\033[0m")
    ssh_alerts = analyze_ssh(os.path.join(log_dir, "ssh_auth.log"))
    all_alerts.extend(ssh_alerts)
    for a in ssh_alerts:
        print_alert(a["severity"], a["category"], a["description"], a["source_ip"], a["mitre"])

    # Summary
    critical = sum(1 for a in all_alerts if a["severity"] == "CRITICAL")
    high     = sum(1 for a in all_alerts if a["severity"] == "HIGH")
    medium   = sum(1 for a in all_alerts if a["severity"] == "MEDIUM")

    print("=" * 60)
    print(f"\033[1mSUMMARY\033[0m")
    print(f"  Total alerts  : {len(all_alerts)}")
    print(f"  \033[91mCRITICAL      : {critical}\033[0m")
    print(f"  \033[91mHIGH          : {high}\033[0m")
    print(f"  \033[93mMEDIUM        : {medium}\033[0m")
    print("=" * 60)

    if args.export:
        print("\n\033[1mExporting reports …\033[0m")
        export_json(all_alerts)
        export_csv(all_alerts)

    return all_alerts


if __name__ == "__main__":
    main()
