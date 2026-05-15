# SIEM Lab — Log Analysis & Threat Detection

A hands-on SIEM project analyzing Apache, Windows Event, and SSH logs
to detect real-world attack patterns. Includes a custom Python threat
detection engine, Splunk SPL queries, an ELK Stack setup via Docker,
and detection rules mapped to the MITRE ATT&CK framework.

## Attack scenarios covered

| Attack | Log Source | Severity | MITRE |
|--------|-----------|----------|-------|
| HTTP brute force on /login | Apache | HIGH | T1110 |
| SSH brute force + successful login | SSH auth | CRITICAL | T1110.001 |
| SQL injection (sqlmap) | Apache | CRITICAL | T1190 |
| Directory traversal / web scan | Apache | HIGH | T1083 |
| Privilege escalation | Windows Events | CRITICAL | T1078 |
| Scheduled task persistence | Windows Events | CRITICAL | T1053 |
| New malicious service | Windows Events | CRITICAL | T1543 |
| Suspicious recon commands | Windows Events | HIGH | T1059 |
| Lateral movement (explicit creds) | Windows Events | HIGH | T1550 |
| Sensitive file access via sudo | SSH auth | CRITICAL | T1003.008 |

## Project structure

```
siem-lab/
├── scripts/
│   └── analyze_logs.py       # Python threat detection engine
├── sample-logs/
│   ├── apache_access.log     # Apache logs with attack traffic
│   ├── windows_events.log    # Windows Event logs (simulated)
│   └── ssh_auth.log          # SSH auth logs with brute force
├── splunk-queries/
│   └── detection_rules.spl   # SPL queries for all 10 detections
├── elk-setup/
│   ├── docker-compose.yml    # One-command ELK stack
│   ├── logstash.conf         # Log parsing pipeline
│   └── elk_setup_guide.sh    # Elasticsearch + Kibana queries
├── detection-rules/
│   └── DETECTION_RULES.md    # All rules with MITRE mapping
└── report/
    └── (generated alerts.json and alerts.csv go here)
```

## Quick start — Python analyzer (no setup needed)

```bash
# Install dependency
pip install colorama

# Run threat detection across all logs
python scripts/analyze_logs.py

# Export JSON + CSV alert reports
python scripts/analyze_logs.py --export
```

## ELK Stack setup (Docker)

```bash
# Install Docker
sudo apt install docker.io docker-compose -y
sudo systemctl start docker

# Start Elasticsearch + Kibana + Logstash
cd elk-setup
docker-compose up -d

# Open Kibana at http://localhost:5601
```

## Splunk Free setup

1. Download Splunk Free from splunk.com (register for free)
2. Install and start: `sudo ./splunk start`
3. Open `http://localhost:8000`
4. Add Data → Upload → select files from `sample-logs/`
5. Paste queries from `splunk-queries/detection_rules.spl` into the Search bar

## Detection rules

See [detection-rules/DETECTION_RULES.md](detection-rules/DETECTION_RULES.md) for
full documentation of all 8 detection rules including trigger conditions,
false positive notes, MITRE ATT&CK mappings, and remediation steps.

## Key concepts demonstrated

- Log parsing and pattern matching across multiple log sources
- Brute force, SQLi, traversal, and post-exploitation detection
- MITRE ATT&CK framework mapping for each detection
- SIEM query writing in both SPL (Splunk) and KQL (Elasticsearch)
- Alert severity triage (Critical / High / Medium)
- JSON and CSV report generation

## Resume bullet points

- Built a multi-source SIEM lab analyzing Apache, Windows Event, and SSH logs
  to detect brute force, SQL injection, privilege escalation, and persistence attacks
- Wrote 10 detection rules mapped to MITRE ATT&CK, deployed via Splunk SPL
  and Elasticsearch KQL with a custom Python threat detection engine
