# ELK Stack Setup Guide — SIEM Lab
# ===================================
# Uses Docker Compose for a one-command setup (no manual install)


# ── STEP 1: Install Docker on Kali ───────────────────────────
sudo apt update && sudo apt install -y docker.io docker-compose
sudo systemctl start docker
sudo usermod -aG docker $USER
# Log out and back in after this


# ── STEP 2: Start ELK with Docker Compose ────────────────────
# Run from the elk-setup/ directory:
docker-compose up -d

# Wait ~60 seconds for containers to start, then open:
# Kibana:        http://localhost:5601
# Elasticsearch: http://localhost:9200


# ── STEP 3: Import sample logs into Elasticsearch ────────────

# Index Apache logs
curl -X POST "localhost:9200/apache-logs/_bulk" \
  -H "Content-Type: application/json" \
  --data-binary @../sample-logs/apache_bulk.json

# Index Windows event logs
curl -X POST "localhost:9200/windows-logs/_bulk" \
  -H "Content-Type: application/json" \
  --data-binary @../sample-logs/windows_bulk.json

# Index SSH logs
curl -X POST "localhost:9200/ssh-logs/_bulk" \
  -H "Content-Type: application/json" \
  --data-binary @../sample-logs/ssh_bulk.json


# ── STEP 4: Elasticsearch detection queries (KQL) ─────────────

# Brute force — HTTP (paste in Kibana Dev Tools → Console)
GET /apache-logs/_search
{
  "query": {
    "bool": {
      "must": [
        { "match": { "request": "/login" }},
        { "match": { "status": "401" }}
      ]
    }
  },
  "aggs": {
    "by_ip": {
      "terms": { "field": "clientip.keyword", "size": 10 }
    }
  }
}

# SQLi detection
GET /apache-logs/_search
{
  "query": {
    "bool": {
      "should": [
        { "wildcard": { "request": "*UNION SELECT*" }},
        { "wildcard": { "request": "*OR '1'='1*" }},
        { "wildcard": { "request": "*AND SLEEP*" }},
        { "wildcard": { "request": "*DROP TABLE*" }}
      ],
      "minimum_should_match": 1
    }
  }
}

# SSH brute force
GET /ssh-logs/_search
{
  "query": { "match": { "message": "Failed password" }},
  "aggs": {
    "by_ip": {
      "terms": { "field": "src_ip.keyword", "size": 10 }
    }
  }
}

# Windows privilege escalation
GET /windows-logs/_search
{
  "query": {
    "terms": { "event_id": ["4672", "4732", "4698", "7045"] }
  }
}

# ── STEP 5: Kibana Dashboard setup ───────────────────────────
# 1. Go to http://localhost:5601
# 2. Stack Management → Index Patterns → Create index pattern
#    Pattern: apache-logs,windows-logs,ssh-logs  Time field: @timestamp
# 3. Analytics → Discover — explore your logs
# 4. Analytics → Dashboard → Create → Add panels:
#    - Metric: Total alerts
#    - Bar chart: Alerts by source IP
#    - Pie chart: Alerts by severity
#    - Data table: Top 10 attackers
#    - Line chart: Events over time
