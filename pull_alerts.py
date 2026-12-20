# pull_alerts.py — Phase 5 part 1: pull real agent-001 SSH alerts from the Wazuh indexer into a local file.
# Runs on MO2 against the IdeaPad indexer (10.0.0.19:9200). Writes data/real_alerts.json in the same
# shape triage-agent.py already expects, so the triage tools need only a path change, not a rewrite.
# Password comes from the WAZUH_INDEXER_PASS env var, never hardcoded (this repo is public).
# Usage (PowerShell):  $env:WAZUH_INDEXER_PASS="SecretPassword"; python pull_alerts.py 10.0.0.19

import base64
import json
import os
import ssl
import sys
import urllib.request
from pathlib import Path

# --- Connection settings: indexer host from argv, default creds, self-signed cert accepted ---
HOST = sys.argv[1] if len(sys.argv) > 1 else "10.0.0.19"
USER = os.environ.get("WAZUH_INDEXER_USER", "admin")
PASS = os.environ.get("WAZUH_INDEXER_PASS")
if not PASS:
    sys.exit("Set WAZUH_INDEXER_PASS first, e.g.  $env:WAZUH_INDEXER_PASS=\"SecretPassword\"")

# --- Query: agent 001's SSH/auth alerts from the last 24h, oldest first ---
QUERY = {
    "size": 500,
    "query": {"bool": {"filter": [
        {"term": {"agent.id": "001"}},
        {"range": {"timestamp": {"gte": "now-24h"}}},
    ]}},
    "sort": [{"timestamp": {"order": "asc"}}],
}

# --- Request: POST _search over HTTPS with basic auth, ignoring the lab's self-signed cert ---
def search():
    url = f"https://{HOST}:9200/wazuh-alerts-*/_search"
    body = json.dumps(QUERY).encode()
    req = urllib.request.Request(url, data=body, method="POST")
    req.add_header("Content-Type", "application/json")
    token = base64.b64encode(f"{USER}:{PASS}".encode()).decode()
    req.add_header("Authorization", f"Basic {token}")
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with urllib.request.urlopen(req, context=ctx, timeout=30) as r:
        return json.load(r)

# --- Reshape: map an indexer _source doc to the v1 alert shape the triage agent reads ---
def reshape(hit):
    s = hit.get("_source", {})
    rule = s.get("rule", {})
    return {
        "id": hit.get("_id"),
        "timestamp": s.get("timestamp"),
        "rule": {
            "id": rule.get("id"),
            "level": rule.get("level"),
            "description": rule.get("description"),
            "groups": rule.get("groups", []),
            "mitre": rule.get("mitre"),
        },
        "agent": s.get("agent", {}),
        "data": s.get("data", {}),
        "location": s.get("location"),
        "full_log": s.get("full_log", ""),
    }

# --- Write + summarize: save alerts and print a rule-id breakdown so the dataset is visible ---
def main():
    res = search()
    hits = res.get("hits", {}).get("hits", [])
    alerts = [reshape(h) for h in hits]

    out = Path("data")
    out.mkdir(exist_ok=True)
    (out / "real_alerts.json").write_text(json.dumps(alerts, indent=2))

    counts = {}
    for a in alerts:
        rid = a["rule"]["id"]
        counts[rid] = counts.get(rid, 0) + 1
    print(f"Wrote {len(alerts)} alerts to data/real_alerts.json")
    for rid, n in sorted(counts.items(), key=lambda x: -x[1]):
        desc = next((a["rule"]["description"] for a in alerts if a["rule"]["id"] == rid), "")
        print(f"  rule {rid}: {n:3d}  {desc}")

if __name__ == "__main__":
    main()