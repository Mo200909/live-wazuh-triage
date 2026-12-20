# make_dataset.py — Phase 5 part 2a: from the raw indexer pull, build the scoped dataset + answer key.
# Reads data/real_alerts.json, keeps only SSH/auth-scope alerts (sshd, pam, sudo), and labels each by a
# FIXED rule written here BEFORE the agent runs — so the answer key can't be bent to match the agent later.
# Writes data/alerts_scoped.json (what the agent sees) and data/ground_truth.json (answer key).

import json
from pathlib import Path

DATA = Path("data")
alerts = json.loads((DATA / "real_alerts.json").read_text())

# --- Scope: keep an alert only if its rule groups touch SSH, PAM or sudo (drops rootcheck/apparmor/systemd noise) ---
SCOPE_GROUPS = {"sshd", "pam", "syslog_sshd", "sudo"}
def in_scope(a):
    return bool(set(a["rule"].get("groups", [])) & SCOPE_GROUPS)

# --- Labeling rule (COMMITTED BEFORE SCORING): the attack was a known brute-force loop against SSH. ---
# malicious = failed/invalid-user/brute-force SSH events (the injected attack).
# benign    = everything else in scope: successful PAM sessions, sudo, normal logins (your own activity).
MAL_RULES = {"5710", "5712", "5716", "5760", "5763", "5711"}   # invalid user / failed password / brute force
def label(a):
    return "malicious" if str(a["rule"].get("id")) in MAL_RULES else "benign"

# --- Build + write: scoped alerts for the agent, separate answer key keyed by the same alert id ---
def main():
    scoped = [a for a in alerts if in_scope(a)]
    truth = [{"id": a["id"], "rule_id": a["rule"].get("id"), "label": label(a)} for a in scoped]

    (DATA / "alerts_scoped.json").write_text(json.dumps(scoped, indent=2))
    (DATA / "ground_truth.json").write_text(json.dumps(truth, indent=2))

    mal = sum(t["label"] == "malicious" for t in truth)
    print(f"Scoped {len(scoped)} of {len(alerts)} alerts -> data/alerts_scoped.json")
    print(f"Answer key: {mal} malicious, {len(truth) - mal} benign -> data/ground_truth.json")

if __name__ == "__main__":
    main()