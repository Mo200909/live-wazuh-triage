# triage_live.py — Phase 5 part 2b: the triage agent, now over REAL Wazuh alerts instead of synthetic ones.
# Same design as v1 (Pydantic AI tools + local LLM + validated verdict); only the data source changed.
# Reads data/alerts_scoped.json, writes data/verdicts.json. Usage: python triage_live.py qwen2.5:7b

import json
import sys
import time
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field

# --- Imports: Pydantic AI 1.x name first, older name as fallback ---
try:
    from pydantic_ai.models.openai import OpenAIChatModel as ChatModel
except ImportError:
    from pydantic_ai.models.openai import OpenAIModel as ChatModel
from pydantic_ai import Agent
from pydantic_ai.providers.openai import OpenAIProvider

MODEL_NAME = sys.argv[1] if len(sys.argv) > 1 else "qwen2.5:7b"
DATA = Path("data")

# --- Alert source: real alerts pulled from the Wazuh indexer, then scoped by make_dataset.py ---
ALERTS = json.loads((DATA / "alerts_scoped.json").read_text())
BY_ID = {a["id"]: a for a in ALERTS}

def _brief(a: dict) -> dict:
    """Small view of an alert so tool results stay short for a 7B model."""
    return {
        "id": a["id"], "timestamp": a.get("timestamp"), "rule_id": a["rule"].get("id"),
        "level": a["rule"].get("level"), "description": a["rule"].get("description"),
        "srcip": a.get("data", {}).get("srcip"),
        "user": a.get("data", {}).get("srcuser") or a.get("data", {}).get("dstuser"),
    }

# --- Output schema: the agent must return exactly these fields, validated ---
class AlertVerdict(BaseModel):
    alert_id: str
    verdict: Literal["malicious", "benign"]
    severity: Literal["low", "medium", "high", "critical"]
    attack_technique: str = Field(description="MITRE ATT&CK ID like T1110.001, or 'none' if benign")
    reason: str = Field(description="One or two sentences citing evidence from tool results")

# --- Model + agent: local Ollama endpoint, deterministic, retries on invalid output ---
model = ChatModel(MODEL_NAME, provider=OpenAIProvider(base_url="http://localhost:11434/v1", api_key="ollama"))
agent = Agent(
    model,
    output_type=AlertVerdict,
    retries=2,
    model_settings={"temperature": 0},
    system_prompt=(
        "You are a SOC tier-1 analyst triaging real Wazuh alerts from an SSH lab host (agent 001). "
        "Always call tools for context before deciding: check other alerts from the same source IP and user. "
        "Malicious: repeated failed logins, invalid/non-existent usernames, and brute-force bursts. "
        "Benign: successful PAM login sessions, sudo by an already-logged-in user, and single normal logins. "
        "Base every verdict on tool results, never guess."
    ),
)

# --- Tools: the agent decides when to call these over the real alert set ---
@agent.tool_plain
def get_alert(alert_id: str) -> dict:
    """Return the full Wazuh alert for an alert ID."""
    return BY_ID.get(alert_id, {"error": f"no alert {alert_id}"})

@agent.tool_plain
def get_alerts_by_srcip(srcip: str) -> list[dict]:
    """Return all alerts from a source IP, oldest first."""
    return [_brief(a) for a in ALERTS if a.get("data", {}).get("srcip") == srcip]

@agent.tool_plain
def get_alerts_by_user(user: str) -> list[dict]:
    """Return all alerts involving a username, oldest first."""
    return [_brief(a) for a in ALERTS
            if user in (a.get("data", {}).get("srcuser"), a.get("data", {}).get("dstuser"))]

# --- Run loop: one agent pass per alert, save verdicts, keep going if one alert fails ---
def main():
    verdicts, failures = [], []
    started = time.time()
    for i, alert in enumerate(ALERTS, start=1):
        prompt = f"Triage alert {alert['id']}. Start by calling get_alert('{alert['id']}')."
        try:
            v = agent.run_sync(prompt).output
            v.alert_id = alert["id"]
            verdicts.append(v.model_dump())
            print(f"[{i:02d}/{len(ALERTS)}] {alert['id'][:12]} -> {v.verdict:9s} {v.severity:8s} {v.attack_technique}")
        except Exception as e:
            failures.append({"alert_id": alert["id"], "error": str(e)[:200]})
            print(f"[{i:02d}/{len(ALERTS)}] {alert['id'][:12]} -> FAILED: {str(e)[:100]}")

    (DATA / "verdicts.json").write_text(json.dumps(verdicts, indent=2))

    # --- Quick score against the committed answer key ---
    truth = {t["id"]: t["label"] for t in json.loads((DATA / "ground_truth.json").read_text())}
    correct = sum(v["verdict"] == truth.get(v["alert_id"]) for v in verdicts)
    print(f"\nModel: {MODEL_NAME} | time: {time.time() - started:.0f}s")
    print(f"Triaged {len(verdicts)}/{len(ALERTS)} | correct {correct}/{len(verdicts)} | failed {len(failures)}")

if __name__ == "__main__":
    main()
