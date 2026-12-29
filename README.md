# live-wazuh-triage

> **TL;DR**
> - Same local-LLM triage agent as [v1](https://github.com/Mo200909/wazuh-pydantic-siem-lab), now on **real Wazuh alerts** pulled live from the indexer.
> - Infra: Wazuh in Docker on one laptop, target + attacker VMs on another, over a locked-down home LAN.
> - **LLM: 40/41. A one-line rule: 41/41.** On clean real alerts, the LLM adds nothing — that's the finding.

**Status:** v2 prototype. One host, one attack scenario, 41 alerts. Not a benchmark.

---

## The build

```
[ MO2 laptop ]                        [ IdeaPad laptop ]
 Target VM (Wazuh agent) --alerts-->   Wazuh 4.14.10 in Docker
 attack script                              |
 LLM agent (Ollama)  <-- pull, port 9200 ---+
```

- Wazuh runs in Docker on the IdeaPad. Target + attacker on MO2.
- Firewall rule lets **only MO2** reach the Wazuh ports.
- Alerts come from the **indexer** (`wazuh-alerts-*`, port 9200), not the manager API (55000).

## Pipeline (4 steps)

1. **Attack** — scripted SSH brute force on the Target → real failed-login events → shipped to the IdeaPad.
2. **Pull** — `pull_alerts.py` queries the indexer → `data/real_alerts.json` (80 alerts).
3. **Scope + label** — `make_dataset.py` keeps the 41 SSH/auth alerts, labels them by a rule written *before* the agent runs.
4. **Triage + score** — `triage_live.py` runs the agent; `score_runs.py` scores it.

---

## Results

41 real alerts (17 malicious, 24 benign). qwen2.5:7b, temperature 0.

| Classifier | Score |
|---|---|
| One-line rule: "flag rule 5710/5712" | **41/41** |
| LLM agent | **40/41** |

**The one miss:** a rule 5710 "Invalid user admin" alert — identical to 16 others it got right. Called 15 of 16 identical alerts malicious, one benign. The miss is model inconsistency, not reasoning (temperature 0 isn't fully deterministic on Ollama).

### Findings

- **Real data is trivially separable** — one rule ID = the whole attack, so a one-liner beats the LLM.
- **v1 (hard synthetic) 75–80% vs v2 (easy real) 98%** — accuracy tracks data separability, not the model.
- **LLM flips on identical input** — the single miss.

**Takeaway:** an LLM earns its place only on alerts you *can't* separate with a simple rule. Clean signatures → use detection rules. Same lesson as v1, now on live data.

---

## Limitations

- One host, one scenario, 41 alerts.
- Ground truth is rule-defined → that's *why* a rule scores 41/41.
- Default Wazuh creds, firewall-locked to one host, lab only.
- Temperature 0 still flipped one verdict.

---

## Build note

Claude wrote the scripts. I set up Wazuh and the VMs, ran the attack, and scored the results.

---

## Run it

```powershell
$env:WAZUH_INDEXER_PASS="<indexer password>"
python pull_alerts.py 10.0.0.19   # 1. pull real alerts
python make_dataset.py            # 2. scope + answer key
python triage_live.py qwen2.5:7b  # 3. triage (Ollama must be running)
python score_runs.py              # 4. score
```

## Files

| File | Purpose |
|---|---|
| `pull_alerts.py` | Query the indexer, write real_alerts.json |
| `make_dataset.py` | Scope to SSH/auth + committed labels |
| `triage_live.py` | The agent, over real alerts |
| `score_runs.py` | Score vs answer key |
| `data/` | Real alerts, scoped set, answer key, verdicts |

**Stack:** Python 3.12 · Pydantic AI 2.82.0 · Ollama (qwen2.5:7b) · Wazuh 4.14.10 Docker · VirtualBox
