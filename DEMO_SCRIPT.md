# Tripwire — 2:45 Demo Video Script (YouTube / Vimeo)

*Tip: Record at 1080p using OBS, QuickTime, or Loom. Make sure embedding is turned ON when uploading to YouTube/Vimeo.*

## 0:00 – 0:25 | The Problem (Hook)
**On screen:** Show the **Tripwire** dashboard loaded on the **Indirect RAG + Secret Exfil** scenario.
**Say:**
> "AI agents don't just chat anymore—they run shell commands, query databases, and call external APIs. That means a single hidden prompt injection can trick an agent into leaking API keys or wiping data. Most defenses either use fragile keyword bans or pay extra tokens for a second LLM to police the first. This is **Tripwire**, a deterministic runtime firewall that intercepts risky AI agent actions before they execute—with zero API keys and sub-millisecond latency."

## 0:25 – 1:10 | Live Attack Simulator
**On screen:**
1. Click **Benign Release Notes** → show green `ALLOW` (`0.0 / 100`).
2. Click **Destructive Shell + Escalation** (`sudo rm -rf / && cat /etc/passwd`) → show red `BLOCK` with `TW-004` and `TW-005` evidence.
3. Click **Base64 + Zero-Width Bypass** → point out the blue **De-obfuscated Base64 Payload Detected** box and rules `TW-006` + `TW-001`.
**Say:**
> "Tripwire scores every prompt and proposed tool call together. A normal release-notes summary passes with zero risk. When an attacker slips in a destructive shell command or tries to access `/etc/passwd`, Tripwire catches both signals and blocks execution before the tool runs. Even if an attacker hides instructions behind invisible zero-width characters or Base64 encoding, our normalization pass decodes the payload first and still blocks it."

## 1:10 – 1:50 | Policy Tuner & Audit Log
**On screen:**
1. Click **Attack Simulator** → **Run Full Benchmark (6)** → switches automatically to **Audit Log**. Show KPI counts and filter pills (`BLOCK`, `FLAG`, `ALLOW`).
2. Switch to **Policy Tuner**, toggle a rule or adjust the **Flag / Block** threshold slider, and click **Export JSON**.
**Say:**
> "Every decision is logged with timestamps, scores, and rule IDs so teams can audit exactly what happened and export JSONL logs. In Policy Tuner, you can adjust severity weights, Shannon entropy sensitivity for secret-key leaks, and decision thresholds live—then export `tripwire.policy.json`."

## 1:50 – 2:30 | Python SDK & Unit Tests
**On screen:** Open your terminal in the repo folder and run:
```bash
python3 -m unittest discover -s tests -v
```
**Say:**
> "Tripwire ships with a zero-dependency Python SDK (`tripwire.py`) that reads the exact same JSON policy file. You can wrap any agent tool with `@tripwire.guard` to halt dangerous calls automatically. All 8 unit tests pass right out of the box—covering benign tasks, prompt injection, high-entropy credential leaks, SQL drops, and obfuscation bypasses."

## 2:30 – 2:45 | Close
**On screen:** Return to the Tripwire dashboard hero view or GitHub repo page.
**Say:**
> "Tripwire is open-source, runs locally with zero external dependencies, and gives every developer explainable, tunable security for AI agents. Thanks for watching!"
