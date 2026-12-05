# AGENTS.md — NDAI Airlock Universal Fleet Contract

This repository is governed by **NDAI Airlock** (*3-Zone Asymmetric Blast-Radius Gating*).
Every coding agent, swarm worker, and CI/QA runner (Antigravity, AGY CLI, Claude Code, Codex, OpenCode, GrokBuild, Replit, Bolt, Pi, OMP) MUST obey this contract:

1. **Pre-Exec Gate (`<5ms`, Fail-Closed):**
   - Route shell/tool commands through `hooks/pre_exec.sh "<cmd>"` (or `python3 hooks/airlock_gate.py --stdin-json`).
   - Exit `0` = Zone 0 `ALLOW`; Exit `2` = Zone 1 `BLOCK` (abort immediately); Exit `3` = Zone 2 `ESCALATE` (stop and request 1-line human Go/No-Go).
2. **Pre-Commit Gate (`hooks/pre_commit.sh`):**
   - Never commit secrets (`hooks/secret_scan.py`), production configs, or mock/fake-PASS fallbacks (`hooks/zero_mock_gate.py`).
3. **SOC2 Audit Trail (`airlock-audit.jsonl`):**
   - Log every decision with timestamp, agent, repo, zone, rule_id, and SHA-256/FNV-64 action hash.
4. **Model Tiering (`policy/cost-policy.json`):**
   - Use Tier 0 (`gemini-3.8-flash`/`claude-haiku-4-5`/`gpt-5-mini`) for scans/QA, Tier 1 (`claude-sonnet-4-6`/`gpt-5-codex`) for worktree builds, and Tier 2 (`claude-opus-4-6`/`gpt-5-pro`) only for architecture and final gates.
5. **WebMCP / Browser Safety (`web/airlock-webmcp.js`):**
   - Never emit or trigger `toolautosubmit`; require human confirmation on real form/booking submits and restrict QA emails to `@example.com` / `@airlock-test.invalid`.
