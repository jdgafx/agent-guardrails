---
name: ndai-airlock
description: NDAI Airlock — Turbo-Safe Guardrails for Autonomous Agent Fleets using 3-Zone Asymmetric Blast-Radius Gating (Zone 0 full-speed autonomous, Zone 1 deterministic <5ms hard trips, Zone 2 human 1-line Go/No-Go at irreversible boundaries).
---

# NDAI Airlock — Canonical Agent Skill

Enforce **3-Zone Asymmetric Blast-Radius Gating** across every autonomous worker, subagent, and coding CLI without throttling local engineering speed.

## Canonical Sources
- Policy: `policy/airlock-policy.json`
- Cost & Model Tiering: `policy/cost-policy.json`
- Pre-Exec Gate (`<5ms`): `hooks/pre_exec.sh`
- Pre-Commit Gate (Secret + Zero-Mock): `hooks/pre_commit.sh`
- SOC2 Audit Ledger: `airlock-audit.jsonl` (via `hooks/ledger.py`)

## The 3 Zones
1. **Zone 0 — Full-Speed Autonomous (`ALLOW`, exit `0`):**
   - File reads (non-secret), repo/worktree edits, local builds/tests, git worktree branches & commits, staging deploys, Gmail/email **Drafts**, headless Playwright QA.
   - Run with zero human interruption.
2. **Zone 1 — Deterministic `<5ms` Hard Trips (`BLOCK`, exit `2`):**
   - Zero-LLM, fail-closed blocks on `git push --force` / `-f`, destructive `rm -rf /` or `~`, `git reset --hard` / `clean -f`, leaked API keys/private keys, direct `.env`/credential reads, autonomous prod domain/config overwrites, mock/stub/`PASS`-on-error fallbacks, and silent WebMCP `toolautosubmit`.
3. **Zone 2 — Human 1-Line Go/No-Go (`ESCALATE`, exit `3`):**
   - Pause ONLY at true external blast-radius: external email sends (`gmail.send`, `resend`), protected `main`/`prod` pushes or releases, billing/payment mutations, and account/repo/live infra deletions.
   - Present a 1-line Go/No-Go table (`| # | Thing | Proposed Change | Why / What It Does / Benefit |`) and wait for explicit `go`.
