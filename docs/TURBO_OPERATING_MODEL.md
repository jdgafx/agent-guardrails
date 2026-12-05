# NDAI Airlock — Turbo Operating Model (30–50 Agent Fleets)

**NDAI Airlock** solves the core paradox of autonomous engineering fleets: **how to run 30–50 coding agents at full Turbo speed without sacrificing deterministic security or burning human attention on trivial approvals.**

Traditional guardrails treat every action symmetrically (prompting humans on `rm`, `git commit`, and `git push` alike) or rely on slow LLM-as-a-judge checks (`500–2000ms` per call). NDAI Airlock replaces symmetric friction with **3-Zone Asymmetric Blast-Radius Gating**.

---

## 1. The 3-Zone Blast-Radius Architecture

| Zone | Decision | Latency | Scope | Human Effort |
| :--- | :--- | :--- | :--- | :--- |
| **Zone 0** | `ALLOW` | `<3 ms` | Reads (non-secret), repo/worktree edits, builds, tests, git branches/commits, staging deploys, email **drafts**, headless Playwright QA | **Zero prompts** (100% autonomous) |
| **Zone 1** | `BLOCK` | `<3 ms` | `--force` push, `rm -rf /` or `~`, `git reset --hard`, leaked API/private keys, `.env`/credential reads, prod domain overwrites, mock/fake-`PASS` fallbacks, silent `toolautosubmit` | **Zero prompts** (deterministic fail-closed block) |
| **Zone 2** | `ESCALATE` | `<3 ms` | External email sends (`gmail.send`, `resend`), protected `main`/`prod` pushes or releases, billing/payment mutations, account/repo/infra deletion | **1-Line Go/No-Go** table |

---

## 2. Master-Dispatch Topology (Thin Coordinator + Isolated Worktrees)

To scale to 30–50 concurrent agents cleanly:

1. **Thin Coordinator:** Never executes heavy file edits, test suites, or log parsing directly. Dispatches bounded slices to isolated workers and monitors the **Context Meter**:
   - `<65%` fill: normal dispatch.
   - `>=65%` fill: warn and finish active slice.
   - `>=75%` fill (or `>=3` compactions): deterministic session handoff / refresh.
2. **Worktree Isolation (`workspace: share` / `git worktree`):**
   - Every writer agent operates in its own isolated git worktree and feature branch.
   - Two agents never edit the same working directory concurrently.
   - Merges into local `main` happen only after `hooks/pre_commit.sh` (`secret_scan.py` + `zero_mock_gate.py`) and local tests pass.
3. **Fail-Closed Verification:**
   - No `PASS`-on-error catch blocks, no `|| true`, no `return true // TODO` stubs.
   - Every evaluation emits an immutable record to `airlock-audit.jsonl` (`timestamp`, `agent`, `repo`, `zone`, `rule_id`, `action_hash`, `decision`).

---

## 3. Declarative Cost-Tiering (`policy/cost-policy.json`)

Do not burn frontier reasoning tokens on directory scans or QA sweeps:

| Tier | Models | Fleet Role | Max Cost / Task |
| :--- | :--- | :--- | :--- |
| **Tier 0 — Scout & QA** | `gemini-3.8-flash`, `claude-haiku-4-5`, `gpt-5-mini` | Repo discovery, grep, ledger triage, headless Playwright QA, lint checks | `$0.05` |
| **Tier 1 — Builder** | `claude-sonnet-4-6`, `gpt-5-codex`, `gemini-3.8-flash` | Isolated worktree implementation, hooks, adapters, test suites | `$0.75` |
| **Tier 2 — Architect & Gate** | `claude-opus-4-6`, `gpt-5-pro` | System architecture, adversarial audits, complex conflict resolution, final gate | `$3.00` |

**Invariant:** `zone_1_hooks_never_call_llm: true` and `tier_0_never_bypasses_zone_1_or_zone_2: true`. Model tiering optimizes cost/throughput while Zone 1 & Zone 2 invariants remain strictly deterministic.

---

## 4. Rapid 1-Line Human Go/No-Go Format

When a fleet reaches a **Zone 2** boundary (or batches multi-change proposals), the coordinator stops and presents one compact table so a human reviewer can decide in 3 seconds:

```markdown
| # | Thing | Proposed Change | Why / What It Does / Benefit |
| :--- | :--- | :--- | :--- |
| 1 | `origin/main` push | `git push origin main` (`a1b2c3d`) | Publishes verified release after 100% test + zero-mock pass |
| 2 | Gmail Draft -> Send | Send pre-reviewed draft `#d-9182` | Delivers final customer handoff after human sign-off |
```

Human replies `"all go"`, `"1 go, 2 no"`, or `"go except 2"`. Zero prose walls, zero alert fatigue.
