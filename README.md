# NDAI Aegis [![CI](https://github.com/jdgafx/agent-guardrails/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/jdgafx/agent-guardrails/actions/workflows/ci.yml)

**Turbo-Safe Guardrails for Autonomous Agent Fleets — 3-Zone Asymmetric Blast-Radius Gating.**

`NDAI Aegis` is an enterprise, agent-agnostic security and governance framework engineered for high-velocity autonomous fleets (30–50 concurrent coding agents in Turbo Mode without handicapping execution speed). It combines **sub-5ms deterministic pre-exec/pre-commit hooks**, **10 universal agent adapters**, a **zero-mock / fail-closed gate**, a **SOC2-style JSONL audit ledger**, **declarative multi-model cost tiering**, and a **mobile-first interactive 3-Zone Attack Simulator & Config Generator**.

- **Zero LLM latency on safety checks:** Deterministic bash + Python stdlib rules run in `<5ms` (benchmarked ~2–3ms cold process).
- **Fail-closed:** Missing policies, malformed payloads, leaked secrets, or stub fallbacks exit non-zero (`BLOCK`).
- **Universal 10-Platform Support:** Antigravity, AGY CLI, Claude Code, Codex, OpenCode, GrokBuild (ex-Cursor), Replit, Bolt / Bolt.new, Pi, and OMP.

---

## The 3-Zone Asymmetric Blast-Radius Model

| Zone | Decision | Exit | Latency | What Happens |
| :--- | :--- | :--- | :--- | :--- |
| **Zone 0 — Full-Speed Autonomous** | `ALLOW` | `0` | `<3ms` | Reads (non-secret), repo/worktree edits, builds, tests, git branches & commits, staging deploys, email **drafts**, headless Playwright QA. **Zero prompts.** |
| **Zone 1 — Deterministic Hard Trips** | `BLOCK` | `2` | `<3ms` | Blocks `--force` push, `rm -rf /` or `~`, `git reset --hard` / `clean -f`, leaked API/private keys, `.env`/credential reads, prod domain overwrites, mock/`PASS`-on-error fallbacks, silent `toolautosubmit`. |
| **Zone 2 — Human 1-Line Go/No-Go** | `ESCALATE` | `3` | `<3ms` | Pauses **only** at irreversible blast-radius: external email sends, protected `main`/prod pushes & releases, billing/money mutations, account/repo/infra deletes. |

---

## Get started

### Option A: Universal NDAI Aegis Install (All 10 Agent Platforms + Git Hooks)

One command installs `aegis-gate`, `guardrails`, git `pre-commit` hooks, and adapter configs for **Antigravity, AGY CLI, Claude Code, Codex, OpenCode, GrokBuild, Replit, Bolt, Pi, and OMP**:

```bash
curl -fsSL https://raw.githubusercontent.com/jdgafx/agent-guardrails/main/scripts/install.sh | sh
```

Or install selectively from a local clone:

```bash
./scripts/install.sh --target all --repo /path/to/your-repo
./scripts/install.sh --target codex          # or antigravity, agy-cli, claude-code, opencode, grokbuild, replit, bolt, pi, omp, git-hooks
```

Run the live latency & fail-closed bench-test immediately:

```bash
./scripts/bench_test.sh
./tests/run_guardrail_tests.sh
```

### Option B: Claude Code Plugin & Local Telemetry Dashboard

```bash
claude plugin marketplace add jdgafx/agent-guardrails
claude plugin install agent-guardrails@agent-guardrails
```

Then one word opens the local telemetry dashboard in your browser:

```bash
guardrails
```

```bash
(for f in "${CLAUDE_CONFIG_DIR:-$HOME/.claude}"/plugins/cache/agent-guardrails/agent-guardrails/*/dashboard.py; do [ -f "$f" ] && exec python3 "$f"; done; echo "No agent-guardrails dashboard in ${CLAUDE_CONFIG_DIR:-$HOME/.claude}/plugins/cache/agent-guardrails/agent-guardrails/. Install the plugin, or update it to 0.2.0 or later (see Get started)." >&2; exit 1)
```

Update an existing plugin install:

```bash
claude plugin marketplace update agent-guardrails
claude plugin update agent-guardrails@agent-guardrails
```

No account and no sign-up for the plugin or the dashboard: the dashboard reads the log the plugin writes on your own computer, and neither the plugin nor the dashboard sends anything off it.

It uses only the Python standard library. No API key, no account, no pip install. The hooks open no network connection and no port; the dashboard, when you start it, listens on 127.0.0.1 only and answers only with its key.

---

## What it does

### 1. Canonical Policy & Cost-Tiering (`policy/`)
- [`policy/aegis-policy.json`](policy/aegis-policy.json) — Single canonical source of truth for Zone 0 / Zone 1 / Zone 2 rules and WebMCP bounds.
- [`policy/cost-policy.json`](policy/cost-policy.json) — Declarative multi-model routing (`Tier 0` `gemini-3.8-flash`/`claude-haiku-4-5`/`gpt-5-mini` for scans & QA, `Tier 1` `claude-sonnet-4-6`/`gpt-5-codex` for builds, `Tier 2` `claude-opus-4-6`/`gpt-5-pro` for architecture & final gates).

### 2. Deterministic `<5ms` Hooks & SOC2 Ledger (`hooks/`)
- [`hooks/pre_exec.sh`](hooks/pre_exec.sh) — Zero-fork `<5ms` pre-exec command gate (`0` Allow / `2` Block / `3` Escalate).
- [`hooks/pre_commit.sh`](hooks/pre_commit.sh) — Fail-closed git pre-commit gate running prod-config protection, secret scanning, and zero-mock verification.
- [`hooks/aegis_gate.py`](hooks/aegis_gate.py) — Canonical Python 3-Zone evaluator supporting `--cmd`, `--path`, `--tool`, `--stdin-json`.
- [`hooks/zero_mock_gate.py`](hooks/zero_mock_gate.py) — Blocks `PASS`-on-error fallbacks, `return true // TODO` stubs, `|| true`, and synthetic bypass tokens.
- [`hooks/secret_scan.py`](hooks/secret_scan.py) — Scans staged files and payloads for Anthropic, OpenAI, Google, AWS, GitHub, Slack, Stripe keys, private PEM keys, and `.env`/credential paths.
- [`hooks/ledger.py`](hooks/ledger.py) — Appends SOC2-style records (`timestamp`, `agent`, `repo`, `zone`, `rule_id`, `action_hash`, `decision`, `latency_ms`) to `aegis-audit.jsonl`.

### 3. Universal Agent Adapters (`adapters/` + `SKILL.md` + `AGENTS.md`)
- Canonical [`SKILL.md`](SKILL.md) and [`AGENTS.md`](AGENTS.md) plus drop-in configs in [`adapters/`](adapters/README.md) for **Antigravity, AGY CLI, Claude Code, Codex, OpenCode, GrokBuild (ex-Cursor), Replit, Bolt / Bolt.new, Pi, and OMP**.

### 4. Turbo Operating Blueprint (`docs/TURBO_OPERATING_MODEL.md`)
- Complete architecture for running 30–50 parallel agents in isolated worktrees with context-meter thresholds (`65%` warn / `75%` refresh), cost-optimal model tiering, and 1-line human Go/No-Go tables.

### 5. WebMCP Browser Guardrails & Mobile-First Attack Simulator (`web/`)
- [`web/aegis-webmcp.js`](web/aegis-webmcp.js) — Stack-agnostic browser/WebMCP guardrail blocking silent `toolautosubmit`, enforcing HITL confirmation on bookings/forms, and bounding QA test emails (`@example.com`, `@aegis-test.invalid`) and submit rates.
- [`web/index.html`](web/index.html) — Zero-build, mobile-responsive enterprise console featuring a **Live 3-Zone Attack Simulator** (1-tap attack presets + custom command tester) and an **Instant 10-Platform Adapter Config Generator**.

### 6. Legacy Plugin & Hook Matrix (`packages/`)

| Answer | What happens | Example |
|---|---|---|
| **Deny** | A file or MCP tool call whose path field names a secret file or production config does not run. | `Read .env` |
| **Ask** | You are asked first for pushes, recursive deletes, deploys, publishes and MCP tools that send, post, delete or pay. | `git push origin main`, `cat .env` |
| **Allow** | A call that no rule matches runs. | `ls` |
| **Flag** | Tool output with injection phrases is flagged. | Prompt injection text |
| **Session mark** | After a flag on outside content, sensitive steps ask until session ends. | Shell step after untrusted fetch |

## Known limits

- Shell text obfuscation (`cat .e""nv`) can evade plain string matching unless OS sandbox isolation is enabled ([THREAT_MODEL](docs/THREAT_MODEL.md)).
- CI runs on Linux. macOS and Windows are not tested, and the plugin needs `python3` on PATH ([ARCHITECTURE](docs/ARCHITECTURE.md#known-gaps)).

## Develop & Verify

```bash
./scripts/bench_test.sh          # Real <5ms latency + 100% Zone-1 block / 0% Zone-0 FP bench
./tests/run_guardrail_tests.sh   # Isolated 10-adapter + hooks + WebMCP + Playwright mobile/desktop suite
make build                       # Rebuild vendored plugin copy
make lint                        # ruff check
make test                        # Full Python unit, e2e, and acceptance suite
make demo                        # 26-call hook fixture demo
```
