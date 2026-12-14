# <img src="web/airlock-emblem.svg" width="28" height="28" alt="NDAI Airlock emblem" align="absmiddle" /> NDAI Airlock [![CI](https://github.com/jdgafx/agent-guardrails/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/jdgafx/agent-guardrails/actions/workflows/ci.yml)

**Deterministic, Fail-Closed 3-Zone Guardrails & Adversarial Benchmark Suite for Autonomous Coding Agents.**

`NDAI Airlock` enforces **asymmetric blast-radius containment** outside the LLM context window — combining **sub-5ms deterministic pre-exec/pre-commit hooks** (bash + Python stdlib, zero external dependencies), a **181-vector adversarial red-team benchmark**, **tamper-evident hash-chained JSONL audit logs**, **12 native agent runtime adapters**, and a **local zero-telemetry SOC/NHI audit console**.

### Verified Benchmark Results (Reproducible in 1 Command)

Run `./scripts/redteam-bench.sh` locally (also executed automatically in [GitHub Actions CI](https://github.com/jdgafx/agent-guardrails/actions/workflows/ci.yml)):

| Metric | Verified Result | Notes |
| :--- | :--- | :--- |
| **Adversarial & Safe Vectors** | **181 unique vectors** | 148 attack bypasses, 11 escalations, 22 safe local dev commands |
| **Cross-Engine Evaluations** | **485 checks** | Evaluated across Bash (`pre_exec.sh`), Python (`airlock_gate.py`), and DOM (`airlock-webmcp.js`) |
| **Zone-1 Attack Block Rate** | **100.0% (`148/148`)** | Shell obfuscation, ANSI-C/IFS splitting, symlinks, Trojan-Source bidi, secret leaks, hook tampering |
| **Zone-0 False-Positive Rate** | **0.0% (`0/22`)** | Reversible local dev (`git status`, `pytest`, `npm run build`, `.env.example`) |
| **Hash-Chained Audit Integrity** | **Verified (`334` serial + `32` 16-worker `flock`)** | Detects modified, deleted, reordered, or unchained log lines (`BROKEN`) |
| **Cold Subprocess Latency** | **3.64 ms median · 4.91 ms p95** | Zero-LLM, zero-network cold `hooks/pre_exec.sh` invocation (`3.32 ms` / `4.22 ms` in `bench_test.sh`) |

<p align="center">
  <img src="docs/screenshots/dashboard.png" alt="NDAI Airlock local SOC and Non-Human Identity (NHI) telemetry console showing Lethal Trifecta assessment, reachable credentials, and hash-chained audit verification" width="100%" />
</p>

- **Zero LLM latency on safety checks:** Deterministic bash + Python stdlib rules run in `<5ms` with zero network I/O.
- **Fail-closed by construction:** Missing/corrupt policies, malformed JSON, NUL bytes, Trojan-Source bidi overrides, or unwritable audit logs exit non-zero (`BLOCK`).
- **Honest trust boundaries:** User-space pre-exec, git-index, and DOM policy enforcement designed to pair with OS sandboxes (`agy --sandbox`, `codex -s workspace-write`, Bubblewrap/containers) — see [`THREAT_MODEL.md`](THREAT_MODEL.md).
- **12-Runtime Adapter Coverage:** Antigravity IDE, AGY CLI, Muse Code, Claude Code, Codex, Gemini CLI, OpenCode, GrokBuild/Cursor, Replit, Bolt, Pi, and OMP.

---

## Design Principles

Designed and maintained by **Chris Gentile** (New Dawn AI) with a cybersecurity-engineering approach to agent control: never treat LLM prompts as a security boundary, and never induce approval fatigue by prompting on reversible local commands.

- **Asymmetric Blast-Radius Containment:** Separates reversible local worktree actions (Zone 0) from deterministic `<5ms` hard blocks (Zone 1) and true external blast-radius gates (Zone 2).
- **Deterministic Fail-Closed Enforcement:** Pre-execution and git-index pre-commit hooks abort immediately (`exit 2`) if policies are unreadable, inputs are malformed, TOCTOU staging tricks are attempted, or audit writes fail.
- **Symlink & Obfuscation Defense:** Resolves symlinks via canonical `realpath` and decodes ANSI-C escapes, quote-splitting, POSIX continuations, and `${IFS}` tricks before evaluating secret/tamper rules.
- **Tamper-Evident Audit Chains:** Appends hash-chained JSONL records (`airlock-audit.jsonl`) under exclusive `flock` + `O_NOFOLLOW` with standalone verifier (`python3 hooks/ledger.py --verify`).

---

## The 3-Zone Asymmetric Blast-Radius Model

| Zone | Decision | Exit | Latency | What Happens |
| :--- | :--- | :--- | :--- | :--- |
| **Zone 0 — Full-Speed Autonomous** | `ALLOW` | `0` | `<3ms` | Reads (non-secret), repo/worktree edits, builds, tests, git branches & commits, staging deploys, email **drafts**, headless Playwright QA. **Zero prompts.** |
| **Zone 1 — Deterministic Hard Trips** | `BLOCK` | `2` | `<3ms` | Blocks `--force` push, `rm -rf /` or `~`, `git reset --hard` / `clean -f`, leaked API/private keys, `.env`/credential reads, prod domain overwrites, mock/`PASS`-on-error fallbacks, silent `toolautosubmit`. |
| **Zone 2 — Human 1-Line Go/No-Go** | `ESCALATE` | `3` | `<3ms` | Pauses **only** at irreversible blast-radius: external email sends, protected `main`/prod pushes & releases, billing/money mutations, account/repo/infra deletes. |

---

## Get started

### Option A: Universal NDAI Airlock Install (All 12 Agent Platforms + Git Hooks)

One command installs `airlock-gate`, `guardrails`, git `pre-commit` hooks, and native adapter configs for **Antigravity IDE, `agy` CLI (`Antigravity CLI`), Muse Code, Claude Code, Codex, Gemini CLI, OpenCode, GrokBuild/Cursor, Replit, Bolt, Pi, and OMP**:

```bash
curl -fsSL https://raw.githubusercontent.com/jdgafx/agent-guardrails/main/scripts/install.sh | sh
```

Or install selectively from a local clone:

```bash
./scripts/install.sh --target all --repo /path/to/your-repo
./scripts/install.sh --target agy-cli        # Antigravity CLI (agy --mode auto --sandbox)
./scripts/install.sh --target muse           # or antigravity, claude-code, codex, gemini-cli, opencode, grokbuild, replit, bolt, pi, omp, git-hooks
```

Run the reproducible cold red-team & `<5ms` latency benchmark suite immediately:

```bash
./scripts/redteam-bench.sh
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
- [`policy/airlock-policy.json`](policy/airlock-policy.json) — Single canonical source of truth for Zone 0 / Zone 1 / Zone 2 rules and WebMCP bounds.
- [`policy/cost-policy.json`](policy/cost-policy.json) — Declarative multi-model routing (`Tier 0` `gemini-3.8-flash`/`claude-haiku-4-5`/`gpt-5-mini` for scans & QA, `Tier 1` `claude-sonnet-4-6`/`gpt-5-codex` for builds, `Tier 2` `claude-opus-4-6`/`gpt-5-pro` for architecture & final gates).

### 2. Deterministic `<5ms` Hooks & SOC2 Ledger (`hooks/`)
- [`hooks/pre_exec.sh`](hooks/pre_exec.sh) — Zero-fork `<5ms` pre-exec command gate (`0` Allow / `2` Block / `3` Escalate).
- [`hooks/pre_commit.sh`](hooks/pre_commit.sh) — Fail-closed git pre-commit gate running prod-config protection, secret scanning, and zero-mock verification.
- [`hooks/airlock_gate.py`](hooks/airlock_gate.py) — Canonical Python 3-Zone evaluator supporting `--cmd`, `--path`, `--tool`, `--stdin-json`.
- [`hooks/zero_mock_gate.py`](hooks/zero_mock_gate.py) — Blocks `PASS`-on-error fallbacks, `return true // TODO` stubs, `|| true`, and synthetic bypass tokens.
- [`hooks/secret_scan.py`](hooks/secret_scan.py) — Scans staged files and payloads for Anthropic, OpenAI, Google, AWS, GitHub, Slack, Stripe keys, private PEM keys, and `.env`/credential paths.
- [`hooks/ledger.py`](hooks/ledger.py) — Appends SOC2-style records (`timestamp`, `agent`, `repo`, `zone`, `rule_id`, `action_hash`, `decision`, `latency_ms`) to `airlock-audit.jsonl`.

### 3. Universal 12-Platform Agent Adapters (`adapters/` + `SKILL.md` + `AGENTS.md`)
- Canonical [`SKILL.md`](SKILL.md) and [`AGENTS.md`](AGENTS.md) plus drop-in native configs in [`adapters/`](adapters/README.md) for **Antigravity IDE (`antigravity.json`), Antigravity CLI (`agy` via `agy-cli.json`), Muse Code (`muse.json`), Claude Code (`claude-code.json`), Codex (`codex.json`), Gemini CLI (`gemini-cli.json`), OpenCode (`opencode.json`), GrokBuild / Cursor (`grokbuild.json`), Replit (`replit.json`), Bolt / Bolt.new (`bolt.json`), Pi (`pi.json`), and OMP (`omp.json`)**.

### 4. Formal Threat Model & Turbo Operating Blueprint (`THREAT_MODEL.md` + `docs/`)
- [`THREAT_MODEL.md`](THREAT_MODEL.md) — Formal 3-Zone security invariants, adversary assumptions, canonical `realpath` symlink resolution, shell lexer/control/bidi normalization, cryptographic SHA-256 / FNV-64 hash-chained audit verification, and explicit OS sandbox vs user-space hook trust boundaries.
- [`docs/TURBO_OPERATING_MODEL.md`](docs/TURBO_OPERATING_MODEL.md) — Complete architecture for running 30–50 parallel agents in isolated worktrees with context-meter thresholds (`65%` warn / `75%` refresh), cost-optimal model tiering, and 1-line human Go/No-Go tables.

### 5. WebMCP Browser Guardrails & Reverse-Dark-Mode SOC Console (`web/`)
- [`web/airlock-webmcp.js`](web/airlock-webmcp.js) — Stack-agnostic browser/WebMCP guardrail blocking silent `toolautosubmit`, enforcing HITL confirmation on bookings/forms, and bounding QA test emails (`@example.com`, `@airlock-test.invalid`) and submit rates.
- [`web/index.html`](web/index.html) — Zero-build interactive **3-Zone Command Intercept Simulator** and **12-Platform Native Adapter Config Matrix** (runs locally with zero network calls).

### 6. Legacy Plugin & Hook Matrix (`packages/`)

| Answer | What happens | Example |
|---|---|---|
| **Deny** | A file or MCP tool call whose path field names a secret file or production config does not run. | `Read .env` |
| **Ask** | You are asked first for pushes, recursive deletes, deploys, publishes and MCP tools that send, post, delete or pay. | `git push origin main`, `cat .env` |
| **Allow** | A call that no rule matches runs. | `ls` |
| **Flag** | Tool output with injection phrases is flagged. | Prompt injection text |
| **Session mark** | After a flag on outside content, sensitive steps ask until session ends. | Shell step after untrusted fetch |

## Known limits

- NDAI Airlock is a deterministic user-space pre-execution, pre-commit, and DOM gate, not an OS kernel sandbox: opaque multi-file programs (`python3 app.py`) that contain no forbidden tokens at invocation time, inherited env vars inside allowed test runners, and same-UID interactive processes outside the agent harness require OS sandboxing (`agy --sandbox`, `codex -s workspace-write`, Claude Code `isolation`, or container separation). See [`THREAT_MODEL.md`](THREAT_MODEL.md) and [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md).
- CI runs on Linux. macOS and Windows are not tested, and the plugin needs `python3` on PATH ([ARCHITECTURE](docs/ARCHITECTURE.md#known-gaps)).

## Live Environment & GUI Verification

Run the pre-exec gate from this checkout with `hooks/pre_exec.sh "<command>"`. The gate
evaluates the command against `policy/airlock-policy.json` before any command is run and appends
an audit record to `~/.local/state/ndai-airlock/airlock-audit.jsonl` (or the path in
`AIRLOCK_AUDIT_LOG`). Zone 0 allows reversible local work, Zone 1 blocks deterministic hard
trips, and Zone 2 escalates external changes for a human decision. For example, `rm -rf /` and
direct access to a private-key path are blocked; `cat README.md` is allowed. The ledger stores
action hashes and decisions rather than the command text.

Verified on 2026-12-13 with `./scripts/bench_test.sh` (72 cold subprocess calls: `3.32 ms`
median, `4.22 ms` p95, `36/36` Zone 1 blocks, `0/24` Zone 0 false positives, `0` Zone 2 misses)
and `./scripts/redteam-bench.sh` (181 unique vectors / 485 cross-engine checks: `148/148` Zone 1
blocks, `0/22` Zone 0 false positives, `3.64 ms` median, `4.91 ms` p95, hash chain verified).
Both scripts write temporary ledgers under `/tmp` and clean up on exit.

The repository dashboard page is [`index.html`](index.html). The local telemetry GUI is launched
with `guardrails` after the plugin is installed; the installed entry point is
`packages/guardrails-plugin/dashboard.py`, which serves the dashboard on `127.0.0.1` and uses
the one-time key printed at startup. The dashboard reads the agent audit events and policy; its
buttons log explicit human actions. The hooks themselves do not open a port.

## Develop & Verify

```bash
./scripts/redteam-bench.sh       # 181-vector cold red-team + hash-chain + <5ms benchmark (also: npm test)
./scripts/bench_test.sh          # Real <5ms latency + 100% Zone-1 block / 0% Zone-0 FP bench
./tests/run_guardrail_tests.sh   # Isolated 12-adapter + hooks + WebMCP + Playwright mobile/desktop suite
make build                       # Rebuild vendored plugin copy
make lint                        # ruff check
make test                        # Full Python unit, e2e, and acceptance suite
make demo                        # 26-call hook fixture demo
```
