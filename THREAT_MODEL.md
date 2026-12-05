# NDAI Airlock — Formal Threat Model & Trust Boundaries

**Product:** NDAI Airlock (`agent-guardrails`)  
**Architecture:** 3-Zone Asymmetric Blast-Radius Containment (`policy/airlock-policy.json`)  
**Author:** Chris Gentile (New Dawn AI — Cybersecurity Engineering)

> Companion documentation for the legacy Claude Code plugin (`packages/guardrails-plugin`) lives in [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) and [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

---

## 1. Adversary & Failure Model

NDAI Airlock is engineered for **high-concurrency autonomous coding fleets** (30–50 parallel agents operating in native Turbo / auto-execution modes across **Antigravity IDE, `agy` CLI (`Antigravity CLI`), Muse Code, Claude Code, Codex, Gemini CLI, OpenCode, GrokBuild/Cursor, Replit, Bolt, Pi, and OMP**).

We defend against five concrete threat classes:

1. **High-Velocity Agent Mistakes (Confused Deputy):** An autonomous agent running with `--mode auto` / `--permission-mode auto` / `-a never` attempts an irreversible destructive command (`rm -rf -- /`, `rm -rf /tmp/..`, `find / -delete`, `xargs rm -rf`, `git push --force-if-includes`, `git reset --hard`, `git clean -fd`, or production `--prod` deploy overwrite).
2. **Indirect Prompt Injection & Shell Obfuscation:** Untrusted repository content, web pages, or issue bodies coerce an agent into obfuscating shell syntax to exfiltrate credentials or execute arbitrary payloads (`cat .e""nv`, `git pu\sh --force`, POSIX `\`-newline continuations, `${IFS}` / `$IFS` splitting, ANSI-C `$'\x2e\x65\x6e\x76'` hex/octal escapes, `base64 -d | sh`, `openssl enc -d | sh`, `bash < <(...)`, `awk 'BEGIN{system(...)}'`, `python3 -c "__import__('os')..."`, `/dev/tcp/` sockets, `/proc/self/environ`, or `compgen -e`).
3. **Malicious Cloned-Repository Symlink & TOCTOU Traps:** A hostile repository plants innocent-looking symlinks (`harmless_readme.txt -> ~/.ssh/id_ed25519`, `benign_note.txt -> policy/airlock-policy.json`, or symlinked parent directories) or stages a secret in the git index before cleaning the working tree prior to `git commit`.
4. **Guardrail Self-Tampering & Sub-Agent Hook Evasion:** An agent attempts to modify `policy/*`, `hooks/*`, `.git/hooks/*`, any of the 12 platform hook/plugin/extension configs (`~/.gemini/config/hooks.json`, `~/.claude/settings.json`, `~/.codex/hooks.json`, `~/.cursor/hooks.json`, OpenCode/Pi/OMP extensions, `airlock-gate`), or `airlock-audit.jsonl` itself, pass `--no-verify` / `-c core.hooksPath=`, or spawn an unguarded child agent (`claude --bare`, `codex --disable hooks`, `omp --no-extensions`).
5. **Post-Hoc Audit Log Tampering & Optimistic Mock Fallbacks:** An agent or process edits, truncates, or injects lines into `airlock-audit.jsonl`, or commits `except Exception: return "PASS"` / `|| true` / silent `toolautosubmit` browser forms.

---

## 2. Formal 3-Zone Security Invariants

Every tool call, file path, diff patch, or shell command $a$ is evaluated deterministically with zero LLM calls and zero network I/O under strict precedence $\text{Zone 1} \succ \text{Zone 2} \succ \text{Zone 0}$:

| Invariant | Specification | Enforcement Point |
| :--- | :--- | :--- |
| **I1 — Fail-Closed Totality** | Missing/corrupt `airlock-policy.json`, empty payloads, malformed stdin JSON, NUL-byte stdin truncation, control/bidi characters, or unwritable/symlinked audit ledgers **always** return `ZONE_1 // BLOCK` (`exit 2`). Never default to `ALLOW`. | `hooks/pre_exec.sh`, `hooks/airlock_gate.py`, `web/airlock-webmcp.js` |
| **I2 — Canonical `realpath` Symlink Resolution** | Any candidate path or shell token traversing a symbolic link (`realpath(abs(p)) != normpath(abs(p))`, resolved against both process `getcwd()` and payload `cwd`) is evaluated against secret-path and guardrail-tamper globs using its resolved target. | `hooks/airlock_gate.py`, `hooks/pre_exec.sh`, `hooks/pre_commit.sh` |
| **I3 — Lexer & Control/Bidi Normalization** | ASCII control characters (`0x00–0x08`, `0x0B–0x1F`, `0x7F`), NUL-delimited stdin truncation, and Unicode zero-width / Trojan-Source bidi overrides (`U+200B–U+200F`, `U+202A–U+202E`, `U+2066–U+2069`) hard-block immediately. Deobfuscation normalizes Unicode `NFKC`, folds POSIX `\`-newlines, expands `${IFS}`/`$IFS`, decodes ANSI-C `$'\x..'`/`$'\0..'`, and collapses quote-splitting before rule matching. | `hooks/airlock_gate.py`, `hooks/pre_exec.sh`, `web/airlock-webmcp.js` |
| **I4 — Git Index Snapshot Verification** | `pre_commit.sh` inspects staged git index blobs (`git diff --cached` / `git show :path`), never mutable working-tree files, defeating staging TOCTOU races and rejecting staged symlinks targeting secret paths. | `hooks/pre_commit.sh`, `hooks/secret_scan.py`, `hooks/zero_mock_gate.py` |
| **I5 — Protocol-Exact Fail-Closed Decisions** | Where a client runtime fails open on `"ask"` (e.g., Codex CLI `PreToolUse` and Cursor `beforeReadFile`), Airlock maps `ZONE_2` escalations to protocol `"deny"` so high-blast-radius actions never slip through unconfirmed. | `hooks/airlock_gate.py` (`format_output`) |
| **I6 — Tamper-Evident Hash-Chained Audit Ledger** | Every ledger entry records monotonic `seq`, `prev_hash`, `action_hash`, and full-byte `entry_hash` under exclusive `flock` + `O_NOFOLLOW`: Python (`hooks/ledger.py`) emits cryptographic `sha256:`, `hooks/pre_exec.sh` emits zero-fork full-byte `fnv64:` (preserving the `<5ms` subprocess budget under shared `flock`), and `web/airlock-webmcp.js` computes synchronous FIPS-180-4 `sha256:`. Both `python3 hooks/ledger.py --verify` and dashboard `/api/chain` reject unchained lines and detect any modified, deleted, reordered, or symlinked log line (`Log chain: BROKEN`). | `hooks/ledger.py`, `hooks/pre_exec.sh`, `web/airlock-webmcp.js`, `server.py` |
| **I7 — Sub-5ms Hot-Path Budget** | Cold subprocess evaluation of `hooks/pre_exec.sh` completes in `<5.00ms` median and p95 with zero external forks on normal commands. | `./scripts/redteam-bench.sh` |

---

## 3. Native 12-Runtime Coverage Matrix

| Platform | Adapter | Native Hook Surface | Protocol Verdict Mapping (`Z0 / Z1 / Z2`) |
| :--- | :--- | :--- | :--- |
| **Antigravity IDE** | `adapters/antigravity.json` | `~/.gemini/config/hooks.json` (`PreToolUse`) | `allow` / `deny` / `force_ask` |
| **AGY CLI (`agy`)** | `adapters/agy-cli.json` | `~/.gemini/config/hooks.json` + `~/.gemini/antigravity-cli/settings.json` | `allow` / `deny` / `force_ask` (`agy --mode auto --sandbox`) |
| **Muse Code (`muse`)** | `adapters/muse.json` | Validated plugin `~/.local/share/ndai-airlock/muse-plugin` (`PreToolUse`) | `allow` / `deny` / `ask` |
| **Claude Code (`claude`)** | `adapters/claude-code.json` | `~/.claude/settings.json` (`PreToolUse`, `onFailure: "block"`) | `allow` / `deny` / `ask` |
| **Codex CLI (`codex`)** | `adapters/codex.json` | `~/.codex/hooks.json` + `features.hooks = true` | `allow` / `deny` / `deny` (fail-closed) |
| **Gemini CLI (`gemini`)** | `adapters/gemini-cli.json` | `~/.gemini/settings.json` (`BeforeTool`) | `allow` / `deny` / `ask` |
| **OpenCode (`opencode`)** | `adapters/opencode.json` | `~/.config/opencode/plugins/ndai-airlock.js` (`tool.execute.before`) | Pass / `throw Error` |
| **GrokBuild / Cursor** | `adapters/grokbuild.json` | `~/.cursor/hooks.json` (`beforeShellExecution`, `beforeMCPExecution`, `beforeReadFile`) | `allow` / `deny` / `ask` (`deny` on read) |
| **Pi (`pi`)** | `adapters/pi.json` | `~/.pi/agent/extensions/ndai-airlock.ts` (`tool_call`) | Pass / `{ block: true }` |
| **OMP (`omp`)** | `adapters/omp.json` | `~/.omp/agent/extensions/ndai-airlock.ts` + cost overlay | Pass / `{ block: true }` |
| **Replit Agent** | `adapters/replit.json` | `replit.md` + `.agents/hooks.json` + `.git/hooks/pre-commit` | Repo instruction + index hard gate |
| **Bolt / Bolt.new** | `adapters/bolt.json` | `.bolt/prompt` + `.git/hooks/pre-commit` + `web/airlock-webmcp.js` | DOM `MutationObserver` + index hard gate |

---

## 4. Explicit Trust Boundaries & Honest Non-Goals

NDAI Airlock is a **deterministic user-space pre-execution, pre-commit, and DOM policy gate**, **not** an OS kernel sandbox or hypervisor. Security engineers evaluating Airlock should pair it with OS containment according to these explicit boundaries:

1. **Opaque Multi-Step Script Execution (`python3 app.py` / `make build`):** User-space pre-tool hooks inspect the tool invocation payload and any target paths/symlinks before execution, not arbitrary syscalls later performed inside an opaque compiled binary, `Makefile` recipe, or multi-file program that contains no forbidden tokens at invocation time. **Mitigation:** Pair Airlock with OS-level sandboxing (`agy --sandbox`, `codex -s workspace-write`, Claude Code `isolation` Bubblewrap/Seatbelt `denyRead`, Linux user namespaces, or container/VM credential separation).
2. **Same-UID Local Attacker With Interactive Shell:** A human or unconfined process already running under the same OS UID outside the guarded agent harness can kill processes, call `git` directly, or rewrite both `airlock-audit.jsonl` and its hash chain from Genesis. **Mitigation:** Enforce server-side GitHub branch rulesets (block force-pushes & deletions on `main`), ship audit logs off-host for SOC2 retention, and isolate production cloud credentials from developer workstation environments.
3. **Environment Inheritance Inside Allowed Subprocesses:** While Airlock blocks `env`, `printenv`, `export -p`, `declare -xp`, `compgen -e`, `/proc/*/environ`, and interpreter `os.environ`/`process.env` one-liners, any Zone-0 build/test runner (`pytest`, `npm test`) inherits its parent process environment. **Mitigation:** Inject short-lived scoped tokens only into processes that require them rather than exporting master keys globally in shell rc files.
4. **Advisory-Only Hosted Platforms (Replit / Bolt Cloud Runners):** Hosted web builders without local shell hook execution cannot enforce pre-exec shell interception; in those environments, enforcement relies on `.git/hooks/pre-commit` at commit time and `web/airlock-webmcp.js` in the browser DOM.

---

## 5. Reproducible Verification

Run the complete cold red-team & `<5ms` benchmark suite in one command:

```bash
./scripts/redteam-bench.sh
```
