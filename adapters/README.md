# NDAI Aegis — Universal Agent Adapters (10 Platforms)

All 10 adapters bind to the single canonical policy (`policy/aegis-policy.json`) and deterministic hooks (`hooks/pre_exec.sh`, `hooks/aegis_gate.py`, `hooks/pre_commit.sh`).

| Platform | Config File | Integration Mechanism |
|---|---|---|
| Antigravity | `adapters/antigravity.json` | Global/workspace rule + `pre_exec.sh` hook + `SKILL.md` |
| AGY CLI | `adapters/agy-cli.json` | CLI pre-exec wrapper & hook policy (`AEGIS_AGENT=agy-cli`) |
| Claude Code | `adapters/claude-code.json` | `PreToolUse` / `PostToolUse` hook (`onFailure: block`) |
| Codex | `adapters/codex.json` | `~/.codex/hooks.json` `PreToolUse` deterministic gate |
| OpenCode | `adapters/opencode.json` | `opencode.json` permission/plugin pre-exec hook |
| GrokBuild (ex-Cursor) | `adapters/grokbuild.json` | `beforeShellExecution` / `beforeMCPExecution` / `beforeReadFile` (`failClosed: true`) |
| Replit | `adapters/replit.json` | Replit Agent pre-command hook & `.replit` check |
| Bolt / Bolt.new | `adapters/bolt.json` | Container pre-exec + WebMCP browser guard (`web/aegis-webmcp.js`) |
| Pi | `adapters/pi.json` | Pi coding agent tool-call pre-exec extension hook |
| OMP | `adapters/omp.json` | OMP orchestrator pre-exec + worktree pre-commit hook |
