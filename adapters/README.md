# NDAI Aegis — Universal Agent Adapters (10 Platforms)

All 10 adapters bind to the single canonical policy (`policy/aegis-policy.json`) and deterministic hooks (`hooks/aegis_gate.py`, `hooks/pre_exec.sh`, `hooks/pre_commit.sh`).

| Platform | Adapter Spec | Canonical Native Integration Surface |
|---|---|---|
| Antigravity | `adapters/antigravity.json` | `~/.gemini/config/hooks.json` (`ndai-aegis.PreToolUse`, `--format antigravity`) + `.agents/hooks.json` + `~/.gemini/config/skills/ndai-aegis/SKILL.md` |
| AGY CLI | `adapters/agy-cli.json` | `~/.gemini/config/hooks.json` (`ndai-aegis.PreToolUse`) + `~/.gemini/antigravity-cli/settings.json` (`agy --mode auto --sandbox`) |
| Claude Code | `adapters/claude-code.json` | `~/.claude/settings.json` (`hooks.PreToolUse`, `--format claude`, `onFailure: "block"`, `defaultMode: "auto"`) |
| Codex | `adapters/codex.json` | `~/.codex/hooks.json` (`PreToolUse`, `--format codex`) + `~/.codex/config.toml` (`[features] hooks = true`) |
| OpenCode | `adapters/opencode.json` | `~/.config/opencode/plugins/ndai-aegis.js` (`tool.execute.before`) + `~/.config/opencode/opencode.json` |
| GrokBuild / Cursor | `adapters/grokbuild.json` | `~/.cursor/hooks.json`, `.cursor/hooks.json`, `~/.grokbuild/hooks.json` (`beforeShellExecution` / `beforeMCPExecution` / `beforeReadFile`, `--format cursor`, `failClosed: true`) |
| Replit | `adapters/replit.json` | Repo-Instruction + Git Pre-Commit (`replit.md`, `.agents/skills/ndai-aegis/SKILL.md`, `.git/hooks/pre-commit`) |
| Bolt / Bolt.new | `adapters/bolt.json` | Repo-Instruction + Git Pre-Commit + WebMCP DOM Guard (`.bolt/prompt`, `AGENTS.md`, `web/aegis-webmcp.js`, `.git/hooks/pre-commit`) |
| Pi | `adapters/pi.json` | `~/.pi/agent/extensions/ndai-aegis.ts` (`pi.on("tool_call")` with `ctx.ui.confirm` on Zone 2) |
| OMP | `adapters/omp.json` | `~/.omp/agent/extensions/ndai-aegis.ts` (`pi.on("tool_call")`) + `~/.omp/agent/aegis-cost-overlay.yml` (`modelRoles`) |
