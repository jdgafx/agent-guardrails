# NDAI Airlock — Universal Agent Adapters (12 Platforms)

All 12 adapters bind to the single canonical policy (`policy/airlock-policy.json`) and deterministic hooks (`hooks/airlock_gate.py`, `hooks/pre_exec.sh`, `hooks/pre_commit.sh`).

| Platform | Adapter Spec | Canonical Native Integration Surface |
|---|---|---|
| Antigravity | `adapters/antigravity.json` | `~/.gemini/config/hooks.json` (`ndai-airlock.PreToolUse`, `--format antigravity`) + `.agents/hooks.json` + `~/.gemini/config/skills/ndai-airlock/SKILL.md` |
| AGY CLI | `adapters/agy-cli.json` | `~/.gemini/config/hooks.json` (`ndai-airlock.PreToolUse`) + `~/.gemini/antigravity-cli/settings.json` (`agy --mode auto --sandbox`) |
| Muse Code | `adapters/muse.json` | `~/.local/share/ndai-airlock/muse-plugin` (`PreToolUse`, `muse plugins validate`) + `~/.config/muse/skills/ndai-airlock/SKILL.md` (`muse --approval-mode never -w create`) |
| Claude Code | `adapters/claude-code.json` | `~/.claude/settings.json` (`hooks.PreToolUse`, `--format claude`, `onFailure: "block"`, `defaultMode: "auto"`) |
| Codex | `adapters/codex.json` | `~/.codex/hooks.json` (`PreToolUse`, `--format codex`) + `~/.codex/config.toml` (`[features] hooks = true`) |
| Gemini CLI | `adapters/gemini-cli.json` | `~/.gemini/settings.json` (`hooks.BeforeTool`, `--format gemini`, `gemini --approval-mode yolo -s -w`) |
| OpenCode | `adapters/opencode.json` | `~/.config/opencode/plugins/ndai-airlock.js` (`tool.execute.before`) + `~/.config/opencode/opencode.json` |
| GrokBuild / Cursor | `adapters/grokbuild.json` | `~/.cursor/hooks.json`, `.cursor/hooks.json`, `~/.grokbuild/hooks.json` (`beforeShellExecution` / `beforeMCPExecution` / `beforeReadFile`, `--format cursor`, `failClosed: true`) |
| Replit | `adapters/replit.json` | Repo-Instruction + Git Pre-Commit (`replit.md`, `.agents/skills/ndai-airlock/SKILL.md`, `.git/hooks/pre-commit`) |
| Bolt / Bolt.new | `adapters/bolt.json` | Repo-Instruction + Git Pre-Commit + WebMCP DOM Guard (`.bolt/prompt`, `AGENTS.md`, `web/airlock-webmcp.js`, `.git/hooks/pre-commit`) |
| Pi | `adapters/pi.json` | `~/.pi/agent/extensions/ndai-airlock.ts` (`pi.on("tool_call")` with `ctx.ui.confirm` on Zone 2) |
| OMP | `adapters/omp.json` | `~/.omp/agent/extensions/ndai-airlock.ts` (`pi.on("tool_call")`) + `~/.omp/agent/airlock-cost-overlay.yml` (`modelRoles`) |
