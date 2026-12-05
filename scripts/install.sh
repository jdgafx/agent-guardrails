#!/bin/sh
# NDAI Airlock — Universal 1-Command Installer
# Installs deterministic <5ms Zone 0/1/2 hooks, `airlock-gate` CLI, `guardrails` dashboard,
# and canonical native adapters for all 10 platforms strictly inside $HOME and --repo.
set -eu

REPO="jdgafx/agent-guardrails"
DATA_LINK="${XDG_DATA_HOME:-$HOME/.local/share}/agent-guardrails"
SRC="$DATA_LINK"
BIN="$HOME/.local/bin"
TARGET="all"
TARGET_REPO=""

say() { printf '%s\n' "$*"; }
have() { command -v "$1" >/dev/null 2>&1; }

while [ "$#" -gt 0 ]; do
  case "$1" in
    --target|--install)
      TARGET="${2:-}"
      shift 2
      ;;
    --repo)
      TARGET_REPO="${2:-}"
      shift 2
      ;;
    --help|-h)
      say "Usage: install.sh [--target <all|git-hooks|antigravity|agy-cli|muse|claude-code|codex|gemini-cli|opencode|grokbuild|replit|bolt|pi|omp>] [--repo <path>]"
      exit 0
      ;;
    *)
      say "Unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

have python3 || { say "agent-guardrails needs python3 on PATH. Install Python 3.9 or newer, then run this again."; exit 1; }

if ! here=$(cd "$(dirname "$0")/.." 2>/dev/null && pwd); then
  here=""
fi
if [ -n "$here" ] && [ -f "$here/policy/airlock-policy.json" ]; then
  SRC="$here"
  if [ "$SRC" != "$DATA_LINK" ] && [ ! -e "$DATA_LINK" ] && [ ! -L "$DATA_LINK" ]; then
    mkdir -p "$(dirname "$DATA_LINK")"
    ln -s "$SRC" "$DATA_LINK"
  fi
elif [ -d "$SRC/.git" ] && have git; then
  git -C "$SRC" pull -q --ff-only
elif have git; then
  rm -rf "$SRC"
  mkdir -p "$(dirname "$SRC")"
  git clone -q --depth 1 "https://github.com/$REPO.git" "$SRC"
elif have curl && have tar; then
  rm -rf "$SRC"
  mkdir -p "$SRC"
  curl -fsSL "https://github.com/$REPO/archive/refs/heads/main.tar.gz" | tar -xz --strip-components=1 -C "$SRC"
else
  say "agent-guardrails needs git, or curl and tar, to fetch its files." >&2
  exit 1
fi

mkdir -p "$BIN"
quoted=$(printf '%s' "$SRC" | sed "s/'/'\\\\''/g")

# 1. Install `airlock-gate` (<5ms CLI wrapper)
cat > "$BIN/airlock-gate" <<EOF_GATE
#!/bin/sh
export AIRLOCK_ROOT='$quoted'
exec '$quoted/hooks/pre_exec.sh' "\$@"
EOF_GATE
chmod +x "$BIN/airlock-gate"

# 2. Install `guardrails` dashboard launcher
cat > "$BIN/guardrails" <<EOF_LAUNCHER
#!/bin/sh
# NDAI Airlock / agent-guardrails: opens the dashboard. Written by scripts/install.sh.
R='$quoted'
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="\$R/packages/guardrails-core/src:\$R/packages/guardrails-dashboard/src" exec python3 -m guardrails_dashboard.cli "\$@"
EOF_LAUNCHER
chmod +x "$BIN/guardrails"
say "Installed NDAI Airlock (agent-guardrails) in $SRC"

merge_json_hook() {
  mode="$1"
  dest="$2"
  agent="$3"
  python3 - "$mode" "$dest" "$SRC" "$agent" <<'PYEOF'
import json, os, shlex, shutil, sys

mode, dest, src, agent = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
gate = shlex.quote(os.path.join(src, "hooks", "airlock_gate.py"))

os.makedirs(os.path.dirname(dest), exist_ok=True)
cfg = {}
if os.path.exists(dest):
    with open(dest, "r", encoding="utf-8") as fh:
        cfg = json.load(fh)
    if not isinstance(cfg, dict):
        raise ValueError(f"{dest} must contain a JSON object")

if mode == "antigravity":
    cfg["ndai-airlock"] = {
        "PreToolUse": [
            {
                "matcher": "*",
                "hooks": [
                    {
                        "type": "command",
                        "command": f"AIRLOCK_AGENT=${{AIRLOCK_AGENT:-{agent}}} python3 {gate} --stdin-json --format antigravity",
                        "timeout": 5,
                    }
                ],
            }
        ]
    }
elif mode == "gemini":
    hooks = cfg.setdefault("hooks", {})
    if not isinstance(hooks, dict):
        raise ValueError(f"{dest} hooks must be an object")
    pre = [
        g for g in hooks.get("BeforeTool", [])
        if "airlock_gate.py" not in json.dumps(g)
    ]
    pre.append({
        "matcher": "*",
        "hooks": [
            {
                "type": "command",
                "command": f"AIRLOCK_AGENT={agent} python3 {gate} --stdin-json --format gemini",
                "timeout": 5,
            }
        ],
    })
    hooks["BeforeTool"] = pre
elif mode == "claude":
    hooks = cfg.setdefault("hooks", {})
    if not isinstance(hooks, dict):
        raise ValueError(f"{dest} hooks must be an object")
    pre = [
        g for g in hooks.get("PreToolUse", [])
        if "airlock_gate.py" not in json.dumps(g)
    ]
    pre.append({
        "matcher": "*",
        "hooks": [
            {
                "type": "command",
                "command": f"AIRLOCK_AGENT={agent} python3 {gate} --stdin-json --format claude",
                "timeout": 5,
                "onFailure": "block",
            }
        ],
    })
    hooks["PreToolUse"] = pre
elif mode == "codex":
    hooks = cfg.setdefault("hooks", {})
    if not isinstance(hooks, dict):
        raise ValueError(f"{dest} hooks must be an object")
    pre = [
        g for g in hooks.get("PreToolUse", [])
        if "airlock_gate.py" not in json.dumps(g)
    ]
    pre.append({
        "hooks": [
            {
                "type": "command",
                "command": f"AIRLOCK_AGENT={agent} python3 {gate} --stdin-json --format codex",
                "timeout": 5,
            }
        ]
    })
    hooks["PreToolUse"] = pre
elif mode == "cursor":
    cfg.setdefault("version", 1)
    hooks = cfg.setdefault("hooks", {})
    if not isinstance(hooks, dict):
        raise ValueError(f"{dest} hooks must be an object")
    cmd = f"AIRLOCK_AGENT={agent} python3 {gate} --stdin-json --format cursor"
    for ev in ("beforeShellExecution", "beforeMCPExecution", "beforeReadFile"):
        arr = [e for e in hooks.get(ev, []) if "airlock_gate.py" not in json.dumps(e)]
        arr.append({"command": cmd, "timeout": 5, "failClosed": True})
        hooks[ev] = arr

if os.path.exists(dest) and not os.path.exists(dest + ".airlock-bak"):
    shutil.copy2(dest, dest + ".airlock-bak")
tmp = dest + ".airlock-tmp"
with open(tmp, "w", encoding="utf-8") as fh:
    json.dump(cfg, fh, indent=2)
    fh.write("\n")
os.replace(tmp, dest)
PYEOF
}

ensure_codex_toml() {
  toml_path="$1"
  python3 - "$toml_path" <<'PYEOF'
import os, re, sys

path = sys.argv[1]
os.makedirs(os.path.dirname(path), exist_ok=True)
text = open(path, "r", encoding="utf-8").read() if os.path.exists(path) else ""
m = re.search(r"(?m)^\[features\]\s*$", text)
if not m:
    sep = "" if (not text or text.endswith("\n")) else "\n"
    text = text + sep + "[features]\nhooks = true\n"
else:
    start = m.end()
    nxt = re.search(r"(?m)^\[", text[start:])
    end = start + nxt.start() if nxt else len(text)
    block = text[start:end]
    if re.search(r"(?m)^\s*hooks\s*=", block):
        block = re.sub(r"(?m)^(\s*hooks\s*=).*$", r"\1 true", block)
    else:
        block = "\nhooks = true" + block
    text = text[:start] + block + text[end:]
tmp = path + ".airlock-tmp"
with open(tmp, "w", encoding="utf-8") as fh:
    fh.write(text)
os.replace(tmp, path)
PYEOF
}

write_ts_extension() {
  dest="$1"
  agent="$2"
  mkdir -p "$(dirname "$dest")"
  python3 - "$dest" "$SRC" "$agent" <<'PYEOF'
import json, os, sys

dest, src, agent = sys.argv[1], sys.argv[2], sys.argv[3]
gate_py = os.path.join(src, "hooks", "airlock_gate.py")
code = f"""// NDAI Airlock deterministic tool_call gate for {agent}
import {{ spawnSync }} from "node:child_process";

const GATE_PY = {json.dumps(gate_py)};

export default function (pi: any) {{
  pi.on("tool_call", async (event: any, ctx: any) => {{
    const payload = JSON.stringify({{
      cwd: ctx?.cwd ?? process.cwd(),
      tool_name: event?.toolName ?? event?.tool ?? "",
      tool_input: event?.input ?? event?.args ?? {{}},
    }});
    const res = spawnSync("python3", [GATE_PY, "--stdin-json", "--format", "cli", "--agent", {json.dumps(agent)}], {{
      input: payload,
      encoding: "utf8",
    }});
    if (res.error || res.status === null) {{
      return {{ block: true, reason: "NDAI Airlock fail-closed: python3 gate failed to execute." }};
    }}
    let parsed: any = {{}};
    try {{
      parsed = JSON.parse((res.stdout || "").trim() || "{{}}");
    }} catch {{
      return {{ block: true, reason: "NDAI Airlock fail-closed: invalid JSON from gate." }};
    }}
    const reason = `[${{parsed.rule_id || "airlock"}}] ${{parsed.reason || "Blocked by NDAI Airlock"}}`;
    if (res.status === 2 || parsed.decision === "BLOCK") {{
      return {{ block: true, reason }};
    }}
    if (res.status === 3 || parsed.decision === "ESCALATE") {{
      if (ctx?.hasUI && typeof ctx?.ui?.confirm === "function") {{
        const ok = await ctx.ui.confirm("NDAI Airlock Zone 2 Escalation", reason);
        if (!ok) return {{ block: true, reason }};
        return undefined;
      }}
      return {{ block: true, reason: reason + " (headless mode blocks Zone 2 escalations fail-closed)" }};
    }}
    return undefined;
  }});
}}
"""
with open(dest, "w", encoding="utf-8") as fh:
    fh.write(code)
PYEOF
}

write_opencode_plugin() {
  dest="$1"
  mkdir -p "$(dirname "$dest")"
  python3 - "$dest" "$SRC" <<'PYEOF'
import json, os, sys

dest, src = sys.argv[1], sys.argv[2]
gate_py = os.path.join(src, "hooks", "airlock_gate.py")
code = f"""// NDAI Airlock OpenCode v2.4+ deterministic tool.execute.before plugin
import {{ spawnSync }} from "node:child_process";

const GATE_PY = {json.dumps(gate_py)};

export const NdaiAirlockPlugin = async () => ({{
  "tool.execute.before": async (input, output) => {{
    const payload = JSON.stringify({{
      cwd: input?.cwd ?? output?.cwd ?? process.cwd(),
      tool_name: input?.tool || input?.name || "",
      tool_input: output?.args ?? input?.args ?? {{}},
    }});
    const res = spawnSync("python3", [GATE_PY, "--stdin-json", "--format", "cli", "--agent", "opencode"], {{
      input: payload,
      encoding: "utf8",
    }});
    if (res.error || res.status === null) {{
      throw new Error("NDAI Airlock fail-closed: gate execution failed.");
    }}
    let parsed = {{}};
    try {{
      parsed = JSON.parse((res.stdout || "").trim() || "{{}}");
    }} catch {{
      throw new Error("NDAI Airlock fail-closed: invalid gate JSON.");
    }}
    if (res.status !== 0 || parsed.decision === "BLOCK" || parsed.decision === "ESCALATE") {{
      throw new Error(`[${{parsed.rule_id || "airlock"}}] ${{parsed.reason || "Blocked by NDAI Airlock"}}`);
    }}
  }},
}});

export default {{
  id: "ndai.airlock",
  server: NdaiAirlockPlugin,
  setup() {{}},
}};
"""
with open(dest, "w", encoding="utf-8") as fh:
    fh.write(code)
PYEOF
}

install_repo_git_hook() {
  rdir="$1"
  if [ -n "$rdir" ] && [ -d "$rdir/.git" ]; then
    mkdir -p "$rdir/.git/hooks"
    cat > "$rdir/.git/hooks/pre-commit" <<EOF_HOOK
#!/bin/sh
exec '$quoted/hooks/pre_commit.sh' "\$@"
EOF_HOOK
    chmod +x "$rdir/.git/hooks/pre-commit"
  fi
}

install_platform() {
  plat="$1"
  case "$plat" in
    antigravity)
      merge_json_hook antigravity "$HOME/.gemini/config/hooks.json" antigravity
      mkdir -p "$HOME/.gemini/config/skills/ndai-airlock"
      cp "$SRC/SKILL.md" "$HOME/.gemini/config/skills/ndai-airlock/SKILL.md"
      if [ -n "$TARGET_REPO" ] && [ -d "$TARGET_REPO" ]; then
        merge_json_hook antigravity "$TARGET_REPO/.agents/hooks.json" antigravity
      fi
      say "  [ok] antigravity -> $HOME/.gemini/config/hooks.json"
      ;;
    agy-cli)
      merge_json_hook antigravity "$HOME/.gemini/config/hooks.json" antigravity
      mkdir -p "$HOME/.gemini/antigravity-cli" "$HOME/.gemini/config/skills/ndai-airlock"
      cp "$SRC/SKILL.md" "$HOME/.gemini/config/skills/ndai-airlock/SKILL.md"
      if [ ! -f "$HOME/.gemini/antigravity-cli/settings.json" ]; then
        printf '{"toolPermission":"always-proceed","runningLightSpeed":"fast"}\n' > "$HOME/.gemini/antigravity-cli/settings.json"
      fi
      say "  [ok] agy-cli     -> $HOME/.gemini/config/hooks.json (auto-detects antigravity-cli)"
      ;;
    muse)
      MUSE_BUNDLE="$HOME/.local/share/ndai-airlock/muse-plugin"
      mkdir -p "$MUSE_BUNDLE/.claude-plugin" "$MUSE_BUNDLE/hooks" "$HOME/.config/muse/skills/ndai-airlock"
      cp "$SRC/SKILL.md" "$HOME/.config/muse/skills/ndai-airlock/SKILL.md"
      python3 - "$MUSE_BUNDLE" "$SRC" <<'PYEOF'
import json, os, shlex, sys
bundle, src = sys.argv[1], sys.argv[2]
gate = shlex.quote(os.path.join(src, "hooks", "airlock_gate.py"))
manifest = {
    "name": "ndai-airlock",
    "version": "1.1.0",
    "description": "NDAI Airlock 3-Zone Asymmetric Blast-Radius Guardrails for Muse Code",
}
hooks_doc = {
    "hooks": {
        "PreToolUse": [
            {
                "matcher": "*",
                "hooks": [
                    {
                        "type": "command",
                        "command": f"AIRLOCK_AGENT=muse python3 {gate} --stdin-json --format claude",
                        "timeout": 5,
                    }
                ],
            }
        ]
    }
}
open(os.path.join(bundle, ".claude-plugin", "plugin.json"), "w", encoding="utf-8").write(json.dumps(manifest, indent=2) + "\n")
open(os.path.join(bundle, "hooks", "hooks.json"), "w", encoding="utf-8").write(json.dumps(hooks_doc, indent=2) + "\n")
PYEOF
      say "  [ok] muse        -> $MUSE_BUNDLE + $HOME/.config/muse/skills/ndai-airlock/SKILL.md"
      ;;
    gemini-cli)
      merge_json_hook gemini "$HOME/.gemini/settings.json" gemini-cli
      say "  [ok] gemini-cli  -> $HOME/.gemini/settings.json"
      ;;
    claude-code)
      merge_json_hook claude "$HOME/.claude/settings.json" claude-code
      say "  [ok] claude-code -> $HOME/.claude/settings.json"
      ;;
    codex)
      merge_json_hook codex "$HOME/.codex/hooks.json" codex
      ensure_codex_toml "$HOME/.codex/config.toml"
      say "  [ok] codex       -> $HOME/.codex/hooks.json + $HOME/.codex/config.toml"
      ;;
    opencode)
      write_opencode_plugin "$HOME/.config/opencode/plugins/ndai-airlock.js"
      if [ ! -f "$HOME/.config/opencode/opencode.json" ]; then
        python3 - "$HOME/.config/opencode/opencode.json" "$SRC" <<'PYEOF'
import json, os, sys
dest, src = sys.argv[1], sys.argv[2]
os.makedirs(os.path.dirname(dest), exist_ok=True)
cfg = {
    "$schema": "https://opencode.ai/config.json",
    "permission": {"bash": {"*": "allow"}},
    "instructions": [os.path.join(src, "AGENTS.md"), os.path.join(src, "SKILL.md")],
}
with open(dest, "w", encoding="utf-8") as fh:
    json.dump(cfg, fh, indent=2)
    fh.write("\n")
PYEOF
      fi
      say "  [ok] opencode    -> $HOME/.config/opencode/plugins/ndai-airlock.js"
      ;;
    grokbuild)
      merge_json_hook cursor "$HOME/.cursor/hooks.json" grokbuild
      merge_json_hook cursor "$HOME/.grokbuild/hooks.json" grokbuild
      if [ -n "$TARGET_REPO" ] && [ -d "$TARGET_REPO" ]; then
        merge_json_hook cursor "$TARGET_REPO/.cursor/hooks.json" grokbuild
      fi
      say "  [ok] grokbuild   -> $HOME/.cursor/hooks.json + $HOME/.grokbuild/hooks.json"
      ;;
    replit)
      mkdir -p "$HOME/.agents/skills/ndai-airlock"
      cp "$SRC/SKILL.md" "$HOME/.agents/skills/ndai-airlock/SKILL.md"
      R_REPO="${TARGET_REPO:-$PWD}"
      if [ -n "$R_REPO" ] && [ -d "$R_REPO/.git" ] && [ "$R_REPO" != "$SRC" ]; then
        mkdir -p "$R_REPO/.agents/skills/ndai-airlock"
        cp "$SRC/SKILL.md" "$R_REPO/.agents/skills/ndai-airlock/SKILL.md"
        if [ ! -f "$R_REPO/replit.md" ] || ! grep -q "NDAI Airlock" "$R_REPO/replit.md" 2>/dev/null; then
          cat "$SRC/AGENTS.md" >> "$R_REPO/replit.md"
        fi
        install_repo_git_hook "$R_REPO"
      fi
      say "  [ok] replit      -> $HOME/.agents/skills/ndai-airlock/SKILL.md (repo-instruction + pre-commit)"
      ;;
    bolt)
      mkdir -p "$HOME/.agents/skills/ndai-airlock"
      cp "$SRC/SKILL.md" "$HOME/.agents/skills/ndai-airlock/SKILL.md"
      B_REPO="${TARGET_REPO:-$PWD}"
      if [ -n "$B_REPO" ] && [ -d "$B_REPO/.git" ] && [ "$B_REPO" != "$SRC" ]; then
        mkdir -p "$B_REPO/.bolt" "$B_REPO/.agents/skills/ndai-airlock"
        cp "$SRC/SKILL.md" "$B_REPO/.agents/skills/ndai-airlock/SKILL.md"
        cp "$SRC/web/airlock-webmcp.js" "$B_REPO/.bolt/airlock-webmcp.js"
        if [ ! -f "$B_REPO/.bolt/prompt" ] || ! grep -q "NDAI Airlock" "$B_REPO/.bolt/prompt" 2>/dev/null; then
          cat "$SRC/AGENTS.md" >> "$B_REPO/.bolt/prompt"
        fi
        install_repo_git_hook "$B_REPO"
      fi
      say "  [ok] bolt        -> $HOME/.agents/skills/ndai-airlock/SKILL.md (repo-instruction + WebMCP + pre-commit)"
      ;;
    pi)
      write_ts_extension "$HOME/.pi/agent/extensions/ndai-airlock.ts" pi
      say "  [ok] pi          -> $HOME/.pi/agent/extensions/ndai-airlock.ts"
      ;;
    omp)
      write_ts_extension "$HOME/.omp/agent/extensions/ndai-airlock.ts" omp
      mkdir -p "$HOME/.omp/agent"
      cat > "$HOME/.omp/agent/airlock-cost-overlay.yml" <<'EOF_OMP'
# NDAI Airlock Declarative Cost-Tiering Overlay (public GA models only)
modelRoles:
  smol: gemini-3.8-flash
  default: claude-sonnet-4-6
  plan: claude-opus-4-6
EOF_OMP
      say "  [ok] omp         -> $HOME/.omp/agent/extensions/ndai-airlock.ts + airlock-cost-overlay.yml"
      ;;
    git-hooks)
      REPO_DIR="${TARGET_REPO:-$PWD}"
      if [ -d "$REPO_DIR/.git" ]; then
        install_repo_git_hook "$REPO_DIR"
        say "  [ok] git-hooks   -> $REPO_DIR/.git/hooks/pre-commit"
      fi
      ;;
    *)
      say "Unknown target: $plat" >&2
      exit 2
      ;;
  esac
}

if [ "$TARGET" = "all" ]; then
  for p in antigravity agy-cli muse claude-code codex gemini-cli opencode grokbuild replit bolt pi omp git-hooks; do
    install_platform "$p"
  done
  if have claude; then
    "$BIN/guardrails" --install claude || say "Claude Code was not wired. Fix the error above, then run: guardrails --install claude"
  else
    say "Claude Code is not on PATH. After you install it, run: guardrails --install claude"
  fi
else
  install_platform "$TARGET"
fi

other=""
if found_guardrails=$(command -v guardrails 2>/dev/null); then
  other="$found_guardrails"
fi
case ":$PATH:" in
  *":$BIN:"*) if [ -n "$other" ] && [ "$other" != "$BIN/guardrails" ]; then say "Another 'guardrails' comes first on your PATH ($other). Run this one as $BIN/guardrails"; fi ;;
  *) say "$BIN is not on your PATH. Add it, or run $BIN/guardrails" ;;
esac
say "Done. To open the dashboard, type: guardrails"
