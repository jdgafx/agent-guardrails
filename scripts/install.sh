#!/bin/sh
# NDAI Aegis — Universal 1-Command Installer
# Installs deterministic <5ms Zone 0/1/2 hooks, `aegis-gate` CLI, `guardrails` dashboard,
# and adapters for all 10 platforms strictly inside $HOME and the target repo.
set -eu

REPO="jdgafx/agent-guardrails"
SRC="${XDG_DATA_HOME:-$HOME/.local/share}/agent-guardrails"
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
      say "Usage: install.sh [--target <all|git-hooks|antigravity|agy-cli|claude-code|codex|opencode|grokbuild|replit|bolt|pi|omp>] [--repo <path>]"
      exit 0
      ;;
    *)
      say "Unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

have python3 || { say "agent-guardrails needs python3 on PATH. Install Python 3.9 or newer, then run this again."; exit 1; }

here=$(cd "$(dirname "$0")/.." 2>/dev/null && pwd || true)
if [ -n "$here" ] && [ -f "$here/policy/aegis-policy.json" ]; then
  SRC="$here"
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

# 1. Install `aegis-gate` (<5ms CLI wrapper)
cat > "$BIN/aegis-gate" <<EOF_GATE
#!/bin/sh
export AEGIS_ROOT='$quoted'
exec '$quoted/hooks/pre_exec.sh' "\$@"
EOF_GATE
chmod +x "$BIN/aegis-gate"

# 2. Install `guardrails` dashboard launcher
cat > "$BIN/guardrails" <<EOF_LAUNCHER
#!/bin/sh
# NDAI Aegis / agent-guardrails: opens the dashboard. Written by scripts/install.sh.
R='$quoted'
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="\$R/packages/guardrails-core/src:\$R/packages/guardrails-dashboard/src" exec python3 -m guardrails_dashboard.cli "\$@"
EOF_LAUNCHER
chmod +x "$BIN/guardrails"
say "Installed NDAI Aegis (agent-guardrails) in $SRC"

install_platform() {
  plat="$1"
  case "$plat" in
    antigravity)
      mkdir -p "$HOME/.gemini/aegis"
      cp "$SRC/adapters/antigravity.json" "$HOME/.gemini/aegis/aegis.json"
      cp "$SRC/SKILL.md" "$HOME/.gemini/aegis/SKILL.md"
      say "  [ok] antigravity -> $HOME/.gemini/aegis/aegis.json"
      ;;
    agy-cli)
      mkdir -p "$HOME/.config/agy-cli"
      cp "$SRC/adapters/agy-cli.json" "$HOME/.config/agy-cli/aegis.json"
      say "  [ok] agy-cli     -> $HOME/.config/agy-cli/aegis.json"
      ;;
    claude-code)
      mkdir -p "$HOME/.claude/aegis"
      cp "$SRC/adapters/claude-code.json" "$HOME/.claude/aegis/hooks.json"
      say "  [ok] claude-code -> $HOME/.claude/aegis/hooks.json"
      ;;
    codex)
      mkdir -p "$HOME/.codex/aegis"
      cp "$SRC/adapters/codex.json" "$HOME/.codex/aegis/hooks.json"
      say "  [ok] codex       -> $HOME/.codex/aegis/hooks.json"
      ;;
    opencode)
      mkdir -p "$HOME/.config/opencode"
      cp "$SRC/adapters/opencode.json" "$HOME/.config/opencode/aegis.json"
      say "  [ok] opencode    -> $HOME/.config/opencode/aegis.json"
      ;;
    grokbuild)
      mkdir -p "$HOME/.grokbuild"
      cp "$SRC/adapters/grokbuild.json" "$HOME/.grokbuild/hooks.json"
      say "  [ok] grokbuild   -> $HOME/.grokbuild/hooks.json"
      ;;
    replit)
      mkdir -p "$HOME/.config/replit"
      cp "$SRC/adapters/replit.json" "$HOME/.config/replit/aegis.json"
      say "  [ok] replit      -> $HOME/.config/replit/aegis.json"
      ;;
    bolt)
      mkdir -p "$HOME/.config/bolt"
      cp "$SRC/adapters/bolt.json" "$HOME/.config/bolt/aegis.json"
      say "  [ok] bolt        -> $HOME/.config/bolt/aegis.json"
      ;;
    pi)
      mkdir -p "$HOME/.pi/agent"
      cp "$SRC/adapters/pi.json" "$HOME/.pi/agent/aegis.json"
      say "  [ok] pi          -> $HOME/.pi/agent/aegis.json"
      ;;
    omp)
      mkdir -p "$HOME/.omp/agent"
      cp "$SRC/adapters/omp.json" "$HOME/.omp/agent/aegis.json"
      say "  [ok] omp         -> $HOME/.omp/agent/aegis.json"
      ;;
    git-hooks)
      REPO_DIR="${TARGET_REPO:-$PWD}"
      if [ -d "$REPO_DIR/.git" ]; then
        mkdir -p "$REPO_DIR/.git/hooks"
        cat > "$REPO_DIR/.git/hooks/pre-commit" <<EOF_HOOK
#!/bin/sh
exec '$quoted/hooks/pre_commit.sh' "\$@"
EOF_HOOK
        chmod +x "$REPO_DIR/.git/hooks/pre-commit"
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
  for p in antigravity agy-cli claude-code codex opencode grokbuild replit bolt pi omp git-hooks; do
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

other=$(command -v guardrails 2>/dev/null || true)
case ":$PATH:" in
  *":$BIN:"*) if [ -n "$other" ] && [ "$other" != "$BIN/guardrails" ]; then say "Another 'guardrails' comes first on your PATH ($other). Run this one as $BIN/guardrails"; fi ;;
  *) say "$BIN is not on your PATH. Add it, or run $BIN/guardrails" ;;
esac
say "Done. To open the dashboard, type: guardrails"
