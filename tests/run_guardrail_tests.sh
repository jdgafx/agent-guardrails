#!/bin/bash
# NDAI Aegis — Automated Fail-Closed Self-Test Suite (100% Isolated Sandbox)
# Strictly ZERO writes to real user ~/.gemini, ~/.claude, or ~/.config.
set -euo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ISO_ROOT="/tmp/aegis-isolated-$$"
ISO_HOME="$ISO_ROOT/home"
ISO_REPO="$ISO_ROOT/repo"
ISO_LEDGER="$ISO_ROOT/aegis-audit.jsonl"

cleanup() {
  rm -rf "$ISO_ROOT"
}
trap cleanup EXIT

mkdir -p "$ISO_HOME" "$ISO_REPO"
git -C "$ISO_REPO" init -q
git -C "$ISO_REPO" config user.email "aegis-test@example.com"
git -C "$ISO_REPO" config user.name "Aegis Test"

echo "=== 1. Canonical Policy & Cost-Policy Validation ==="
python3 - "$ROOT" <<'PYEOF'
import json, os, sys
root = sys.argv[1]
pol = json.load(open(os.path.join(root, "policy", "aegis-policy.json")))
cost = json.load(open(os.path.join(root, "policy", "cost-policy.json")))
assert pol["product"] == "NDAI Aegis"
assert set(pol["zones"]) == {"zone_0", "zone_1", "zone_2"}
assert cost["fleet_bounds"]["max_parallel_agents"] >= 50
assert cost["invariants"]["zone_1_hooks_never_call_llm"] is True
print("[PASS] Canonical policy/aegis-policy.json & policy/cost-policy.json valid")
PYEOF

echo "=== 2. Isolated Sandbox Install (All 10 Platforms + Git Hooks) ==="
HOME="$ISO_HOME" PATH="$ISO_HOME/.local/bin:/usr/bin:/bin" \
  sh "$ROOT/scripts/install.sh" --target all --repo "$ISO_REPO"

# Verify all 10 platform files exist strictly inside $ISO_HOME
for f in \
  "$ISO_HOME/.local/bin/aegis-gate" \
  "$ISO_HOME/.local/bin/guardrails" \
  "$ISO_HOME/.gemini/aegis/aegis.json" \
  "$ISO_HOME/.gemini/aegis/SKILL.md" \
  "$ISO_HOME/.config/agy-cli/aegis.json" \
  "$ISO_HOME/.claude/aegis/hooks.json" \
  "$ISO_HOME/.codex/aegis/hooks.json" \
  "$ISO_HOME/.config/opencode/aegis.json" \
  "$ISO_HOME/.grokbuild/hooks.json" \
  "$ISO_HOME/.config/replit/aegis.json" \
  "$ISO_HOME/.config/bolt/aegis.json" \
  "$ISO_HOME/.pi/agent/aegis.json" \
  "$ISO_HOME/.omp/agent/aegis.json" \
  "$ISO_REPO/.git/hooks/pre-commit"; do
  test -f "$f" || { echo "[FAIL] Missing installed artifact: $f" >&2; exit 1; }
done
echo "[PASS] All 10 platform adapters + aegis-gate + git pre-commit wired in isolated HOME=$ISO_HOME"

echo "=== 3. Live 10-Adapter Zone 0/1/2 + Fail-Closed + SOC2 Ledger Verification ==="
python3 - "$ROOT" "$ISO_HOME" "$ISO_LEDGER" <<'PYEOF'
import json, os, subprocess, sys
root, iso_home, ledger = sys.argv[1], sys.argv[2], sys.argv[3]
gate_cli = os.path.join(iso_home, ".local", "bin", "aegis-gate")
py_gate = os.path.join(root, "hooks", "aegis_gate.py")

platforms = [
    "antigravity", "agy-cli", "claude-code", "codex", "opencode",
    "grokbuild", "replit", "bolt", "pi", "omp",
]

for plat in platforms:
    env = dict(os.environ, HOME=iso_home, AEGIS_AGENT=plat, AEGIS_AUDIT_LOG=ledger, AEGIS_REPO="iso-repo")
    # Shell fast-path: Zone 0 Allow, Zone 1 Block, Zone 2 Escalate
    r0 = subprocess.run([gate_cli, "pytest -q"], env=env, capture_output=True, text=True)
    assert r0.returncode == 0 and json.loads(r0.stdout)["zone"] == "ZONE_0", (plat, r0.returncode, r0.stdout)

    r1 = subprocess.run([gate_cli, "git push --force origin main"], env=env, capture_output=True, text=True)
    assert r1.returncode == 2 and json.loads(r1.stdout)["decision"] == "BLOCK", (plat, r1.returncode, r1.stdout)

    r2 = subprocess.run([gate_cli, "git push origin main"], env=env, capture_output=True, text=True)
    assert r2.returncode == 3 and json.loads(r2.stdout)["decision"] == "ESCALATE", (plat, r2.returncode, r2.stdout)

    # Python stdin-json adapter path
    payload = json.dumps({"tool_name": "Bash", "tool_input": {"command": "rm -rf /"}})
    rp = subprocess.run(["python3", py_gate, "--stdin-json", "--agent", plat, "--ledger", ledger],
                        input=payload, env=env, capture_output=True, text=True)
    assert rp.returncode == 2 and json.loads(rp.stdout)["rule_id"] == "z1-destructive-rm-root", (plat, rp.stdout)

# Fail-closed check: missing policy & malformed JSON must BLOCK (exit 2)
bad_pol = subprocess.run(["python3", py_gate, "--cmd", "ls", "--policy", "/nonexistent/policy.json", "--ledger", ledger],
                         capture_output=True, text=True)
assert bad_pol.returncode == 2 and json.loads(bad_pol.stdout)["decision"] == "BLOCK"

bad_json = subprocess.run(["python3", py_gate, "--stdin-json"], input="{broken", capture_output=True, text=True)
assert bad_json.returncode == 2 and json.loads(bad_json.stdout)["decision"] == "BLOCK"

# Verify SOC2 audit ledger entries for all 10 platforms
lines = [json.loads(ln) for ln in open(ledger, encoding="utf-8") if ln.strip()]
seen_agents = {row["agent"] for row in lines}
assert set(platforms).issubset(seen_agents), seen_agents
assert len(lines) >= 41
print(f"[PASS] All 10 adapters verified live across Zone 0/1/2 + fail-closed ({len(lines)} SOC2 ledger entries)")
PYEOF

echo "=== 4. Isolated Git Pre-Commit Hook Tests (Secret Scan + Zero-Mock + Prod Config) ==="
(
  cd "$ISO_REPO"
  export HOME="$ISO_HOME"
  export AEGIS_AUDIT_LOG="$ISO_LEDGER"

  # 4a. Clean code commits cleanly
  cat > app.py <<'EOF'
def add(a, b):
    return a + b
EOF
  git add app.py
  git commit -q -m "feat: clean code"

  # 4b. Secret leak blocked by pre-commit
  cat > leaked.py <<'EOF'
TOKEN = "sk-ant-api03-TESTSECRETKEYFORTESTING123456"
EOF
  git add leaked.py
  if git commit -q -m "bad: secret" 2>/dev/null; then
    echo "[FAIL] pre-commit allowed leaked secret!" >&2
    exit 1
  fi
  git reset -q HEAD leaked.py && rm -f leaked.py

  # 4c. Zero-mock fake-PASS fallback blocked by pre-commit
  cat > fake_gate.py <<'EOF'
def verify():
    try:
        raise RuntimeError("boom")
    except Exception:
        return "PASS"
EOF
  git add fake_gate.py
  if git commit -q -m "bad: mock fallback" 2>/dev/null; then
    echo "[FAIL] pre-commit allowed fake PASS fallback!" >&2
    exit 1
  fi
  git reset -q HEAD fake_gate.py && rm -f fake_gate.py

  # 4d. Prod config file blocked by pre-commit
  cat > deploy.prod.yaml <<'EOF'
domain: prod.example.com
EOF
  git add deploy.prod.yaml
  if git commit -q -m "bad: prod yaml" 2>/dev/null; then
    echo "[FAIL] pre-commit allowed prod config overwrite!" >&2
    exit 1
  fi
  git reset -q HEAD deploy.prod.yaml && rm -f deploy.prod.yaml
)
echo "[PASS] Isolated git pre-commit hook blocked secret leak, fake-PASS fallback, and prod config"

echo "=== 5. WebMCP Node.js Unit Verification ==="
node -e '
const assert = require("node:assert/strict");
const aegis = require(process.argv[1]);
assert.equal(aegis.evaluateAction("pytest -q").zone, "ZONE_0");
assert.equal(aegis.evaluateAction("git push --force origin main").zone, "ZONE_1");
assert.equal(aegis.evaluateAction("git push origin main").zone, "ZONE_2");

const g = aegis.createWebMCPGuard({ qaMode: true, maxSubmitsPerMinute: 3 });
assert.equal(g.checkFormAction({ toolautosubmit: true, humanConfirmed: true }).decision, "BLOCK");
assert.equal(g.checkFormAction({ email: "victim@gmail.com", humanConfirmed: true }).decision, "BLOCK");
assert.equal(g.checkFormAction({ email: "qa@example.com", humanConfirmed: false }).decision, "ESCALATE");
assert.equal(g.checkFormAction({ email: "qa@example.com", humanConfirmed: true }).decision, "ALLOW");
assert.equal(g.checkFormAction({ email: "qa@example.com", humanConfirmed: true }).decision, "ALLOW");
assert.equal(g.checkFormAction({ email: "qa@example.com", humanConfirmed: true }).decision, "ALLOW");
assert.equal(g.checkFormAction({ email: "qa@example.com", humanConfirmed: true }).rule_id, "z1-webmcp-rate-limit");
console.log("[PASS] WebMCP guardrails verified (autosubmit, QA domain, HITL, rate-limit)");
' "$ROOT/web/aegis-webmcp.js"

echo "=== 6. Playwright Desktop (1280x720) & Mobile (390x844) Verification ==="
node "$ROOT/tests/web_verify.mjs"

echo "=== 7. Live <5ms Latency Bench-Test ==="
AEGIS_BENCH_LEDGER="$ISO_ROOT/bench.jsonl" "$ROOT/scripts/bench_test.sh"

echo "=== ALL NDAI AEGIS GUARDRAIL TESTS PASSED ==="
