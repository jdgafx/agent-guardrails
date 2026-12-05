#!/bin/sh
# NDAI Aegis — Deterministic Pre-Commit Hook (Secret Scanner + Zero-Mock Gate + Prod Config Guard)
# Fail-closed: exits non-zero if any Zone 1 hard trip triggers on staged files.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
PY="${PYTHON_BIN:-python3}"

if ! command -v "$PY" >/dev/null 2>&1; then
  echo "[NDAI Aegis pre-commit] FAIL-CLOSED: python3 not found." >&2
  exit 2
fi

STAGED=$(git diff --cached --name-only --diff-filter=ACMR)
if [ -z "$STAGED" ]; then
  exit 0
fi

# 1. Prod config file path check
for f in $STAGED; do
  case "$f" in
    prod/*|*/prod/*|production/*|*/production/*|*.prod.yaml|*.prod.yml|*.prod.json|*.prod.tfvars)
      echo "[ZONE 1 BLOCK][z1-prod-domain-overwrite] Staged production config file blocked: $f" >&2
      exit 2 ;;
  esac
done

# 2. Deterministic secret scan
"$PY" "$ROOT/hooks/secret_scan.py" --staged

# 3. Deterministic zero-mock / fake-PASS gate
"$PY" "$ROOT/hooks/zero_mock_gate.py" --staged

exit 0
