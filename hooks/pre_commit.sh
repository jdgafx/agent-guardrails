#!/bin/bash
# NDAI Airlock — Deterministic Pre-Commit Hook (Secret Scanner + Zero-Mock Gate + Prod Config Guard)
# Fail-closed: exits non-zero if any Zone 1 hard trip triggers on staged git index blobs.
set -euo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
PY="${PYTHON_BIN:-python3}"

if ! command -v "$PY" >/dev/null 2>&1; then
  echo "[NDAI Airlock pre-commit] FAIL-CLOSED: python3 not found." >&2
  exit 2
fi

STAGED_COUNT=0
while IFS= read -r -d '' f; do
  STAGED_COUNT=$((STAGED_COUNT + 1))
  case "$f" in
    prod/*|*/prod/*|production/*|*/production/*|*.prod.yaml|*.prod.yml|*.prod.json|*.prod.tfvars)
      echo "[ZONE 1 BLOCK][z1-prod-domain-overwrite] Staged production config file blocked: $f" >&2
      exit 2 ;;
    .git/hooks/*)
      echo "[ZONE 1 BLOCK][z1-guardrail-tamper] Staged .git/hooks file blocked: $f" >&2
      exit 2 ;;
  esac
done < <(git diff --cached --name-only --diff-filter=ACMR -z)

if (( STAGED_COUNT == 0 )); then
  exit 0
fi

# 2. Deterministic secret scan on staged git index blobs
"$PY" "$ROOT/hooks/secret_scan.py" --staged

# 3. Deterministic zero-mock / fake-PASS gate on staged git index blobs
"$PY" "$ROOT/hooks/zero_mock_gate.py" --staged

exit 0
