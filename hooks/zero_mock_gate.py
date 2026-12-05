"""Item #8: Deterministic Zero-Mock / Fake-PASS Pre-Commit Gate for NDAI Aegis.

Catches PASS-on-error fallbacks, stub return-true placeholders, and synthetic
bypass tokens before code can be committed. Fail-closed (exit 2 on hit).
"""
import argparse
import os
import re
import subprocess
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

from ledger import append_entry  # noqa: E402

CODE_EXTS = {".py", ".js", ".mjs", ".ts", ".tsx", ".jsx", ".sh", ".bash", ".go", ".rs"}

# Patterns constructed dynamically so this file does not trip its own literal scan.
MOCK_RULES = (
    (
        "pass-on-error-except",
        re.compile(
            r"except\b[^:\n]*:\s*(?:return\s+(?:True|\"PASS\"|'PASS'|200)|"
            r"pass\s*#\s*(?:stub|mock|fake))"
        ),
    ),
    (
        "shell-or-true-fallback",
        re.compile(r"\|\|\s*(?:true|echo\s+[\"']?PASS[\"']?)(?:\s|$|;)"),
    ),
    (
        "return-true-todo-stub",
        re.compile(
            r"return\s+(?:true|True)\s*(?://|#)\s*(?:TODO|FIXME|stub|mock|placeholder)",
            re.IGNORECASE,
        ),
    ),
    (
        "synthetic-pass-token",
        re.compile(r"\b(?:LIKELY_SELLABLE|MOCK_PASS|FAKE_SUCCESS|SYNTHETIC_OK)\b"),
    ),
    (
        "js-catch-return-pass",
        re.compile(
            r"catch\s*(?:\([^)]*\))?\s*\{\s*return\s+(?:true|[\"']PASS[\"'])\s*;?\s*\}"
        ),
    ),
)

EXEMPT_PATHS = {
    "hooks/zero_mock_gate.py",
    "policy/aegis-policy.json",
    "tests/run_guardrail_tests.sh",
    "web/index.html",
}


def scan_text(text, source="<stdin>"):
    """Return list of (rule_id, line_no, source) hits across single and multi-line code."""
    hits = []
    lines = text.splitlines()
    for rule_id, pat in MOCK_RULES:
        for m in pat.finditer(text):
            line_no = text.count("\n", 0, m.start()) + 1
            line_str = lines[line_no - 1] if 0 < line_no <= len(lines) else ""
            if "aegis-allow-gate-fixture" in line_str:
                continue
            hits.append((rule_id, line_no, source))
    return hits


def scan_files(paths):
    """Scan code files for mock/stub/fake-PASS fallbacks."""
    hits = []
    for raw_path in paths:
        norm = raw_path.replace("\\", "/").lstrip("./")
        if norm in EXEMPT_PATHS:
            continue
        _, ext = os.path.splitext(norm)
        if ext.lower() not in CODE_EXTS or not os.path.isfile(raw_path):
            continue
        try:
            with open(raw_path, "r", encoding="utf-8", errors="ignore") as fh:
                text = fh.read()
        except OSError:
            hits.append(("unreadable-file", 0, raw_path))
            continue
        hits.extend(scan_text(text, raw_path))
    return hits


def _staged_files():
    res = subprocess.run(
        ["git", "diff", "--cached", "--name-only", "--diff-filter=ACMR"],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        raise RuntimeError(f"git diff --cached failed: {res.stderr.strip()}")
    return [ln.strip() for ln in res.stdout.splitlines() if ln.strip()]


def main(argv=None):
    parser = argparse.ArgumentParser(description="NDAI Aegis Zero-Mock / Fake-PASS Gate")
    parser.add_argument("files", nargs="*", help="Code files to scan")
    parser.add_argument("--staged", action="store_true", help="Scan git staged files")
    parser.add_argument("--no-ledger", action="store_true")
    args = parser.parse_args(argv)

    try:
        targets = _staged_files() if args.staged else args.files
    except Exception as exc:
        sys.stderr.write(f"[NDAI Aegis zero_mock_gate] FAIL-CLOSED: {exc}\n")
        return 2

    hits = scan_files(targets)
    if hits:
        for rule_id, line_no, src in hits:
            loc = f"{src}:{line_no}" if line_no else src
            sys.stderr.write(
                f"[ZONE 1 BLOCK][z1-zero-mock-fallback:{rule_id}] "
                f"Mock/fake-PASS fallback in {loc}\n"
            )
        if not args.no_ledger:
            append_entry(
                zone="ZONE_1",
                rule_id="z1-zero-mock-fallback",
                decision="BLOCK",
                action_text=",".join(targets),
                reason=f"Detected {len(hits)} mock/stub fallback(s)",
            )
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
