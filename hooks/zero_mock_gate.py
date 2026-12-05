"""Deterministic Zero-Mock / Fake-PASS Pre-Commit Gate for NDAI Airlock.

Catches PASS-on-error fallbacks (including inline comments), POSIX || : / || true,
stub return-true placeholders, and synthetic bypass tokens on staged git index blobs.
Fail-closed (exit 2 on hit).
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

MOCK_RULES = (
    (
        "pass-on-error-except",
        re.compile(
            r"except\b[^:\n]*:\s*(?:#[^\n]*)?\s*(?:return\s+(?:True|\"PASS\"|'PASS'|200)|"
            r"pass\s*#\s*(?:stub|mock|fake))"
        ),
    ),
    (
        "shell-or-true-fallback",
        re.compile(r"\|\|\s*(?:true|:|echo\s+[\"']?PASS[\"']?)(?:\s|$|;|&&|\))"),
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
    "hooks/pre_exec.sh",
    "policy/airlock-policy.json",
    "tests/run_guardrail_tests.sh",
    "web/airlock-webmcp.js",
    "web/index.html",
}


def scan_text(text, source="<stdin>"):
    """Return list of (rule_id, line_no, source) hits across single and multi-line code."""
    hits = []
    for rule_id, pat in MOCK_RULES:
        for m in pat.finditer(text):
            line_no = text.count("\n", 0, m.start()) + 1
            hits.append((rule_id, line_no, source))
    return hits


def _staged_entries():
    res = subprocess.run(
        ["git", "diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z"],
        capture_output=True,
        check=False,
    )
    if res.returncode != 0:
        err = res.stderr.decode("utf-8", "replace").strip()
        raise RuntimeError(f"git diff --cached failed: {err}")
    paths = [p.decode("utf-8", "surrogateescape") for p in res.stdout.split(b"\x00") if p]
    if not paths:
        return []

    modes = {}
    st = subprocess.run(
        ["git", "ls-files", "--stage", "-z"],
        capture_output=True,
        check=False,
    )
    if st.returncode == 0:
        for entry in st.stdout.split(b"\x00"):
            if b"\t" not in entry:
                continue
            meta, p_bytes = entry.split(b"\t", 1)
            mode = meta.decode("ascii", "replace").split(" ", 1)[0]
            modes[p_bytes.decode("utf-8", "surrogateescape")] = mode

    return [(p, modes.get(p, "100644")) for p in paths]


def _read_staged_blob(path):
    res = subprocess.run(
        ["git", "show", f":{path}"],
        capture_output=True,
        check=False,
    )
    if res.returncode != 0:
        err = res.stderr.decode("utf-8", "replace").strip()
        raise RuntimeError(f"git show :{path} failed: {err}")
    return res.stdout.decode("utf-8", errors="ignore")


def scan_staged():
    """Scan staged git index blobs directly (eliminates index-vs-worktree TOCTOU)."""
    hits = []
    for raw_path, mode in _staged_entries():
        norm = raw_path.replace("\\", "/").lstrip("./")
        if norm in EXEMPT_PATHS or mode == "120000":
            continue
        _, ext = os.path.splitext(norm)
        if ext.lower() not in CODE_EXTS:
            continue
        text = _read_staged_blob(raw_path)
        hits.extend(scan_text(text, raw_path))
    return hits


def scan_files(paths):
    """Scan explicit file paths for mock/stub/fake-PASS fallbacks."""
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


def main(argv=None):
    parser = argparse.ArgumentParser(description="NDAI Airlock Zero-Mock / Fake-PASS Gate")
    parser.add_argument("files", nargs="*", help="Code files to scan")
    parser.add_argument("--staged", action="store_true", help="Scan git staged index blobs")
    parser.add_argument("--no-ledger", action="store_true")
    args = parser.parse_args(argv)

    try:
        if args.staged:
            hits = scan_staged()
            action_label = "staged"
        else:
            hits = scan_files(args.files)
            action_label = ",".join(args.files)
    except Exception as exc:
        sys.stderr.write(f"[NDAI Airlock zero_mock_gate] FAIL-CLOSED: {exc}\n")
        return 2

    if hits:
        for rule_id, line_no, src in hits:
            loc = f"{src}:{line_no}" if line_no else src
            sys.stderr.write(
                f"[ZONE 1 BLOCK][z1-zero-mock-fallback:{rule_id}] "
                f"Mock/fake-PASS fallback in {loc}\n"
            )
        if not args.no_ledger:
            try:
                append_entry(
                    zone="ZONE_1",
                    rule_id="z1-zero-mock-fallback",
                    decision="BLOCK",
                    action_text=action_label,
                    reason=f"Detected {len(hits)} mock/stub fallback(s)",
                )
            except OSError as exc:
                sys.stderr.write(f"[NDAI Airlock zero_mock_gate] FAIL-CLOSED ledger error: {exc}\n")
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
