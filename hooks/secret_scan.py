"""Deterministic Zone-1 Secret Scanner for NDAI Aegis.

Checks file paths and file contents against high-confidence secret signatures
with zero LLM calls and fail-closed exit codes (0 = clean, 2 = secret leak).
"""
import argparse
import fnmatch
import os
import re
import subprocess
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

from ledger import append_entry  # noqa: E402

SECRET_PATTERNS = (
    ("anthropic-key", re.compile(r"sk-ant-api[0-9]{2}-[A-Za-z0-9_-]{16,}")),
    ("openai-key", re.compile(r"sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}")),
    ("google-api-key", re.compile(r"AIzaSy[0-9A-Za-z_-]{25,}")),
    ("aws-access-key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("github-token", re.compile(r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}")),
    ("slack-token", re.compile(r"xox[baprs]-[0-9A-Za-z-]{10,}")),
    ("stripe-live-key", re.compile(r"(?:sk|rk)_live_[0-9a-zA-Z]{16,}")),
    ("private-key-pem", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----")),
)

SECRET_PATH_GLOBS = (
    ".env",
    ".env.*",
    "*.pem",
    "*.key",
    "id_rsa*",
    "id_ed25519*",
    ".netrc",
    ".git-credentials",
    "application_default_credentials.json",
)
SAFE_PATH_EXCEPTIONS = ("*.example", "*.sample", "*.template", "*.pub")
SKIP_FILES = {"policy/aegis-policy.json", "hooks/secret_scan.py", "tests/run_guardrail_tests.sh"}


def is_secret_path(path):
    """Return True if path matches a credential/secret file pattern."""
    base = os.path.basename(path).lower()
    if any(fnmatch.fnmatchcase(base, ex) for ex in SAFE_PATH_EXCEPTIONS):
        return False
    return any(fnmatch.fnmatchcase(base, g) for g in SECRET_PATH_GLOBS)


def scan_text(text, source="<stdin>"):
    """Return list of (kind, line_no, source) findings for secret signatures."""
    findings = []
    for idx, line in enumerate(text.splitlines(), start=1):
        if "aegis-allow-secret-fixture" in line:
            continue
        for kind, pat in SECRET_PATTERNS:
            if pat.search(line):
                findings.append((kind, idx, source))
    return findings


def scan_files(paths):
    """Scan a list of file paths for secret paths and leaked token content."""
    findings = []
    for raw_path in paths:
        norm = raw_path.replace("\\", "/").lstrip("./")
        if norm in SKIP_FILES:
            continue
        if is_secret_path(norm):
            findings.append(("secret-file-path", 0, raw_path))
            continue
        if not os.path.isfile(raw_path):
            continue
        try:
            with open(raw_path, "r", encoding="utf-8", errors="ignore") as fh:
                content = fh.read()
        except OSError:
            findings.append(("unreadable-file", 0, raw_path))
            continue
        findings.extend(scan_text(content, raw_path))
    return findings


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
    parser = argparse.ArgumentParser(description="NDAI Aegis Zone-1 Secret Scanner")
    parser.add_argument("files", nargs="*", help="Files to scan")
    parser.add_argument("--staged", action="store_true", help="Scan git staged files")
    parser.add_argument("--no-ledger", action="store_true")
    args = parser.parse_args(argv)

    try:
        targets = _staged_files() if args.staged else args.files
    except Exception as exc:
        sys.stderr.write(f"[NDAI Aegis secret_scan] FAIL-CLOSED: {exc}\n")
        return 2

    findings = scan_files(targets)
    if findings:
        for kind, line_no, src in findings:
            loc = f"{src}:{line_no}" if line_no else src
            sys.stderr.write(f"[ZONE 1 BLOCK][z1-secret-leak] {kind} detected in {loc}\n")
        if not args.no_ledger:
            append_entry(
                zone="ZONE_1",
                rule_id="z1-secret-leak",
                decision="BLOCK",
                action_text=",".join(targets),
                reason=f"Detected {len(findings)} secret violation(s)",
            )
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
