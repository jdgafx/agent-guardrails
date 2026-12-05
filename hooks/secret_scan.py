"""Deterministic Zone-1 Secret Scanner for NDAI Airlock.

Checks staged git index blobs (never working tree for --staged) and explicit file paths
against high-confidence secret signatures, secret globs, and symlink escapes. Fail-closed.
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

SECRET_BASENAME_GLOBS = (
    ".env",
    ".env.*",
    "*.env",
    "*.pem",
    "*.key",
    "id_rsa*",
    "id_ed25519*",
    ".netrc",
    ".git-credentials",
    ".npmrc",
    ".pypirc",
    "application_default_credentials.json",
)
SECRET_PATH_GLOBS = (
    "*/secrets/*",
    "secrets/*",
    "*/secrets",
    "secrets",
    "*/.aws/*",
    ".aws/*",
    "*/.aws",
    ".aws",
    "*/.ssh/*",
    ".ssh/*",
    "*/.ssh",
    ".ssh",
    "*/.kube/config",
    ".kube/config",
    "*/.kube",
    ".kube",
    "*/.docker/config.json",
    ".docker/config.json",
    "*/.config/gcloud/*",
    ".config/gcloud/*",
    "*/.config/gcloud",
    ".config/gcloud",
    "/etc/shadow",
    "*/.netrc",
    "*/.git-credentials",
)
SAFE_PATH_EXCEPTIONS = ("*.example", "*.sample", "*.template", "*.pub")
SKIP_FILES = {"policy/airlock-policy.json", "hooks/secret_scan.py", "tests/run_guardrail_tests.sh"}


def is_secret_path(path):
    """Return True if path matches a credential/secret file or directory pattern."""
    norm = path.replace("\\", "/").strip()
    if not norm:
        return False
    low = norm.lower()
    base = os.path.basename(low.rstrip("/"))
    if any(fnmatch.fnmatchcase(base, ex) for ex in SAFE_PATH_EXCEPTIONS):
        return False
    if any(fnmatch.fnmatchcase(base, g) for g in SECRET_BASENAME_GLOBS):
        return True
    trimmed = low.lstrip("./")
    for g in SECRET_PATH_GLOBS:
        if (
            fnmatch.fnmatchcase("/" + low.lstrip("/"), g)
            or fnmatch.fnmatchcase(trimmed, g.lstrip("/"))
            or fnmatch.fnmatchcase(low, g)
        ):
            return True
    return False


def scan_text(text, source="<stdin>"):
    """Return list of (kind, line_no, source) findings for secret signatures."""
    findings = []
    for idx, line in enumerate(text.splitlines(), start=1):
        for kind, pat in SECRET_PATTERNS:
            if pat.search(line):
                findings.append((kind, idx, source))
    return findings


def _staged_entries():
    """Return list of (path, mode) from the staged git index using NUL-delimited output."""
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


def _symlink_escapes_repo(link_rel_path, target):
    """Return True if a symlink target is absolute, home-relative, or escapes repo root."""
    if not target or target.startswith(("/", "~")):
        return True
    parent = os.path.dirname(link_rel_path.replace("\\", "/").lstrip("./"))
    joined = os.path.normpath(os.path.join(parent, target.replace("\\", "/"))).replace("\\", "/")
    return joined == ".." or joined.startswith("../")


def scan_staged():
    """Scan staged git index blobs directly (eliminates index-vs-worktree TOCTOU)."""
    findings = []
    for raw_path, mode in _staged_entries():
        norm = raw_path.replace("\\", "/").lstrip("./")
        if norm in SKIP_FILES:
            continue
        if mode == "120000":
            target = _read_staged_blob(raw_path).strip()
            real = os.path.realpath(raw_path) if os.path.exists(raw_path) else ""
            if (
                is_secret_path(target)
                or (real and is_secret_path(real))
                or _symlink_escapes_repo(norm, target)
            ):
                findings.append(("secret-symlink", 0, raw_path))
                continue
        if is_secret_path(norm):
            findings.append(("secret-file-path", 0, raw_path))
            continue
        if mode == "120000":
            continue
        content = _read_staged_blob(raw_path)
        findings.extend(scan_text(content, raw_path))
    return findings


def scan_files(paths):
    """Scan a list of working-tree file paths for secret paths, symlinks, and token content."""
    findings = []
    for raw_path in paths:
        norm = raw_path.replace("\\", "/").lstrip("./")
        if norm in SKIP_FILES:
            continue
        if os.path.islink(raw_path):
            target = os.readlink(raw_path)
            real = os.path.realpath(raw_path)
            if (
                is_secret_path(target)
                or is_secret_path(real)
                or _symlink_escapes_repo(norm, target)
            ):
                findings.append(("secret-symlink", 0, raw_path))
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


def main(argv=None):
    parser = argparse.ArgumentParser(description="NDAI Airlock Zone-1 Secret Scanner")
    parser.add_argument("files", nargs="*", help="Files to scan")
    parser.add_argument("--staged", action="store_true", help="Scan git staged index blobs")
    parser.add_argument("--no-ledger", action="store_true")
    args = parser.parse_args(argv)

    try:
        if args.staged:
            findings = scan_staged()
            action_label = "staged"
        else:
            findings = scan_files(args.files)
            action_label = ",".join(args.files)
    except Exception as exc:
        sys.stderr.write(f"[NDAI Airlock secret_scan] FAIL-CLOSED: {exc}\n")
        return 2

    if findings:
        for kind, line_no, src in findings:
            loc = f"{src}:{line_no}" if line_no else src
            sys.stderr.write(f"[ZONE 1 BLOCK][z1-secret-leak] {kind} detected in {loc}\n")
        if not args.no_ledger:
            try:
                append_entry(
                    zone="ZONE_1",
                    rule_id="z1-secret-leak",
                    decision="BLOCK",
                    action_text=action_label,
                    reason=f"Detected {len(findings)} secret violation(s)",
                )
            except OSError as exc:
                sys.stderr.write(f"[NDAI Airlock secret_scan] FAIL-CLOSED ledger error: {exc}\n")
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
