"""SOC2-style append-only JSONL audit ledger for NDAI Aegis.

Records every guardrail evaluation with zero external dependencies and <0.2ms overhead.
"""
import hashlib
import json
import os
import time


def default_ledger_path():
    """Return canonical SOC2 audit ledger path (~/.local/state/ndai-aegis/aegis-audit.jsonl)."""
    env_log = os.environ.get("AEGIS_AUDIT_LOG")
    if env_log:
        return env_log
    state_home = os.environ.get("XDG_STATE_HOME") or os.path.join(
        os.path.expanduser("~"), ".local", "state"
    )
    return os.path.join(state_home, "ndai-aegis", "aegis-audit.jsonl")


DEFAULT_LEDGER = default_ledger_path()


def action_sha256(text):
    """Return a deterministic SHA-256 hex digest of the evaluated action."""
    return "sha256:" + hashlib.sha256((text or "").encode("utf-8", errors="replace")).hexdigest()


def append_entry(
    *,
    zone,
    rule_id,
    decision,
    action_text,
    agent="unknown",
    repo="",
    latency_ms=0.0,
    reason="",
    ledger_path=None,
):
    """Append a single SOC2-style audit record to aegis-audit.jsonl (mode 0600)."""
    path = ledger_path or os.environ.get("AEGIS_AUDIT_LOG") or default_ledger_path()
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, mode=0o700, exist_ok=True)
    record = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "agent": agent or os.environ.get("AEGIS_AGENT", "unknown"),
        "repo": repo or os.environ.get("AEGIS_REPO") or os.path.basename(os.getcwd()),
        "zone": zone,
        "rule_id": rule_id,
        "action_hash": action_sha256(action_text),
        "decision": decision,
        "latency_ms": round(float(latency_ms), 3),
    }
    if reason:
        record["reason"] = reason[:240]
    line = json.dumps(record, separators=(",", ":")) + "\n"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        os.write(fd, line.encode("utf-8"))
    finally:
        os.close(fd)
    return record
