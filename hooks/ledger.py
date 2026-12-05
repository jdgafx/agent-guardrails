"""SOC2-style append-only JSONL audit ledger for NDAI Aegis.

Records every guardrail evaluation with zero external dependencies and <0.2ms overhead.
"""
import hashlib
import json
import os
import time

DEFAULT_LEDGER = os.environ.get(
    "AEGIS_AUDIT_LOG",
    os.path.join(os.getcwd(), "aegis-audit.jsonl"),
)


def action_sha256(text):
    """Return a deterministic SHA-256 hex digest of the evaluated action."""
    return hashlib.sha256((text or "").encode("utf-8", errors="replace")).hexdigest()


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
    path = ledger_path or os.environ.get("AEGIS_AUDIT_LOG") or DEFAULT_LEDGER
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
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
