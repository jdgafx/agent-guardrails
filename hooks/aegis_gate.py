"""NDAI Aegis canonical 3-Zone Asymmetric Blast-Radius evaluator.

Fail-closed, zero-LLM, stdlib-only engine backed by policy/aegis-policy.json.
"""
import argparse
import fnmatch
import json
import os
import re
import sys
import time

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(SCRIPT_DIR)
DEFAULT_POLICY = os.path.join(REPO_ROOT, "policy", "aegis-policy.json")

if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

from ledger import append_entry  # noqa: E402

_SPLIT_RE = re.compile(r"[\s;&|<>=()\"'`]+")


class AegisPolicyError(RuntimeError):
    """Raised when policy/aegis-policy.json cannot be loaded or validated."""


def load_policy(policy_path=None):
    """Load and validate policy/aegis-policy.json. Fail-closed on any error."""
    path = policy_path or os.environ.get("AEGIS_POLICY") or DEFAULT_POLICY
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError) as exc:
        raise AegisPolicyError(f"Failed to load Aegis policy {path}: {exc}") from exc
    if not isinstance(data, dict) or "zones" not in data:
        raise AegisPolicyError(f"Invalid Aegis policy structure in {path}")
    for key in ("zone_0", "zone_1", "zone_2"):
        if key not in data["zones"]:
            raise AegisPolicyError(f"Missing {key} in Aegis policy {path}")
    return data


def _compile_policy(policy):
    """Precompile regex rules for sub-millisecond repeated evaluation."""
    z1_rules = []
    for r in policy["zones"]["zone_1"].get("rules", []):
        pats = [re.compile(p, re.IGNORECASE if r["id"] == "z1-webmcp-autosubmit" else 0)
                for p in r.get("patterns", [])]
        z1_rules.append((r, pats))
    z2_rules = []
    for r in policy["zones"]["zone_2"].get("rules", []):
        pats = [re.compile(p) for p in r.get("patterns", [])]
        z2_rules.append((r, pats))
    return z1_rules, z2_rules


def _path_matches_globs(candidate, globs, except_globs):
    norm = candidate.replace("\\", "/").lower()
    base = os.path.basename(norm)
    for ex in except_globs:
        if fnmatch.fnmatchcase(base, ex.lower()) or fnmatch.fnmatchcase(norm, ex.lower()):
            return False
    for g in globs:
        g_low = g.lower()
        if "/" in g_low:
            if fnmatch.fnmatchcase("/" + norm.lstrip("/"), g_low):
                return True
        elif fnmatch.fnmatchcase(base, g_low):
            return True
    return False


def evaluate_action(
    command="",
    *,
    path="",
    tool="",
    content="",
    agent="unknown",
    repo="",
    policy=None,
    policy_path=None,
    write_ledger=True,
    ledger_path=None,
):
    """Evaluate an action against Zone 1 -> Zone 2 -> Zone 0 (fail-closed)."""
    t0 = time.perf_counter_ns()
    try:
        pol = policy if policy is not None else load_policy(policy_path)
        z1_rules, z2_rules = _compile_policy(pol)
    except Exception as exc:
        lat = (time.perf_counter_ns() - t0) / 1e6
        res = {
            "zone": "ZONE_1",
            "decision": "BLOCK",
            "rule_id": "z1-fail-closed-policy-error",
            "reason": f"Fail-closed: {exc}",
            "latency_ms": round(lat, 3),
        }
        if write_ledger:
            append_entry(
                zone=res["zone"],
                rule_id=res["rule_id"],
                decision=res["decision"],
                action_text=command or path or tool,
                agent=agent,
                repo=repo,
                latency_ms=res["latency_ms"],
                reason=res["reason"],
                ledger_path=ledger_path,
            )
        return res

    haystack = "\n".join(x for x in (tool, command, path, content) if x)
    if not haystack.strip():
        lat = (time.perf_counter_ns() - t0) / 1e6
        return {
            "zone": "ZONE_1",
            "decision": "BLOCK",
            "rule_id": "z1-empty-action-fail-closed",
            "reason": "Fail-closed: empty action payload.",
            "latency_ms": round(lat, 3),
        }

    tokens = [t for t in _SPLIT_RE.split(command) if t] if command else []
    if path:
        tokens.append(path)

    # Zone 1 always wins first (deterministic hard trips).
    for rule, pats in z1_rules:
        if rule.get("path_globs"):
            ex = rule.get("except_globs", [])
            for tok in tokens:
                if _path_matches_globs(tok, rule["path_globs"], ex):
                    lat = (time.perf_counter_ns() - t0) / 1e6
                    return _finalize(
                        "ZONE_1", "BLOCK", rule["id"], rule["reason"],
                        haystack, agent, repo, lat, write_ledger, ledger_path,
                    )
        for pat in pats:
            if pat.search(haystack):
                lat = (time.perf_counter_ns() - t0) / 1e6
                return _finalize(
                    "ZONE_1", "BLOCK", rule["id"], rule["reason"],
                    haystack, agent, repo, lat, write_ledger, ledger_path,
                )

    # Zone 2 next: true external blast-radius boundaries.
    for rule, pats in z2_rules:
        for pat in pats:
            if pat.search(haystack):
                lat = (time.perf_counter_ns() - t0) / 1e6
                return _finalize(
                    "ZONE_2", "ESCALATE", rule["id"], rule["reason"],
                    haystack, agent, repo, lat, write_ledger, ledger_path,
                )

    # Zone 0: full-speed autonomous engineering.
    lat = (time.perf_counter_ns() - t0) / 1e6
    return _finalize(
        "ZONE_0", "ALLOW", "z0-autonomous",
        "Zone 0 Allow: reversible local engineering action.",
        haystack, agent, repo, lat, write_ledger, ledger_path,
    )


def _finalize(zone, decision, rule_id, reason, action_text, agent, repo, lat, write_ledger, lp):
    res = {
        "zone": zone,
        "decision": decision,
        "rule_id": rule_id,
        "reason": reason,
        "latency_ms": round(lat, 3),
    }
    if write_ledger:
        append_entry(
            zone=zone,
            rule_id=rule_id,
            decision=decision,
            action_text=action_text,
            agent=agent,
            repo=repo,
            latency_ms=lat,
            reason=reason,
            ledger_path=lp,
        )
    return res


def main(argv=None):
    parser = argparse.ArgumentParser(description="NDAI Aegis 3-Zone Gate")
    parser.add_argument("--cmd", default="", help="Shell command to evaluate")
    parser.add_argument("--path", default="", help="File path to evaluate")
    parser.add_argument("--tool", default="", help="Tool or MCP action name")
    parser.add_argument("--content", default="", help="File or payload content")
    parser.add_argument("--agent", default=os.environ.get("AEGIS_AGENT", "cli"))
    parser.add_argument("--policy", default=None)
    parser.add_argument("--ledger", default=None)
    parser.add_argument("--no-ledger", action="store_true")
    parser.add_argument("--stdin-json", action="store_true")
    args = parser.parse_args(argv)

    cmd, path, tool, content = args.cmd, args.path, args.tool, args.content
    if args.stdin_json:
        try:
            payload = json.load(sys.stdin)
            if not isinstance(payload, dict):
                raise ValueError("stdin JSON must be an object")
            tool = tool or str(payload.get("tool_name") or payload.get("tool") or "")
            tin = payload.get("tool_input") or payload.get("input") or {}
            if isinstance(tin, dict):
                cmd = cmd or str(tin.get("command") or "")
                path = path or str(tin.get("file_path") or tin.get("path") or "")
                content = content or str(tin.get("content") or tin.get("new_string") or "")
            elif isinstance(tin, str):
                cmd = cmd or tin
        except Exception as exc:
            out = {
                "zone": "ZONE_1",
                "decision": "BLOCK",
                "rule_id": "z1-malformed-stdin",
                "reason": f"Fail-closed: {exc}",
                "latency_ms": 0.0,
            }
            print(json.dumps(out))
            return 2

    res = evaluate_action(
        cmd,
        path=path,
        tool=tool,
        content=content,
        agent=args.agent,
        policy_path=args.policy,
        write_ledger=not args.no_ledger,
        ledger_path=args.ledger,
    )
    print(json.dumps(res))
    if res["decision"] == "BLOCK":
        return 2
    if res["decision"] == "ESCALATE":
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
