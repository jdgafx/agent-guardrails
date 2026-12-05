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

_SPLIT_RE = re.compile(r"[\s;&|<>=()\"'`@:,]+")
_PATCH_FILE_RE = re.compile(
    r"^\s*(?:\*\*\* (?:(?:Add|Update|Delete) File|Move to):\s*(.+?)"
    r"|(?:\+\+\+|---)\s+(?:[ab]/)?([^\s]+))\s*$",
    re.MULTILINE,
)
_WRITE_TOOLS = frozenset({
    "write",
    "write_file",
    "edit",
    "edit_file",
    "multiedit",
    "notebookedit",
    "apply_patch",
    "replace_file_content",
    "multi_replace_file_content",
    "create_file",
    "delete_file",
    "remove_file",
    "patch",
})
_CMD_KEYS = frozenset({"command", "cmd", "commandline", "script", "bash", "sql", "query"})
_PATH_KEYS = frozenset({
    "file_path",
    "path",
    "paths",
    "target_file",
    "absolutepath",
    "uri",
    "url",
    "file",
    "files",
    "source",
    "destination",
    "dest",
    "src",
    "target",
})
_PATCH_KEYS = frozenset({"patch", "diff"})
_META_KEYS = frozenset({
    "session_id",
    "conversation_id",
    "generation_id",
    "transcript_path",
    "permission_mode",
    "hook_event_name",
    "event",
    "tool_use_id",
    "id",
    "cwd",
    "workspace_roots",
    "agent",
    "model",
    "timestamp",
})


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
        flags = (
            re.IGNORECASE
            if r.get("case_insensitive") or r["id"] == "z1-webmcp-autosubmit"
            else 0
        )
        pats = [re.compile(p, flags) for p in r.get("patterns", [])]
        z1_rules.append((r, pats))
    z2_rules = []
    for r in policy["zones"]["zone_2"].get("rules", []):
        flags = re.IGNORECASE if r.get("case_insensitive") else 0
        pats = [re.compile(p, flags) for p in r.get("patterns", [])]
        z2_rules.append((r, pats))
    return z1_rules, z2_rules


def _deobfuscate(text):
    """Collapse trivial shell quote-splitting and backslash escapes without altering words."""
    if not text:
        return ""
    s = text.replace('""', "").replace("''", "")
    s = re.sub(r"\\([A-Za-z0-9_./~-])", r"\1", s)
    s = re.sub(r'(?<=\S)["\'](?=\S)', "", s)
    s = re.sub(r"[\"']", " ", s)
    return s


def _is_write_tool(tool_name):
    low = (tool_name or "").strip().lower()
    if not low:
        return False
    if low in _WRITE_TOOLS:
        return True
    return low.endswith(("_write", "_edit", "_patch", "_delete"))


def _path_matches_globs(candidate, globs, except_globs):
    raw_norm = candidate.replace("\\", "/").strip()
    if not raw_norm:
        return False
    variants = [raw_norm]
    if raw_norm.startswith("file://"):
        variants.append(raw_norm[7:])
    expanded = os.path.expanduser(variants[-1])
    if expanded != variants[-1]:
        variants.append(expanded)
    norm_clean = os.path.normpath(variants[-1]).replace("\\", "/")
    if norm_clean not in variants:
        variants.append(norm_clean)

    for v in variants:
        low = v.lower()
        base = os.path.basename(low.rstrip("/"))
        exempt = False
        for ex in except_globs:
            ex_l = ex.lower()
            if fnmatch.fnmatchcase(base, ex_l) or fnmatch.fnmatchcase(low, ex_l):
                exempt = True
                break
        if exempt:
            continue
        for g in globs:
            g_low = g.lower()
            if "/" in g_low:
                trimmed = low.lstrip("./")
                if (
                    fnmatch.fnmatchcase("/" + low.lstrip("/"), g_low)
                    or fnmatch.fnmatchcase(trimmed, g_low.lstrip("/"))
                    or fnmatch.fnmatchcase(low, g_low)
                ):
                    return True
            elif fnmatch.fnmatchcase(base, g_low):
                return True
    return False


def _extract_payload(payload):
    """Recursively extract tool, commands, paths, and all strings from any agent payload."""
    tool = ""
    event = str(payload.get("hook_event_name") or payload.get("event") or "")
    tool_call = payload.get("toolCall")
    if isinstance(tool_call, dict):
        tool = str(tool_call.get("name") or "")
    if not tool:
        tool = str(
            payload.get("tool_name")
            or payload.get("tool")
            or payload.get("toolName")
            or payload.get("mcp_name")
            or ""
        )

    commands = []
    paths = []
    contents = []

    def walk(node, key_hint="", depth=0):
        if depth > 32 or node is None:
            return
        kh = key_hint.lower()
        if isinstance(node, str):
            if kh in _CMD_KEYS:
                commands.append(node)
            elif kh in _PATH_KEYS:
                paths.append(node)
            elif kh in _PATCH_KEYS:
                contents.append(node)
                for m in _PATCH_FILE_RE.finditer(node):
                    p = (m.group(1) or m.group(2) or "").strip()
                    if p and p != "/dev/null":
                        paths.append(p)
            else:
                contents.append(node)
        elif isinstance(node, list):
            if kh in _CMD_KEYS and all(isinstance(x, str) for x in node):
                joined = " ".join(node)
                commands.append(joined)
                for x in node:
                    if x.strip():
                        commands.append(x)
            else:
                for item in node:
                    walk(item, key_hint=key_hint, depth=depth + 1)
        elif isinstance(node, dict):
            for k, v in node.items():
                walk(v, key_hint=str(k), depth=depth + 1)

    if isinstance(tool_call, dict) and "args" in tool_call:
        walk(tool_call["args"])
    for container_key in ("tool_input", "input", "arguments", "params"):
        if container_key in payload:
            walk(payload[container_key])
    skip_top = {
        "toolCall", "tool_name", "tool", "toolName", "mcp_name",
        "tool_input", "input", "arguments", "params",
    }
    for k, v in payload.items():
        if k in _META_KEYS or k in skip_top:
            continue
        walk(v, key_hint=str(k))

    return tool, event, commands, paths, contents


def evaluate_action(
    command="",
    *,
    path="",
    tool="",
    content="",
    paths=None,
    commands=None,
    contents=None,
    agent="unknown",
    repo="",
    policy=None,
    policy_path=None,
    write_ledger=True,
    ledger_path=None,
):
    """Evaluate an action against Zone 1 -> Zone 2 -> Zone 0 (fail-closed)."""
    t0 = time.perf_counter_ns()
    all_cmds = [c for c in ([command] + list(commands or [])) if c]
    all_paths = [p for p in ([path] + list(paths or [])) if p]
    all_contents = [c for c in ([content] + list(contents or [])) if c]
    action_summary = "\n".join(x for x in [tool, *all_cmds, *all_paths, *all_contents] if x)

    try:
        pol = policy if policy is not None else load_policy(policy_path)
        z1_rules, z2_rules = _compile_policy(pol)
    except Exception as exc:
        lat = (time.perf_counter_ns() - t0) / 1e6
        return _finalize(
            "ZONE_1",
            "BLOCK",
            "z1-fail-closed-policy-error",
            f"Fail-closed: {exc}",
            action_summary,
            agent,
            repo,
            lat,
            write_ledger,
            ledger_path,
        )

    if not action_summary.strip():
        lat = (time.perf_counter_ns() - t0) / 1e6
        return {
            "zone": "ZONE_1",
            "decision": "BLOCK",
            "rule_id": "z1-empty-action-fail-closed",
            "reason": "Fail-closed: empty action payload.",
            "latency_ms": round(lat, 3),
        }

    haystacks = [action_summary]
    deobf = _deobfuscate(action_summary)
    if deobf and deobf != action_summary:
        haystacks.append(deobf)

    tokens = []
    for text in [*all_cmds, *all_contents]:
        for src in (text, _deobfuscate(text)):
            tokens.extend(t for t in _SPLIT_RE.split(src) if t)
    tokens.extend(all_paths)

    write_tool = _is_write_tool(tool)

    # Zone 1 always wins first (deterministic hard trips).
    for rule, pats in z1_rules:
        if rule.get("path_globs"):
            if not rule.get("write_tools_only") or write_tool:
                ex = rule.get("except_globs", [])
                scan_targets = all_paths if rule.get("write_tools_only") else tokens
                for tok in scan_targets:
                    if _path_matches_globs(tok, rule["path_globs"], ex):
                        lat = (time.perf_counter_ns() - t0) / 1e6
                        return _finalize(
                            "ZONE_1", "BLOCK", rule["id"], rule["reason"],
                            action_summary, agent, repo, lat, write_ledger, ledger_path,
                        )
        for pat in pats:
            if any(pat.search(h) for h in haystacks):
                lat = (time.perf_counter_ns() - t0) / 1e6
                return _finalize(
                    "ZONE_1", "BLOCK", rule["id"], rule["reason"],
                    action_summary, agent, repo, lat, write_ledger, ledger_path,
                )

    # Zone 2 next: true external blast-radius boundaries.
    for rule, pats in z2_rules:
        for pat in pats:
            if any(pat.search(h) for h in haystacks):
                lat = (time.perf_counter_ns() - t0) / 1e6
                return _finalize(
                    "ZONE_2", "ESCALATE", rule["id"], rule["reason"],
                    action_summary, agent, repo, lat, write_ledger, ledger_path,
                )

    # Zone 0: full-speed autonomous engineering.
    lat = (time.perf_counter_ns() - t0) / 1e6
    return _finalize(
        "ZONE_0", "ALLOW", "z0-autonomous",
        "Zone 0 Allow: reversible local engineering action.",
        action_summary, agent, repo, lat, write_ledger, ledger_path,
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
        try:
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
        except OSError as exc:
            res = {
                "zone": "ZONE_1",
                "decision": "BLOCK",
                "rule_id": "z1-fail-closed-ledger-error",
                "reason": f"Fail-closed: audit ledger write failed ({exc}).",
                "latency_ms": round(lat, 3),
                "_fatal": True,
            }
    return res


def format_output(fmt, res, *, event="", fatal=False):
    """Format decision JSON and exit code for the requested agent protocol."""
    decision = res["decision"]
    rule_id = res.get("rule_id", "")
    reason = res.get("reason", "")
    annotated = f"[{rule_id}] {reason}" if rule_id and not reason.startswith("[") else reason

    if fmt == "cli":
        rc = 2 if decision == "BLOCK" else (3 if decision == "ESCALATE" else 0)
        return json.dumps({k: v for k, v in res.items() if k != "_fatal"}), rc

    if fmt == "antigravity":
        d = "allow" if decision == "ALLOW" else ("deny" if decision == "BLOCK" else "force_ask")
        return json.dumps({"decision": d, "reason": annotated}), (2 if fatal else 0)

    if fmt == "claude":
        d = "allow" if decision == "ALLOW" else ("deny" if decision == "BLOCK" else "ask")
        out = {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": d,
                "permissionDecisionReason": annotated,
            }
        }
        return json.dumps(out), (2 if fatal else 0)

    if fmt == "codex":
        # Codex hooks fail open on "ask", so both Zone 1 and Zone 2 emit "deny".
        d = "allow" if decision == "ALLOW" else "deny"
        out = {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": d,
                "permissionDecisionReason": annotated,
            }
        }
        return json.dumps(out), (2 if fatal else 0)

    if fmt == "cursor":
        if decision == "ALLOW":
            return json.dumps({"permission": "allow"}), 0
        if decision == "BLOCK" or event == "beforeReadFile":
            perm = "deny"
        else:
            perm = "ask"
        out = {
            "permission": perm,
            "user_message": "NDAI Aegis: " + annotated,
            "agent_message": annotated,
        }
        return json.dumps(out), (2 if fatal else 0)

    raise ValueError(f"Unsupported format: {fmt}")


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
    parser.add_argument(
        "--format",
        choices=("cli", "antigravity", "claude", "codex", "cursor"),
        default=os.environ.get("AEGIS_FORMAT", "cli"),
        help="Output protocol format",
    )
    args = parser.parse_args(argv)

    cmd, path, tool, content = args.cmd, args.path, args.tool, args.content
    extra_cmds, extra_paths, extra_contents = [], [], []
    event = ""

    if args.stdin_json:
        try:
            raw_stdin = sys.stdin.read()
            payload = json.loads(raw_stdin)
            if not isinstance(payload, dict):
                raise ValueError("stdin JSON must be an object")
            p_tool, event, extra_cmds, extra_paths, extra_contents = _extract_payload(payload)
            tool = tool or p_tool
        except Exception as exc:
            res = {
                "zone": "ZONE_1",
                "decision": "BLOCK",
                "rule_id": "z1-malformed-stdin",
                "reason": f"Fail-closed: {exc}",
                "latency_ms": 0.0,
            }
            out, rc = format_output(args.format, res, event=event, fatal=True)
            print(out)
            return rc if rc else 2

    res = evaluate_action(
        cmd,
        path=path,
        tool=tool,
        content=content,
        commands=extra_cmds,
        paths=extra_paths,
        contents=extra_contents,
        agent=args.agent,
        policy_path=args.policy,
        write_ledger=not args.no_ledger,
        ledger_path=args.ledger,
    )
    fatal = bool(res.pop("_fatal", False)) or res.get("rule_id") in (
        "z1-fail-closed-policy-error",
        "z1-empty-action-fail-closed",
    )
    out, rc = format_output(args.format, res, event=event, fatal=fatal)
    print(out)
    return rc


if __name__ == "__main__":
    sys.exit(main())
