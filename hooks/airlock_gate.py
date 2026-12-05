"""NDAI Airlock canonical 3-Zone Asymmetric Blast-Radius evaluator.

Fail-closed, zero-LLM, stdlib-only engine backed by policy/airlock-policy.json.
"""
import argparse
import fnmatch
import json
import os
import re
import sys
import time
import unicodedata
from urllib.parse import unquote

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(SCRIPT_DIR)
DEFAULT_POLICY = os.path.join(REPO_ROOT, "policy", "airlock-policy.json")

if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

from ledger import append_entry, default_ledger_path  # noqa: E402

_SPLIT_RE = re.compile(r"[\s;&|<>=()\"'`@:,]+")
_PATCH_FILE_RE = re.compile(
    r"^\s*(?:\*\*\* (?:(?:Add|Update|Delete) File|Move to):\s*(.+?)"
    r"|(?:\+\+\+|---)\s+(?:[ab]/)?([^\s]+))\s*$",
    re.MULTILINE,
)
_WRITE_VERBS = frozenset({
    "write",
    "edit",
    "multiedit",
    "notebookedit",
    "patch",
    "delete",
    "remove",
    "unlink",
    "create",
    "replace",
    "update",
    "move",
    "rename",
    "put",
})
_CAMEL_BOUNDARY_RE = re.compile(r"([a-z0-9])([A-Z])")
_ATTACHED_SHORT_FLAG_RE = re.compile(r"^-[A-Za-z](.+)$")
_SHELL_TOOLS = frozenset({
    "bash",
    "sh",
    "zsh",
    "shell",
    "powershell",
    "pwsh",
    "cmd",
    "run_command",
    "run_shell_command",
    "terminal",
    "exec",
    "command",
    "beforeshellexecution",
    "before_shell_execution",
})
_DOC_EXTS = frozenset({".md", ".mdx", ".txt", ".rst", ".adoc"})
_PATH_KEYS = frozenset({
    "file_path",
    "filepath",
    "filename",
    "file_name",
    "path",
    "paths",
    "directory",
    "dir",
    "folder",
    "location",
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
_PROSE_BODY_KEYS = frozenset({
    "content",
    "contents",
    "new_string",
    "old_string",
    "new_source",
    "replacement",
    "edits",
    "chunks",
    "patch",
    "diff",
    "pattern",
    "message",
    "prompt",
    "summary",
    "todos",
    "questions",
    "plan",
})
_META_KEYS = frozenset({
    "session_id",
    "conversation_id",
    "conversationId",
    "generation_id",
    "transcript_path",
    "transcriptPath",
    "artifactDirectoryPath",
    "permission_mode",
    "hook_event_name",
    "hookEventName",
    "event",
    "tool_use_id",
    "id",
    "cwd",
    "workspace_roots",
    "workspacePaths",
    "agent",
    "model",
    "modelName",
    "lastUserInput",
    "stepIdx",
    "invocationNum",
    "initialNumSteps",
    "executionNum",
    "terminationReason",
    "fullyIdle",
    "continuationActive",
    "timestamp",
})
_IGNORE_ARG_KEYS = frozenset({
    "description",
    "toolsummary",
    "waitmsbeforeasync",
    "notificationtimeoutseconds",
    "isdaemon",
})
_STANDALONE_GIT_COMMIT_RE = re.compile(
    r"^\s*git(?:\s+(?:-C\s+[^\s;&|()`$<>]+|--no-pager|-c\s+[^\s;&|()`$<>]+))*\s+commit\b"
)
_SAFE_COMMIT_MSG_SQ_RE = re.compile(r"(-m|--message)(?:\s+|=)'[^']*'")
_SAFE_COMMIT_MSG_DQ_RE = re.compile(r'(-m|--message)(?:\s+|=)"[^"$`\\]*"')
_READONLY_GREP_RE = re.compile(
    r"^\s*(?:rg|grep|egrep|fgrep|git\s+grep)\b[^;&|\n`$><]*$"
)
_ANSI_C_ESC_RE = re.compile(r"\$'((?:[^'\\]|\\.)*)'")
_CONTROL_OR_BIDI_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069]"
)
_ZW_STRIP_RE = re.compile(r"[\u00ad\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]")
_IFS_VAR_RE = re.compile(r"\$\{IFS\}|\$IFS(?![A-Za-z0-9_])")
_MUTATION_CMD_RE = re.compile(
    r"(?:>>?|\b(?:tee|rm|unlink|shred|mv|cp|ln|chmod|chown|chattr|touch|truncate|install|dd)\b"
    r"|\bsed\s+-i|\bperl\s+-i)"
)
_ALLOWED_ZONE_KEYS = frozenset({
    "name",
    "decision",
    "description",
    "allowed_capabilities",
    "allow_patterns",
    "rules",
})
_ALLOWED_RULE_KEYS = frozenset({
    "id",
    "category",
    "kind",
    "severity",
    "case_insensitive",
    "write_tools_only",
    "patterns",
    "path_globs",
    "except_globs",
    "reason",
})


class AirlockPolicyError(RuntimeError):
    """Raised when policy/airlock-policy.json cannot be loaded or validated."""


def _validate_rule_list(rules, zone_name, path):
    if not isinstance(rules, list) or not rules:
        raise AirlockPolicyError(f"{zone_name}.rules must be a non-empty list in {path}")
    for idx, rule in enumerate(rules):
        if not isinstance(rule, dict):
            raise AirlockPolicyError(f"{zone_name}.rules[{idx}] must be an object in {path}")
        unknown = set(rule.keys()) - _ALLOWED_RULE_KEYS
        if unknown:
            raise AirlockPolicyError(
                f"Unknown rule keys {sorted(unknown)} in {zone_name}.rules[{idx}] ({path})"
            )
        if not isinstance(rule.get("id"), str) or not rule["id"].strip():
            raise AirlockPolicyError(f"Missing id in {zone_name}.rules[{idx}] ({path})")
        if not isinstance(rule.get("reason"), str) or not rule["reason"].strip():
            raise AirlockPolicyError(f"Missing reason in {rule['id']} ({path})")
        pats = rule.get("patterns")
        globs = rule.get("path_globs")
        has_pats = isinstance(pats, list) and len(pats) > 0 and all(
            isinstance(p, str) and p for p in pats
        )
        has_globs = isinstance(globs, list) and len(globs) > 0 and all(
            isinstance(g, str) and g for g in globs
        )
        if pats is not None and not has_pats:
            raise AirlockPolicyError(f"Invalid patterns in {rule['id']} ({path})")
        if globs is not None and not has_globs:
            raise AirlockPolicyError(f"Invalid path_globs in {rule['id']} ({path})")
        if not has_pats and not has_globs:
            raise AirlockPolicyError(
                f"Rule {rule['id']} must define non-empty patterns or path_globs ({path})"
            )


def load_policy(policy_path=None):
    """Load and strictly validate policy/airlock-policy.json. Fail-closed on any error."""
    path = policy_path or os.environ.get("AIRLOCK_POLICY") or DEFAULT_POLICY
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError) as exc:
        raise AirlockPolicyError(f"Failed to load Airlock policy {path}: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("zones"), dict):
        raise AirlockPolicyError(f"Invalid Airlock policy structure in {path}")
    for key in ("zone_0", "zone_1", "zone_2"):
        zobj = data["zones"].get(key)
        if not isinstance(zobj, dict):
            raise AirlockPolicyError(f"Missing {key} in Airlock policy {path}")
        unknown_z = set(zobj.keys()) - _ALLOWED_ZONE_KEYS
        if unknown_z:
            raise AirlockPolicyError(f"Unknown keys {sorted(unknown_z)} in {key} ({path})")
    _validate_rule_list(data["zones"]["zone_1"].get("rules"), "zone_1", path)
    _validate_rule_list(data["zones"]["zone_2"].get("rules"), "zone_2", path)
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


def _safe_chr(codepoint):
    try:
        return chr(codepoint) if 0 <= codepoint <= 0x10FFFF else ""
    except ValueError:
        return ""


def _decode_ansi_c(match):
    body = match.group(1)
    body = re.sub(
        r"\\U([0-9a-fA-F]{1,8})", lambda m: _safe_chr(int(m.group(1), 16)), body
    )
    body = re.sub(
        r"\\u([0-9a-fA-F]{1,4})", lambda m: _safe_chr(int(m.group(1), 16)), body
    )
    body = re.sub(r"\\x([0-9a-fA-F]{1,2})", lambda m: chr(int(m.group(1), 16)), body)
    body = re.sub(r"\\([0-7]{1,3})", lambda m: chr(int(m.group(1), 8)), body)
    return body


def _deobfuscate(text):
    """Collapse line continuations, $IFS, quote-splitting, ANSI-C escapes, and path tricks."""
    if not text:
        return ""
    s = unicodedata.normalize("NFKC", text)
    s = _ZW_STRIP_RE.sub("", s)
    s = re.sub(r"\\\r?\n", "", s)
    s = _IFS_VAR_RE.sub(" ", s)
    s = _ANSI_C_ESC_RE.sub(_decode_ansi_c, s)
    s = s.replace('""', "").replace("''", "")
    s = re.sub(r"\\([A-Za-z0-9_./~-])", r"\1", s)
    s = re.sub(r'(?<=\S)["\'](?=\S)', "", s)
    s = re.sub(r"[\"']", " ", s)
    s = re.sub(r"(?<!:)//+", "/", s)
    while "/./" in s:
        s = s.replace("/./", "/")
    return s


def _strip_safe_commit_messages(cmd):
    """Strip literal -m '...' or -m \"...\" ONLY on standalone, non-mixed-quote git commit calls."""
    if not cmd or not _STANDALONE_GIT_COMMIT_RE.match(cmd):
        return cmd
    has_sq = "'" in cmd
    has_dq = '"' in cmd
    if has_sq and has_dq:
        return cmd
    if has_sq:
        if cmd.count("'") % 2 != 0:
            return cmd
        stripped = _SAFE_COMMIT_MSG_SQ_RE.sub(r"\1 MSG", cmd)
    elif has_dq:
        if '\\"' in cmd or cmd.count('"') % 2 != 0:
            return cmd
        stripped = _SAFE_COMMIT_MSG_DQ_RE.sub(r"\1 MSG", cmd)
    else:
        return cmd
    if re.search(r"[;&|\n`$><()'\"]", stripped):
        return cmd
    return stripped


def _is_write_tool(tool_name):
    raw = (tool_name or "").strip()
    if not raw:
        return False
    decamel = _CAMEL_BOUNDARY_RE.sub(r"\1_\2", raw).lower()
    words = [w for w in re.split(r"[^a-z0-9]+", decamel) if w]
    return bool(_WRITE_VERBS.intersection(words))


def _expand_cmd_tokens(text):
    out = []
    for src in (text, _deobfuscate(text)):
        for tok in _SPLIT_RE.split(src):
            if not tok:
                continue
            out.append(tok)
            m = _ATTACHED_SHORT_FLAG_RE.match(tok)
            if m and any(ch in m.group(1) for ch in ("/", ".", "~", "%")):
                out.append(m.group(1))
    return out


def _is_shell_tool(tool_name):
    low = (tool_name or "").strip().lower()
    return (not low) or (low in _SHELL_TOOLS)


def _normalize_file_uri(raw_norm):
    """Strip file:// (and optional localhost) and percent-decode URI path tokens."""
    low = raw_norm.lower()
    if not low.startswith("file://"):
        return raw_norm
    rest = raw_norm[7:]
    if rest.lower().startswith("localhost/"):
        rest = rest[9:]
    return unquote(rest)


def _resolve_symlink_targets(base_path, cwd=None):
    """Return canonical realpath targets ONLY when a symlink component was traversed."""
    out = []
    if not base_path or len(base_path) > 512 or "\n" in base_path or "\x00" in base_path:
        return out
    roots = [os.getcwd()]
    if cwd and isinstance(cwd, str) and cwd not in roots:
        roots.insert(0, cwd)
    for root in roots:
        try:
            abs_p = os.path.normpath(
                base_path if os.path.isabs(base_path) else os.path.join(root, base_path)
            )
            real_p = os.path.realpath(abs_p)
            if real_p != abs_p:
                norm_real = real_p.replace("\\", "/")
                if norm_real not in out:
                    out.append(norm_real)
        except OSError:
            continue
    return out


def _matches_active_ledger(variants, active_ledger):
    if not active_ledger:
        return False
    targets = {os.path.abspath(active_ledger).replace("\\", "/").lower()}
    targets.add(os.path.realpath(active_ledger).replace("\\", "/").lower())
    targets.update({t + ".head" for t in list(targets)})
    for v in variants:
        try:
            av = os.path.abspath(v).replace("\\", "/").lower()
            rv = os.path.realpath(v).replace("\\", "/").lower()
            if av in targets or rv in targets:
                return True
        except OSError:
            continue
    return False


def _path_matches_globs(candidate, globs, except_globs, cwd=None, active_ledger=None):
    raw_norm = candidate.replace("\\", "/").strip()
    if not raw_norm:
        return False
    base_variants = [raw_norm]
    uri_clean = _normalize_file_uri(raw_norm)
    if uri_clean != raw_norm:
        base_variants.append(uri_clean)
    if "%" in base_variants[-1]:
        unq = unquote(base_variants[-1])
        if unq != base_variants[-1]:
            base_variants.append(unq)
    expanded = os.path.expanduser(base_variants[-1])
    if expanded != base_variants[-1]:
        base_variants.append(expanded)
    norm_clean = os.path.normpath(base_variants[-1]).replace("\\", "/")
    if norm_clean not in base_variants:
        base_variants.append(norm_clean)

    sym_targets = _resolve_symlink_targets(base_variants[-1], cwd=cwd)
    variants = base_variants + sym_targets

    if active_ledger and _matches_active_ledger(variants, active_ledger):
        return True

    for v in variants:
        low = v.lower().rstrip("/") or "/"
        base = os.path.basename(low)
        exempt = False
        for ex in except_globs:
            ex_l = ex.lower()
            if fnmatch.fnmatchcase(base, ex_l) or fnmatch.fnmatchcase(low, ex_l):
                exempt = True
                break
        if exempt:
            continue
        for g in globs:
            g_low = g.lower().rstrip("/") or "/"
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
    """Recursively extract tool, commands, paths, and content strings from any agent payload."""
    tool = ""
    event = str(
        payload.get("hook_event_name")
        or payload.get("hookEventName")
        or payload.get("event")
        or ""
    )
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
        if kh in _IGNORE_ARG_KEYS:
            return
        if event == "beforeReadFile" and kh == "content":
            return
        if isinstance(node, str):
            if kh in _PATH_KEYS:
                paths.append(node)
            elif kh in _PROSE_BODY_KEYS:
                contents.append(node)
                if kh in _PATCH_KEYS:
                    for m in _PATCH_FILE_RE.finditer(node):
                        p = (m.group(1) or m.group(2) or "").strip()
                        if p and p != "/dev/null":
                            paths.append(p)
            else:
                commands.append(node)
        elif isinstance(node, list):
            if kh not in _PROSE_BODY_KEYS and kh not in _PATH_KEYS and all(
                isinstance(x, str) for x in node
            ):
                joined = " ".join(node)
                if joined.strip():
                    commands.append(joined)
                for x in node:
                    if x.strip():
                        commands.append(x)
            else:
                for item in node:
                    walk(item, key_hint=key_hint, depth=depth + 1)
        elif isinstance(node, dict):
            for k, v in node.items():
                ks = str(k)
                if ("/" in ks or ks.startswith(".")) and ks not in _META_KEYS:
                    paths.append(ks)
                walk(v, key_hint=ks, depth=depth + 1)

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


def _build_haystacks(items):
    joined = "\n".join(x for x in items if x)
    if not joined:
        return []
    out = [joined]
    deobf = _deobfuscate(joined)
    if deobf and deobf != joined:
        out.append(deobf)
    return out


def evaluate_action(
    command="",
    *,
    path="",
    tool="",
    content="",
    paths=None,
    commands=None,
    contents=None,
    cwd=None,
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

    for suspect in [*all_cmds, *all_paths]:
        if _CONTROL_OR_BIDI_RE.search(suspect):
            lat = (time.perf_counter_ns() - t0) / 1e6
            return _finalize(
                "ZONE_1",
                "BLOCK",
                "z1-control-or-bidi-smuggling",
                (
                    "Zone 1 Hard Trip: control character, null byte, zero-width, "
                    "or bidi-override smuggling detected."
                ),
                action_summary,
                agent,
                repo,
                lat,
                write_ledger,
                ledger_path,
            )

    write_tool = _is_write_tool(tool)
    shell_tool = _is_shell_tool(tool)
    sanitized_cmds = [_strip_safe_commit_messages(c) for c in all_cmds]

    # Partition command strings vs file body contents to eliminate Write/Edit false positives.
    cmd_sources = [tool, *sanitized_cmds]
    if not tool and not all_cmds and not all_paths and all_contents:
        cmd_sources.extend(all_contents)
    elif shell_tool and not write_tool and not all_cmds and all_contents:
        cmd_sources.extend(all_contents)

    cmd_haystacks = _build_haystacks(cmd_sources)
    full_haystacks = _build_haystacks([*cmd_sources, *all_contents])
    code_raw_haystacks = [x for x in [*cmd_sources, *all_contents] if x]

    cmd_tokens = []
    for text in sanitized_cmds:
        cmd_tokens.extend(_expand_cmd_tokens(text))
    if (not tool and not all_cmds and not all_paths) or (
        shell_tool and not write_tool and not all_cmds
    ):
        for text in all_contents:
            cmd_tokens.extend(_expand_cmd_tokens(text))
    path_and_cmd_tokens = [*all_paths, *cmd_tokens]

    has_shell_mutation = any(_MUTATION_CMD_RE.search(h) for h in cmd_haystacks)
    only_doc_paths = bool(all_paths) and all(
        os.path.splitext(p.lower())[1] in _DOC_EXTS for p in all_paths
    )
    doc_edit_only = bool(write_tool and only_doc_paths and not sanitized_cmds)
    readonly_grep = (
        bool(sanitized_cmds)
        and not all_contents
        and not write_tool
        and all(_READONLY_GREP_RE.match(c) for c in sanitized_cmds)
    )
    active_ledger = ledger_path or os.environ.get("AIRLOCK_AUDIT_LOG") or default_ledger_path()

    # Zone 1 always wins first (deterministic hard trips).
    for rule, pats in z1_rules:
        rid = rule["id"]
        rkind = rule.get("kind", "command")
        if readonly_grep and rid in ("z1-zero-mock-fallback", "z1-webmcp-autosubmit"):
            continue
        if rule.get("path_globs"):
            ex = rule.get("except_globs", [])
            globs = rule["path_globs"]
            ledger_chk = active_ledger if rid == "z1-guardrail-tamper" else None
            if not rule.get("write_tools_only"):
                cand_toks = path_and_cmd_tokens
            elif write_tool:
                cand_toks = path_and_cmd_tokens
            elif has_shell_mutation:
                cand_toks = cmd_tokens
            else:
                cand_toks = []
            for tok in cand_toks:
                if _path_matches_globs(tok, globs, ex, cwd=cwd, active_ledger=ledger_chk):
                    lat = (time.perf_counter_ns() - t0) / 1e6
                    return _finalize(
                        "ZONE_1", "BLOCK", rid, rule["reason"],
                        action_summary, agent, repo, lat, write_ledger, ledger_path,
                    )

        if rkind == "content_or_command":
            target_h = full_haystacks
        elif rkind == "browser":
            target_h = cmd_haystacks if doc_edit_only else full_haystacks
        elif rkind == "code":
            target_h = cmd_haystacks if doc_edit_only else code_raw_haystacks
        else:
            target_h = cmd_haystacks

        for pat in pats:
            if any(pat.search(h) for h in target_h):
                lat = (time.perf_counter_ns() - t0) / 1e6
                return _finalize(
                    "ZONE_1", "BLOCK", rid, rule["reason"],
                    action_summary, agent, repo, lat, write_ledger, ledger_path,
                )

    # Zone 2 next: true external blast-radius boundaries.
    for rule, pats in z2_rules:
        for pat in pats:
            if any(pat.search(h) for h in cmd_haystacks):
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

    if fmt == "gemini":
        d = "allow" if decision == "ALLOW" else ("deny" if decision == "BLOCK" else "ask")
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
            "user_message": "NDAI Airlock: " + annotated,
            "agent_message": annotated,
        }
        return json.dumps(out), (2 if fatal else 0)

    raise ValueError(f"Unsupported format: {fmt}")


def main(argv=None):
    parser = argparse.ArgumentParser(description="NDAI Airlock 3-Zone Gate")
    parser.add_argument("--cmd", default="", help="Shell command to evaluate")
    parser.add_argument("--path", default="", help="File path to evaluate")
    parser.add_argument("--tool", default="", help="Tool or MCP action name")
    parser.add_argument("--content", default="", help="File or payload content")
    parser.add_argument("--agent", default=os.environ.get("AIRLOCK_AGENT", "cli"))
    parser.add_argument("--policy", default=None)
    parser.add_argument("--ledger", default=None)
    parser.add_argument("--no-ledger", action="store_true")
    parser.add_argument("--stdin-json", action="store_true")
    parser.add_argument(
        "--format",
        choices=("cli", "antigravity", "gemini", "claude", "codex", "cursor"),
        default=os.environ.get("AIRLOCK_FORMAT", "cli"),
        help="Output protocol format",
    )
    args = parser.parse_args(argv)

    cmd, path, tool, content = args.cmd, args.path, args.tool, args.content
    extra_cmds, extra_paths, extra_contents = [], [], []
    event = ""
    payload_cwd = None

    if args.stdin_json:
        try:
            raw_stdin = sys.stdin.read()
            payload = json.loads(raw_stdin)
            if not isinstance(payload, dict):
                raise ValueError("stdin JSON must be an object")
            p_tool, event, extra_cmds, extra_paths, extra_contents = _extract_payload(payload)
            tool = tool or p_tool
            if isinstance(payload.get("cwd"), str) and payload["cwd"]:
                payload_cwd = payload["cwd"]
            tp = str(payload.get("transcriptPath") or payload.get("artifactDirectoryPath") or "")
            if args.agent == "antigravity" and "antigravity-cli" in tp:
                args.agent = "agy-cli"
        except Exception as exc:
            res = {
                "zone": "ZONE_1",
                "decision": "BLOCK",
                "rule_id": "z1-malformed-stdin",
                "reason": f"Fail-closed: {exc}",
                "latency_ms": 0.0,
            }
            out, rc = format_output(args.format, res, event=event, fatal=True)
            sys.stderr.write(f"[NDAI Airlock][{res['rule_id']}] {res['reason']}\n")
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
        cwd=payload_cwd,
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
    if fatal:
        sys.stderr.write(f"[NDAI Airlock][{res.get('rule_id', 'fatal')}] {res.get('reason', '')}\n")
    print(out)
    return rc


if __name__ == "__main__":
    sys.exit(main())
