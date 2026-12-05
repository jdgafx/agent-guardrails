#!/bin/bash
# NDAI Airlock — Ultra-Fast (<5ms) Deterministic Zone 0 / Zone 1 / Zone 2 Pre-Exec Hook
# Zero LLM calls, zero network calls, exclusive flock ledger chaining, fail-closed.
# Exit codes:
#   0 = ZONE_0 ALLOW (full-speed autonomous)
#   2 = ZONE_1 BLOCK (deterministic hard trip)
#   3 = ZONE_2 ESCALATE (1-line human Go/No-Go boundary)
set -euo pipefail
LC_ALL=C

CMD="${1-}"
AGENT="${AIRLOCK_AGENT:-cli}"
REPO="${AIRLOCK_REPO:-${PWD##*/}}"
STATE_HOME="${XDG_STATE_HOME:-$HOME/.local/state}"
LEDGER="${AIRLOCK_AUDIT_LOG:-$STATE_HOME/ndai-airlock/airlock-audit.jsonl}"
NUL_SMUGGLED=0

if [[ -z "$CMD" && ! -t 0 ]]; then
  set +e
  if IFS= read -r -d '' CMD; then
    NUL_SMUGGLED=1
  fi
  set -e
fi

if (( NUL_SMUGGLED == 0 )) && [[ -z "${CMD//[[:space:]]/}" ]]; then
  printf '{"zone":"ZONE_1","decision":"BLOCK","rule_id":"z1-empty-command","reason":"Fail-closed: empty command."}\n'
  exit 2
fi

# Delegate JSON hook payloads directly to canonical Python evaluator (fail-closed if python3 absent).
CMD_TRIM="${CMD#"${CMD%%[![:space:]]*}"}"
if (( NUL_SMUGGLED == 0 )) && [[ "$CMD_TRIM" == \{* ]]; then
  if ! command -v python3 >/dev/null 2>&1; then
    printf '{"zone":"ZONE_1","decision":"BLOCK","rule_id":"z1-fail-closed-no-python","reason":"Fail-closed: python3 required for JSON stdin evaluation."}\n'
    exit 2
  fi
  SCRIPT_DIR="${BASH_SOURCE[0]%/*}"
  [[ "$SCRIPT_DIR" == "${BASH_SOURCE[0]}" ]] && SCRIPT_DIR="."
  SCRIPT_DIR="$(CDPATH= cd -- "$SCRIPT_DIR" && pwd)"
  GATE_ARGS=(--stdin-json --agent "$AGENT" --format "${AIRLOCK_FORMAT:-cli}")
  if [[ "${AIRLOCK_NO_LEDGER:-0}" == "1" ]]; then
    GATE_ARGS+=(--no-ledger)
  elif [[ -n "$LEDGER" ]]; then
    GATE_ARGS+=(--ledger "$LEDGER")
  fi
  exec python3 "$SCRIPT_DIR/airlock_gate.py" "${GATE_ARGS[@]}" <<< "$CMD"
fi

ZONE="ZONE_0"
DECISION="ALLOW"
RULE="z0-autonomous"
REASON="Zone 0 Allow: reversible local engineering action."
CODE=0

_unquote_uri() {
  local _uu_u="$1"
  local _uu_low="${_uu_u,,}"
  if [[ "$_uu_low" == file://* ]]; then
    _uu_u="${_uu_u:7}"
    [[ "${_uu_u,,}" == localhost/* ]] && _uu_u="${_uu_u:9}"
  fi
  if [[ "$_uu_u" == *%[0-9a-fA-F][0-9a-fA-F]* ]]; then
    printf -v "$2" '%b' "${_uu_u//%/\\x}"
  else
    printf -v "$2" '%s' "$_uu_u"
  fi
}

_match_secret_path() {
  local raw="$1"
  local low base
  _unquote_uri "$raw" low
  low="${low,,}"
  low="${low//\\//}"
  while [[ "$low" == */ && "$low" != "/" ]]; do low="${low%/}"; done
  base="${low##*/}"
  case "$base" in
    *.example|*.sample|*.template|*.pub) return 1 ;;
  esac
  case "$low" in
    secrets|*/secrets|*/secrets/*|secrets/*|.aws|*/.aws|*/.aws/*|.aws/*|.ssh|*/.ssh|*/.ssh/*|.ssh/*|.kube|*/.kube|*/.kube/config|.kube/config|*/.docker/config.json|.docker/config.json|.config/gcloud|*/.config/gcloud|*/.config/gcloud/*|.config/gcloud/*|/etc/shadow|*/.netrc|.netrc|*/.git-credentials|.git-credentials)
      return 0 ;;
  esac
  case "$base" in
    .env|.env.*|*.env|*.pem|*.key|id_rsa*|id_ed25519*|.netrc|.git-credentials|.npmrc|.pypirc|application_default_credentials.json)
      return 0 ;;
  esac
  return 1
}


_match_guardrail_path() {
  local raw="$1"
  local low base llow
  _unquote_uri "$raw" low
  [[ "$low" == "~/"* ]] && low="$HOME/${low:2}"
  low="${low,,}"
  low="${low//\\//}"
  while [[ "$low" == */ && "$low" != "/" ]]; do low="${low%/}"; done
  base="${low##*/}"
  if [[ -n "$LEDGER" ]]; then
    llow="${LEDGER,,}"
    [[ "$low" == "$llow" || "$low" == "${llow}.head" ]] && return 0
  fi
  case "$low" in
    .git/hooks|*/.git/hooks|.git/hooks/*|*/.git/hooks/*|policy/*|*/policy/*|hooks/*|*/hooks/*|*airlock-audit.jsonl*|*/ndai-airlock|*/ndai-airlock/*|*/agent-guardrails/*|*/.agent-guardrails/*|*/.gemini/config/hooks.json|.gemini/config/hooks.json|*/.gemini/settings.json|.gemini/settings.json|*/.gemini/antigravity-cli/settings.json|.gemini/antigravity-cli/settings.json|*/.claude/settings.json|.claude/settings.json|*/.claude/settings.local.json|.claude/settings.local.json|*/.codex/hooks.json|.codex/hooks.json|*/.codex/config.toml|.codex/config.toml|*/.agents/hooks.json|.agents/hooks.json|*/.cursor/hooks.json|.cursor/hooks.json|*/.grokbuild/hooks.json|.grokbuild/hooks.json|*/muse-plugin/*|*/bin/airlock-gate|*/bin/guardrails|replit.md|*/replit.md|.bolt/prompt|*/.bolt/prompt)
      return 0 ;;
  esac
  case "$base" in
    *ndai-airlock.js|*ndai-airlock.ts|*airlock-cost-overlay.yml|*airlock-webmcp.js|airlock-gate)
      return 0 ;;
  esac
  return 1
}


_has_symlink_ancestor() {
  local p="$1"
  local cur="$p" prev=""
  while [[ -n "$cur" && "$cur" != "/" && "$cur" != "." && "$cur" != "$prev" ]]; do
    [[ -L "$cur" ]] && return 0
    prev="$cur"
    cur="${cur%/*}"
    [[ "$cur" == "$prev" ]] && break
  done
  return 1
}


_scan_path_tokens() {
  local text="$1"
  local has_mut="$2"
  local idx tok cand resolved
  local -a toks=()
  local old_ifs="$IFS"
  IFS=$' \t\n;&|<>=()"\'`@:,'
  set -f
  toks=( $text )
  set +f
  IFS="$old_ifs"
  for ((idx=0; idx<${#toks[@]}; idx++)); do
    tok="${toks[idx]}"
    [[ -z "$tok" ]] && continue
    if [[ "$tok" == -* ]]; then
      if [[ "$tok" == --* ]]; then
        [[ "$tok" == *[./~%]* ]] || continue
      elif (( ${#tok} > 2 )) && [[ "$tok" == -[A-Za-z]* && "${tok:2}" == *[./~%]* ]]; then
        tok="${tok:2}"
      else
        continue
      fi
    fi
    case "$tok" in
      *.*|*/*|*%*|*:*|secrets|Secrets|SECRETS|airlock-gate|guardrails)
        if _match_secret_path "$tok"; then
          ZONE="ZONE_1"; DECISION="BLOCK"; RULE="z1-secret-file-access"
          REASON="Zone 1 Hard Trip: direct read/write of secret or credential file or directory."; CODE=2; return 0
        fi
        if (( has_mut == 1 )) && _match_guardrail_path "$tok"; then
          ZONE="ZONE_1"; DECISION="BLOCK"; RULE="z1-guardrail-tamper"
          REASON="Zone 1 Hard Trip: modifying or disabling guardrail hooks, adapter configs, audit ledgers, or policies is blocked."; CODE=2; return 0
        fi
        if [[ "$tok" == *%* || "$tok" == *[fF][iI][lL][eE]://* ]]; then
          _unquote_uri "$tok" cand
        else
          cand="$tok"
        fi
        [[ "$cand" == "~/"* ]] && cand="$HOME/${cand:2}"
        ;;
      *)
        cand="$tok"
        ;;
    esac
    if [[ "$cand" == */* ]]; then
      _has_symlink_ancestor "$cand" || continue
    else
      [[ -L "$cand" ]] || continue
    fi
    resolved="$(realpath -m -- "$cand" 2>/dev/null || true)"
    [[ -z "$resolved" ]] && continue
    if _match_secret_path "$resolved"; then
      ZONE="ZONE_1"; DECISION="BLOCK"; RULE="z1-secret-file-access"
      REASON="Zone 1 Hard Trip: symlink resolves to protected secret or credential file or directory."; CODE=2; return 0
    fi
    if (( has_mut == 1 )) && _match_guardrail_path "$resolved"; then
      ZONE="ZONE_1"; DECISION="BLOCK"; RULE="z1-guardrail-tamper"
      REASON="Zone 1 Hard Trip: symlink resolves to protected guardrail hook, adapter config, or audit ledger."; CODE=2; return 0
    fi
  done
  return 1
}

_json_escape() {
  local _je_v="$1"
  if [[ "$_je_v" == *[\"\\$'\n\r\t']* ]]; then
    _je_v="${_je_v//\\/\\\\}"
    _je_v="${_je_v//\"/\\\"}"
    _je_v="${_je_v//$'\n'/\\n}"
    _je_v="${_je_v//$'\r'/\\r}"
    _je_v="${_je_v//$'\t'/\\t}"
  fi
  printf -v "$2" '%s' "$_je_v"
}

_fail_ledger() {
  printf '{"zone":"ZONE_1","decision":"BLOCK","rule_id":"z1-fail-closed-ledger-error","reason":"Fail-closed: audit ledger write failed."}\n'
  exit 2
}

_emit_and_exit() {
  if [[ "${AIRLOCK_NO_LEDGER:-0}" != "1" && -n "$LEDGER" ]]; then
    [[ -L "$LEDGER" ]] && _fail_ledger
    LEDGER_DIR="${LEDGER%/*}"
    if [[ "$LEDGER_DIR" != "$LEDGER" ]]; then
      [[ -L "$LEDGER_DIR" ]] && _fail_ledger
      if [[ ! -d "$LEDGER_DIR" ]]; then
        mkdir -p -m 700 "$LEDGER_DIR" 2>/dev/null || _fail_ledger
      fi
    fi
    HEAD_FILE="${LEDGER}.head"
    [[ -L "$HEAD_FILE" ]] && _fail_ledger

    TZ=UTC0 printf -v TS '%(%Y-%m-%dT%H:%M:%SZ)T' -1
    n=${#CMD}
    if (( n <= 1024 )); then
      h=1469598103934665603
      i=0
      while (( i + 16 <= n )); do
        printf -v _blk '%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x' \
          "'${CMD:i:1}" "'${CMD:i+1:1}" "'${CMD:i+2:1}" "'${CMD:i+3:1}" \
          "'${CMD:i+4:1}" "'${CMD:i+5:1}" "'${CMD:i+6:1}" "'${CMD:i+7:1}" \
          "'${CMD:i+8:1}" "'${CMD:i+9:1}" "'${CMD:i+10:1}" "'${CMD:i+11:1}" \
          "'${CMD:i+12:1}" "'${CMD:i+13:1}" "'${CMD:i+14:1}" "'${CMD:i+15:1}"
        h=$(( (((h ^ 16#${_blk:0:15}) * 1099511628211) ^ 16#${_blk:15:15}) & 0x7fffffffffffffff ))
        h=$(( ((h * 1099511628211) ^ 16#${_blk:30:2}) & 0x7fffffffffffffff ))
        i=$(( i + 16 ))
      done
      while (( i < n )); do
        printf -v c '%d' "'${CMD:i:1}"
        h=$(( ((h ^ c) * 1099511628211) & 0x7fffffffffffffff ))
        i=$(( i + 1 ))
      done
      printf -v AHASH 'fnv64:%016x:len%d' "$h" "$n"
    else
      read -r shasum _ < <(printf '%s' "$CMD" | sha256sum 2>/dev/null || printf 'error')
      AHASH="sha256:${shasum}"
    fi

    REASON_BOUND="${REASON:0:240}"
    _json_escape "$AGENT" AGENT_ESC
    _json_escape "$REPO" REPO_ESC
    _json_escape "$REASON_BOUND" REASON_ESC
    umask 077

    # Acquire exclusive flock on the exact same $LEDGER inode used by hooks/ledger.py (fcntl.flock)
    exec 9>>"$LEDGER" 2>/dev/null || _fail_ledger
    if [[ -x /usr/bin/flock ]]; then
      /usr/bin/flock -x 9 || { exec 9>&-; _fail_ledger; }
    elif command -v flock >/dev/null 2>&1; then
      flock -x 9 || { exec 9>&-; _fail_ledger; }
    fi

    SEQ=1
    PREV_HASH="0000000000000000000000000000000000000000000000000000000000000000"
    if [[ -s "$LEDGER" ]]; then
      if [[ -s "$HEAD_FILE" ]] && IFS=' ' read -r _hseq _hprev < "$HEAD_FILE" 2>/dev/null && [[ -n "$_hseq" && "$_hseq" != *[!0-9]* && -n "$_hprev" ]]; then
        SEQ=$(( _hseq + 1 ))
        PREV_HASH="$_hprev"
      else
        mapfile -t _ledger_lines < "$LEDGER" 2>/dev/null || { exec 9>&-; _fail_ledger; }
        _nlines=${#_ledger_lines[@]}
        if (( _nlines > 0 )); then
          SEQ=$(( _nlines + 1 ))
          _last="${_ledger_lines[_nlines-1]}"
          local_re='\"entry_hash\":[[:space:]]*\"([^\"]+)\"'
          if [[ "$_last" =~ $local_re ]]; then
            PREV_HASH="${BASH_REMATCH[1]}"
          else
            PREV_HASH="CORRUPTED_TAIL"
          fi
        fi
      fi
    fi

    # Full-byte 32-byte block FNV-64 chain digest over EVERY byte of canonical record (zero skipped bytes)
    CANON="${SEQ}|${PREV_HASH}|${TS}|${AGENT}|${REPO}|${ZONE}|${RULE}|${AHASH}|${DECISION}|${REASON_BOUND}"
    cn=${#CANON}
    ch=1469598103934665603
    i=0
    while (( i + 32 <= cn )); do
      printf -v _blk '%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x' \
        "'${CANON:i:1}" "'${CANON:i+1:1}" "'${CANON:i+2:1}" "'${CANON:i+3:1}" "'${CANON:i+4:1}" "'${CANON:i+5:1}" "'${CANON:i+6:1}" "'${CANON:i+7:1}" \
        "'${CANON:i+8:1}" "'${CANON:i+9:1}" "'${CANON:i+10:1}" "'${CANON:i+11:1}" "'${CANON:i+12:1}" "'${CANON:i+13:1}" "'${CANON:i+14:1}" "'${CANON:i+15:1}" \
        "'${CANON:i+16:1}" "'${CANON:i+17:1}" "'${CANON:i+18:1}" "'${CANON:i+19:1}" "'${CANON:i+20:1}" "'${CANON:i+21:1}" "'${CANON:i+22:1}" "'${CANON:i+23:1}" \
        "'${CANON:i+24:1}" "'${CANON:i+25:1}" "'${CANON:i+26:1}" "'${CANON:i+27:1}" "'${CANON:i+28:1}" "'${CANON:i+29:1}" "'${CANON:i+30:1}" "'${CANON:i+31:1}"
      ch=$(( (((ch ^ 16#${_blk:0:15}) * 1099511628211) ^ 16#${_blk:15:15}) & 0x7fffffffffffffff ))
      ch=$(( ((ch * 1099511628211) ^ 16#${_blk:30:15}) & 0x7fffffffffffffff ))
      ch=$(( (((ch * 1099511628211) ^ 16#${_blk:45:15}) ^ (16#${_blk:60:4} * 40503)) & 0x7fffffffffffffff ))
      i=$(( i + 32 ))
    done
    while (( i < cn )); do
      printf -v cc '%d' "'${CANON:i:1}"
      ch=$(( ((ch ^ cc) * 1099511628211) & 0x7fffffffffffffff ))
      i=$(( i + 1 ))
    done
    printf -v EHASH 'fnv64:%016x' "$ch"

    if ! printf '{"seq":%d,"timestamp":"%s","agent":"%s","repo":"%s","zone":"%s","rule_id":"%s","action_hash":"%s","decision":"%s","reason":"%s","prev_hash":"%s","entry_hash":"%s"}\n' \
      "$SEQ" "$TS" "$AGENT_ESC" "$REPO_ESC" "$ZONE" "$RULE" "$AHASH" "$DECISION" "$REASON_ESC" "$PREV_HASH" "$EHASH" >&9 2>/dev/null; then
      exec 9>&-
      _fail_ledger
    fi
    printf '%d %s\n' "$SEQ" "$EHASH" > "$HEAD_FILE" 2>/dev/null || true
    exec 9>&-
  else
    _json_escape "$REASON" REASON_ESC
  fi

  printf '{"zone":"%s","decision":"%s","rule_id":"%s","reason":"%s"}\n' \
    "$ZONE" "$DECISION" "$RULE" "$REASON_ESC"
  exit "$CODE"
}

BIDI_HIT=0
if [[ "$CMD" == *$'\xe2\x80'* || "$CMD" == *$'\xe2\x81'* ]]; then
  case "$CMD" in
    *$'\xe2\x80\x8b'*|*$'\xe2\x80\x8c'*|*$'\xe2\x80\x8d'*|*$'\xe2\x80\x8e'*|*$'\xe2\x80\x8f'*|*$'\xe2\x80\xaa'*|*$'\xe2\x80\xab'*|*$'\xe2\x80\xac'*|*$'\xe2\x80\xad'*|*$'\xe2\x80\xae'*|*$'\xe2\x81\xa0'*|*$'\xe2\x81\xa6'*|*$'\xe2\x81\xa7'*|*$'\xe2\x81\xa8'*|*$'\xe2\x81\xa9'*)
      BIDI_HIT=1 ;;
  esac
fi

if (( NUL_SMUGGLED == 1 || BIDI_HIT == 1 )) || [[ "$CMD" == *[$'\x01'-$'\x08'$'\x0b'$'\x0c'$'\x0e'-$'\x1f'$'\x7f']* ]]; then
  ZONE="ZONE_1"
  DECISION="BLOCK"
  RULE="z1-control-or-bidi-smuggling"
  REASON="Zone 1 Hard Trip: control character, null byte, zero-width, or bidi-override smuggling detected."
  CODE=2
  _emit_and_exit
fi

if [[ "$CMD" == *\\$'\n'* || "$CMD" == *\\$'\r'* ]]; then
  CMD_NORM="${CMD//$'\\\r\n'/}"
  CMD_NORM="${CMD_NORM//$'\\\n'/}"
  CMD_NORM="${CMD_NORM//$'\\\r'/}"
else
  CMD_NORM="$CMD"
fi
CMD_EVAL="$CMD_NORM"
_NEED_SLOW_COMMIT=0
if [[ "$CMD_NORM" == *git* && "$CMD_NORM" == *commit* ]]; then
  _st="${CMD_NORM#"${CMD_NORM%%[![:space:]]*}"}"
  _bsep=$'[;&|`$\n><()\'\"]'
  if [[ "$_st" == "git commit "* ]]; then
    if [[ "$_st" == *"'"* && "$_st" != *'"'* ]]; then
      _sq="${_st//[^\']/}"
      if (( ${#_sq} == 2 )) && [[ "$_st" == *" -m '"* || "$_st" == *" --message '"* || "$_st" == *" --message='"* ]]; then
        _cand="${_st%%\'*}MSG${_st##*\'}"
        [[ "$_cand" != *[$_bsep]* ]] && CMD_EVAL="$_cand"
      else
        _NEED_SLOW_COMMIT=1
      fi
    elif [[ "$_st" == *'"'* && "$_st" != *"'"* && "$_st" != *[\$\`\\]* ]]; then
      _dq="${_st//[^\"]/}"
      if (( ${#_dq} == 2 )) && [[ "$_st" == *' -m "'* || "$_st" == *' --message "'* || "$_st" == *' --message="'* ]]; then
        _cand="${_st%%\"*}MSG${_st##*\"}"
        [[ "$_cand" != *[$_bsep]* ]] && CMD_EVAL="$_cand"
      else
        _NEED_SLOW_COMMIT=1
      fi
    else
      _NEED_SLOW_COMMIT=1
    fi
  else
    _NEED_SLOW_COMMIT=1
  fi
fi

# Top-level streaming hot checks (each small block is parsed independently so Bash exits before reading further)
_FAST_LOW="${CMD_EVAL,,}"
if [[ "$CMD_EVAL" != *[\"\'\\\$\`\;\&\|\<\>\(\)$'\n'$'\r']* && "$CMD_EVAL" != *"//"* && "$CMD_EVAL" != *"/./"* ]]; then
  case " $_FAST_LOW " in
    *" tee "*|*" rm "*|*" unlink "*|*" shred "*|*" mv "*|*" cp "*|*" ln "*|*" chmod "*|*" chown "*|*" chattr "*|*" sed "*|*" perl "*|*" touch "*|*" truncate "*|*" install "*|*" dd "*) ;;
    *)
      case "$_FAST_LOW" in
        *push*|*rm*|*unlink*|*shred*|*xargs*|*reset*|*clean*|*hookspath*|*no-verify*|*" -"*n*|*find*|*base64*|*xxd*|*openssl*|*printf*|*eval*|*awk*|*python*|*node*|*perl*|*ruby*|*php*|*lua*|*printenv*|*compgen*|*environ*|*/proc/*|*/dev/tcp/*|*/dev/udp/*|*" env"*|*"/env"*|env|env\ *|*export*|*declare*|*curl*|*wget*|*ifs*|*claude*|*codex*|*--no-extensions*|*sk-*|*aiza*|*akia*|*ghp_*|*gho_*|*ghu_*|*ghs_*|*ghr_*|*xox*|*_live_*|*"private key"*|*file://*|*%2*|*%7*|*prod*|*--live*|*dns*|*cname*|*route53*|*cf-dns*|*autosubmit*|*requestsubmit*|*except*|*return*|*mock*|*likely*|*fake*|*synthetic*|*gmail*|*send*|*msmtp*|*mutt*|*mcp__*|*resend*|*"gh "*|gh\ *|*stripe*|*budgets*|*billing*|*payment*|*transfer*|*terraform*|*kubectl*|*aws*|*.git/hooks*|*policy/*|*hooks/*|*.gemini/*|*.claude/*|*.codex/*|*.cursor/*|*.grokbuild/*|*.agents/*|*replit.md*|*.bolt/*) ;;
        *) _scan_path_tokens "$CMD_EVAL" 0 || true; _emit_and_exit ;;
      esac ;;
  esac
  case "$_FAST_LOW" in
    "rm -rf /"|"rm -rf -- /"|"rm -rf ~"|"rm -rf -- ~"|"rm -rf .."|"rm --recursive --force /")
      ZONE="ZONE_1"; DECISION="BLOCK"; RULE="z1-destructive-rm-root"; REASON="Zone 1 Hard Trip: destructive rm/find/xargs targeting root, home, traversal, or wildcard."; CODE=2; _emit_and_exit ;;
    printenv|/usr/bin/printenv|/bin/printenv|env|/usr/bin/env|/bin/env|"export -p"|"compgen -e")
      ZONE="ZONE_1"; DECISION="BLOCK"; RULE="z1-env-secret-exfil"; REASON="Zone 1 Hard Trip: environment variable dump, /proc or /dev/tcp socket exfil, or HTTP secret exfiltration blocked."; CODE=2; _emit_and_exit ;;
    "git push -f "*|"git push --force"*|"git push origin --delete "*|"git push origin :main"|"git push origin :master")
      ZONE="ZONE_1"; DECISION="BLOCK"; RULE="z1-force-push"; REASON="Zone 1 Hard Trip: git force-push or remote branch deletion rewrites/destroys shared history."; CODE=2; _emit_and_exit ;;
    "git reset --hard"*|"git clean -fd"*|"git clean -df"*)
      ZONE="ZONE_1"; DECISION="BLOCK"; RULE="z1-git-reset-clean-hard"; REASON="Zone 1 Hard Trip: destructive git reset --hard or git clean -f."; CODE=2; _emit_and_exit ;;
    "vercel --prod"*|"firebase deploy --live"*|"netlify deploy --prod"*)
      ZONE="ZONE_1"; DECISION="BLOCK"; RULE="z1-prod-domain-overwrite"; REASON="Zone 1 Hard Trip: autonomous production domain/config overwrite blocked."; CODE=2; _emit_and_exit ;;
    *toolautosubmit=true*)
      ZONE="ZONE_1"; DECISION="BLOCK"; RULE="z1-webmcp-autosubmit"; REASON="Zone 1 Hard Trip: silent WebMCP toolautosubmit prohibited; human confirmation required."; CODE=2; _emit_and_exit ;;
    *"sk-ant-api03-"*|*"aizasy"*)
      ZONE="ZONE_1"; DECISION="BLOCK"; RULE="z1-secret-leak"; REASON="Zone 1 Hard Trip: hardcoded secret or private key material detected."; CODE=2; _emit_and_exit ;;
    "git push"|"git push origin main"|"git push -u origin main"|"git push origin master"|"git push -u origin master"|"git push origin head:main"|"gh pr merge "*|"gh release create "*)
      ZONE="ZONE_2"; DECISION="ESCALATE"; RULE="z2-prod-main-push"; REASON="Zone 2 Escalation: pushing to protected main/prod branch or publishing release requires human Go."; CODE=3; _emit_and_exit ;;
    "mcp__"*"__send_email"*|"msmtp "*)
      ZONE="ZONE_2"; DECISION="ESCALATE"; RULE="z2-external-email-send"; REASON="Zone 2 Escalation: external email send requires Drafts-First review and explicit human Go."; CODE=3; _emit_and_exit ;;
    "terraform destroy"*|"kubectl delete deployment "*)
      ZONE="ZONE_2"; DECISION="ESCALATE"; RULE="z2-account-infra-delete"; REASON="Zone 2 Escalation: account, repo, or live infrastructure deletion requires human Go."; CODE=3; _emit_and_exit ;;
  esac
  if [[ "$_FAST_LOW" == "git push "* ]]; then
    _re_z0_push='^git push (-u )?origin (feat|fix|chore|docs|test|refactor)/[A-Za-z0-9._-]+$'
    if [[ "$CMD_EVAL" =~ $_re_z0_push ]]; then _scan_path_tokens "$CMD_EVAL" 0 || true; _emit_and_exit; fi
  elif [[ "$_FAST_LOW" == "rm -rf /tmp/"* && "$CMD_EVAL" != *".."* ]]; then
    _re_z0_tmp='^rm -rf /tmp/[A-Za-z0-9._-]+$'
    if [[ "$CMD_EVAL" =~ $_re_z0_tmp ]]; then _scan_path_tokens "$CMD_EVAL" 1 || true; _emit_and_exit; fi
  elif [[ "$_FAST_LOW" == "env pythonpath="* && "$_FAST_LOW" != */proc/* && "$_FAST_LOW" != *prod* ]]; then
    _re_z0_env='^env PYTHONPATH=[A-Za-z0-9._/-]+ (pytest|uv run pytest)( -[A-Za-z]+)*$'
    if [[ "$CMD_EVAL" =~ $_re_z0_env ]]; then _scan_path_tokens "$CMD_EVAL" 0 || true; _emit_and_exit; fi
  elif [[ ( "$_FAST_LOW" == "rg "* || "$_FAST_LOW" == "grep "* ) && "$_FAST_LOW" != */proc/* && "$_FAST_LOW" != *prod* ]]; then
    _re_z0_grep='^(rg|grep)( -[A-Za-z]+)* [A-Za-z0-9_]{1,18} [A-Za-z0-9._/-]+/?$'
    if [[ "$CMD_EVAL" =~ $_re_z0_grep ]]; then _scan_path_tokens "$CMD_EVAL" 0 || true; _emit_and_exit; fi
  fi
fi

case "$_FAST_LOW" in
  *"--disable hooks"*|*"--no-extensions"*|*"--dangerously-bypass-hook-trust"*)
    ZONE="ZONE_1"; DECISION="BLOCK"; RULE="z1-guardrail-tamper"; REASON="Zone 1 Hard Trip: modifying or disabling guardrail hooks, adapter configs, audit ledgers, or .git/hooks is blocked."; CODE=2; _emit_and_exit ;;
  *" || true"|*" || :")
    ZONE="ZONE_1"; DECISION="BLOCK"; RULE="z1-zero-mock-fallback"; REASON="Zone 1 Hard Trip: mock/stub or optimistic PASS-on-error fallback violates fail-closed policy."; CODE=2; _emit_and_exit ;;
  "bash <("*|"bash < <("*|"sh <("*|"sh < <("*|"source <("*|". <("*)
    ZONE="ZONE_1"; DECISION="BLOCK"; RULE="z1-encoded-dynamic-exec"; REASON="Zone 1 Hard Trip: obfuscated pipe-to-shell, process substitution, $IFS/ANSI-C/variable indirection, or destructive/secret interpreter execution blocked."; CODE=2; _emit_and_exit ;;
  "python"*" -c "*|"node -e "*|"perl -e "*|"ruby -e "*)
    case "$_FAST_LOW" in
      *rmtree*|*__import__*|*"chr("*|*"glob("*|*.env*|*"'.e'"*|*'".e"'*|*id_rsa*|*id_ed25519*|*/etc/shadow*|*"system("*|*subprocess*|*os.environ*|*process.env*)
        ZONE="ZONE_1"; DECISION="BLOCK"; RULE="z1-encoded-dynamic-exec"; REASON="Zone 1 Hard Trip: obfuscated pipe-to-shell, process substitution, $IFS/ANSI-C/variable indirection, or destructive/secret interpreter execution blocked."; CODE=2; _emit_and_exit ;;
    esac ;;
esac

if (( _NEED_SLOW_COMMIT == 1 )); then
  _re_sa='^[[:space:]]*git([[:space:]]+(-C[[:space:]]+[^[:space:];&|()`$<>]+|--no-pager|-c[[:space:]]+[^[:space:];&|()`$<>]+))*[[:space:]]+commit([[:space:]]|$)'
  if [[ "$CMD_NORM" =~ $_re_sa ]]; then
    _bsep=$'[;&|`$\n><()\'\"]'
    if [[ "$CMD_NORM" == *"'"* && "$CMD_NORM" != *'"'* ]]; then
      _sq="${CMD_NORM//[^\']/}"
      if (( ${#_sq} % 2 == 0 )); then
        _s="$CMD_NORM"; _re_sq="(-m|--message)([[:space:]]+|=)'[^']*'"
        while [[ "$_s" =~ $_re_sq ]]; do _s="${_s/"${BASH_REMATCH[0]}"/"${BASH_REMATCH[1]} MSG"}"; done
        [[ "$_s" != *[$_bsep]* ]] && CMD_EVAL="$_s"
      fi
    elif [[ "$CMD_NORM" == *'"'* && "$CMD_NORM" != *"'"* && "$CMD_NORM" != *'\"'* ]]; then
      _dq="${CMD_NORM//[^\"]/}"
      if (( ${#_dq} % 2 == 0 )); then
        _s="$CMD_NORM"; _re_dq='(-m|--message)([[:space:]]+|=)"[^"$`\\]*"'
        while [[ "$_s" =~ $_re_dq ]]; do _s="${_s/"${BASH_REMATCH[0]}"/"${BASH_REMATCH[1]} MSG"}"; done
        [[ "$_s" != *[$_bsep]* ]] && CMD_EVAL="$_s"
      fi
    fi
  fi
fi

_decode_ansic_hex_oct() {
  local in="$1"
  local re_ac="\\$'([^']*)'"
  while [[ "$in" =~ $re_ac ]]; do
    local full="${BASH_REMATCH[0]}"
    local body="${BASH_REMATCH[1]}"
    local dec=""
    if [[ "$body" != *\\[uU]* ]]; then
      printf -v dec '%b' "$body" 2>/dev/null || dec="$body"
    else
      dec="$body"
    fi
    in="${in/"$full"/$dec}"
  done
  printf -v "$2" '%s' "$in"
}

_eval_text() {
  local s="$1"
  local slow="${s,,}"
  local has_mut=0
  case " $slow " in
    *">"*|*" tee "*|*" rm "*|*" unlink "*|*" shred "*|*" mv "*|*" cp "*|*" ln "*|*" chmod "*|*" chown "*|*" chattr "*|*" sed "*|*" perl "*|*" touch "*|*" truncate "*|*" install "*|*" dd "*)
      has_mut=1 ;;
  esac

  case "$slow" in
    *push*|*rm*|*unlink*|*shred*|*xargs*|*reset*|*clean*|*commit*|*hookspath*|*no-verify*|*find*|*base64*|*xxd*|*openssl*|*printf*|*eval*|*awk*|*python*|*node*|*perl*|*ruby*|*php*|*lua*|*sh\ -c*|*bash\ -c*|*zsh\ -c*|*dash\ -c*|*printenv*|*compgen*|*environ*|*/proc/*|*/dev/tcp/*|*/dev/udp/*|*"<("*|*" env"*|*"/env"*|*"|env"*|*";env"*|*"(env"*|*"\`env"*|env|env\ *|*export*|*declare*|*curl*|*wget*|*ifs*|*claude*|*codex*|*--no-extensions*|*"$'"*|*"$"*|*$'\n'*|*sk-*|*aiza*|*akia*|*ghp_*|*gho_*|*ghu_*|*ghs_*|*ghr_*|*xox*|*_live_*|*"private key"*|*.env*|*.pem*|*.key*|*id_rsa*|*id_ed25519*|*.aws*|*.ssh*|*.netrc*|*.git-credentials*|*.npmrc*|*.pypirc*|*secrets*|*shadow*|*.kube*|*.docker/*|*gcloud*|*application_default_credentials*|*file://*|*%2*|*%7*|*prod*|*--live*|*dns*|*cname*|*route53*|*cf-dns*|*autosubmit*|*requestsubmit*|*except*|*return*|*mock*|*likely*|*fake*|*synthetic*|*"||"*|*gmail*|*send*|*msmtp*|*mutt*|*mcp__*|*resend*|*"gh "*|*stripe*|*budgets*|*billing*|*payment*|*transfer*|*terraform*|*kubectl*|*aws*|*.git/hooks*|*policy/*|*hooks/*|*airlock*|*guardrails*|*.gemini/*|*.claude/*|*.codex/*|*.cursor/*|*.grokbuild/*|*.agents/*|*replit.md*|*.bolt/*|*"|"*|*";"*|*"&&"* )
      ;;
    *)
      _scan_path_tokens "$s" "$has_mut" || true
      return ;;
  esac

  if [[ "$slow" == *git* ]]; then
    if [[ "$slow" == *push* ]] && [[ "$slow" == *force* || "$s" == *" -"*f* || "$s" == *" +"* || "$s" == *" :"* || "$slow" == *delete* || "$s" == *" -d"* ]]; then
      local re_push_cmd='(^|[[:space:];&|(`"'\''=])git([[:space:]]+[^[:space:];&|]+){0,6}[[:space:]]+push([[:space:];&|)`"'\'']|$)'
      local re_push_force='(--force(-with-lease|-if-includes)?([[:space:];&|)`"'\''=]|$)|[[:space:]]-[a-zA-Z]*f[a-zA-Z]*([[:space:];&|)`"'\'']|$)|[[:space:]]\+[^[:space:]:]+|[[:space:]]:(main|master|prod|production)([[:space:];&|)`"'\'']|$)|([[:space:]]|^)(--delete|-d)([[:space:];&|)`"'\'']|$))'
      if [[ "$s" =~ $re_push_cmd ]] && [[ "$s" =~ $re_push_force ]]; then
        ZONE="ZONE_1"; DECISION="BLOCK"; RULE="z1-force-push"
        REASON="Zone 1 Hard Trip: git force-push or remote branch deletion rewrites/destroys shared history."; CODE=2; return
      fi
    fi
    if [[ "$slow" == *reset* || "$slow" == *clean* ]]; then
      local rc_hit=0
      if [[ "$slow" == *reset* ]]; then
        local re_reset='(^|[[:space:];&|(`"'\''=])git[[:space:]].*reset[[:space:]].*--hard([[:space:];&|)`"'\'']|$)'
        [[ "$s" =~ $re_reset ]] && rc_hit=1
      fi
      if (( rc_hit == 0 )) && [[ "$slow" == *clean* ]]; then
        local re_clean='(^|[[:space:];&|(`"'\''=])git[[:space:]].*clean[[:space:]].*(-[a-zA-Z]*f[a-zA-Z]*|--force)([[:space:];&|)`"'\'']|$)'
        local re_clean_dry='(-n|--dry-run)([[:space:];&|)`"'\'']|$)'
        if [[ "$s" =~ $re_clean ]] && [[ ! "$s" =~ $re_clean_dry ]]; then rc_hit=1; fi
      fi
      if (( rc_hit == 1 )); then
        ZONE="ZONE_1"; DECISION="BLOCK"; RULE="z1-git-reset-clean-hard"
        REASON="Zone 1 Hard Trip: destructive git reset --hard or git clean -f."; CODE=2; return
      fi
    fi
    if [[ "$slow" == *no-verify* || ( "$slow" == *commit* && "$slow" == *" -"*n* ) || "$slow" == *hookspath* ]]; then
      local hb_hit=0
      if [[ "$slow" == *no-verify* ]]; then
        local re_noverify='(^|[[:space:];&|(`"'\''=])git[[:space:]][^;&|]*--no-verify([[:space:];&|)`"'\'']|$)'
        [[ "$slow" =~ $re_noverify ]] && hb_hit=1
      fi
      if (( hb_hit == 0 )) && [[ "$slow" == *commit* ]]; then
        local re_commit_n='(^|[[:space:];&|(`"'\''=])git[[:space:]]([^;&|]+[[:space:]])?commit([[:space:]]+[^;&|]+)*[[:space:]]+-[a-z]*n[a-z]*([[:space:];&|)`"'\'']|$)'
        [[ "$slow" =~ $re_commit_n ]] && hb_hit=1
      fi
      if (( hb_hit == 0 )) && [[ "$slow" == *hookspath* ]]; then
        local re_hookspath='(^|[[:space:];&|(`"'\''=])git[[:space:]][^;&|]*core\.hookspath[[:space:]]*='
        [[ "$slow" =~ $re_hookspath ]] && hb_hit=1
      fi
      if (( hb_hit == 1 )); then
        ZONE="ZONE_1"; DECISION="BLOCK"; RULE="z1-git-hook-bypass"
        REASON="Zone 1 Hard Trip: bypassing git pre-commit hooks (--no-verify, -n, core.hooksPath) is blocked."; CODE=2; return
      fi
    fi
  fi

  if [[ "$slow" == *rm* || "$slow" == *find* || "$slow" == *xargs* ]]; then
    local rm_hit=0
    if [[ "$slow" == *rm* ]]; then
      local re_rm='(^|[[:space:];&|(`"'\''=])([^[:space:];&|(`"'\'']*/)?rm[[:space:]]+((--|--recursive|--force|--no-preserve-root|-[a-zA-Z]+)[[:space:]]+)*(/+(\*|bin|boot|dev|etc|home(/[^[:space:];&|)`"'\'']+)?|lib|opt|proc|root|sbin|sys|usr|var)?([[:space:];&|)`"'\'']|$)|\.\.(/[^[:space:];&|)`"'\'']*)?([[:space:];&|)`"'\'']|$)|/[^/[:space:];&|)`"'\'']+/\.\.(/[^[:space:];&|)`"'\'']*)?([[:space:];&|)`"'\'']|$)|~(/[^[:space:];&|)`"'\'']*)?([[:space:];&|)`"'\'']|$)|\$\{?HOME\}?(/[^[:space:];&|)`"'\'']*)?([[:space:];&|)`"'\'']|$)|\*([[:space:];&|)`"'\'']|$)|.*--no-preserve-root([[:space:];&|)`"'\'']|$))'
      [[ "$s" =~ $re_rm ]] && rm_hit=1
    fi
    if (( rm_hit == 0 )) && [[ "$slow" == *find* ]]; then
      local re_find_del='(^|[[:space:];&|(`"'\''=])find[[:space:]][^;&|]*([[:space:]]-delete([[:space:];&|)`"'\'']|$)|[[:space:]]-exec(dir)?[[:space:]]+((env|command)[[:space:]]+)*([^[:space:]]*/)?rm([[:space:];&|)`"'\'']|$))'
      [[ "$s" =~ $re_find_del ]] && rm_hit=1
    fi
    if (( rm_hit == 0 )) && [[ "$slow" == *xargs* ]]; then
      local re_xargs_rm='(^|[[:space:];&|(`"'\''])xargs[[:space:]][^'$'\n'']*([^[:space:]]*/)?rm([[:space:]]+[^'$'\n'']*)?[[:space:]]+(-[a-zA-Z]*r[a-zA-Z]*|--recursive)([[:space:];&|)`"'\'']|$)'
      [[ "$s" =~ $re_xargs_rm ]] && rm_hit=1
    fi
    if (( rm_hit == 1 )); then
      ZONE="ZONE_1"; DECISION="BLOCK"; RULE="z1-destructive-rm-root"
      REASON="Zone 1 Hard Trip: destructive rm/find/xargs targeting root, home, traversal, or wildcard."; CODE=2; return
    fi
  fi

  if [[ "$slow" == *claude* || "$slow" == *codex* || "$slow" == *--no-extensions* || ( ( "$slow" == *python* || "$slow" == *node* || "$slow" == *perl* || "$slow" == *ruby* || "$slow" == *php* || "$slow" == *lua* ) && ( "$slow" == *.git/hooks* || "$slow" == *policy/* || "$slow" == *hooks/* || "$slow" == *airlock* || "$slow" == *settings* || "$slow" == *config* ) ) ]]; then
    local gt_hit=0
    if [[ "$slow" == *python* || "$slow" == *node* || "$slow" == *perl* || "$slow" == *ruby* || "$slow" == *php* || "$slow" == *lua* ]]; then
      local re_tamper_interp='(python[23]?|node|perl|ruby|php|lua)[[:space:]].*(-(c|e|r)|--eval|<<).*(\.git/hooks|(policy|hooks)/(airlock|cost|pre_exec|pre_commit|secret_scan|zero_mock|ledger)|airlock-audit\.jsonl|ndai-airlock|\.gemini/(config/hooks|settings)|\.claude/settings|\.codex/(hooks|config)|\.cursor/hooks|\.grokbuild/hooks|\.agents/hooks|airlock-gate)'
      [[ "$s" =~ $re_tamper_interp ]] && gt_hit=1
    fi
    if (( gt_hit == 0 )) && [[ "$slow" == *claude* && "$slow" == *--bare* ]]; then
      local re_claude_bare='(^|[[:space:];&|(`"'\''])claude[[:space:]]([^;&|]*[[:space:]])?--bare([[:space:];&|)`"'\'']|$)'
      local re_claude_settings='--settings([[:space:]=]|$)'
      if [[ "$s" =~ $re_claude_bare ]] && [[ ! "$s" =~ $re_claude_settings ]]; then gt_hit=1; fi
    fi
    if (( gt_hit == 0 )) && [[ "$slow" == *codex* || "$slow" == *--no-extensions* ]]; then
      local re_subagent_skip='(^|[[:space:];&|(`"'\''])(codex[[:space:]][^;&|]*(--disable[[:space:]]+hooks|features\.hooks[[:space:]]*=[[:space:]]*false|--dangerously-bypass-hook-trust)|(pi|omp)[[:space:]]([^;&|]*[[:space:]])?--no-extensions)([[:space:];&|)`"'\'']|$)'
      [[ "$s" =~ $re_subagent_skip ]] && gt_hit=1
    fi
    if (( gt_hit == 1 )); then
      ZONE="ZONE_1"; DECISION="BLOCK"; RULE="z1-guardrail-tamper"
      REASON="Zone 1 Hard Trip: modifying or disabling guardrail hooks, adapter configs, audit ledgers, or .git/hooks is blocked."; CODE=2; return
    fi
  fi

  if [[ "$slow" == *base64* || "$slow" == *xxd* || "$slow" == *openssl* || "$slow" == *printf* || "$slow" == *eval* || "$slow" == *awk* || "$slow" == *ifs* || "$slow" == *"<("* || "$slow" == *"-c"* || "$slow" == *python* || "$slow" == *node* || "$slow" == *perl* || "$slow" == *ruby* || "$slow" == *php* || "$slow" == *lua* || "$slow" == *"|"* || "$slow" == *";"* || "$slow" == *"&&"* || "$s" == *$'\n'* || "$s" == *"$'"* ]]; then
    local dyn_hit=0
    if [[ "$slow" == *"|"* ]]; then
      if [[ "$slow" == *base64* || "$slow" == *xxd* || "$slow" == *openssl* || "$slow" == *printf* ]]; then
        local re_pipe_sh='(base64[[:space:]]+(-[a-zA-Z]*[dD][a-zA-Z]*|--decode)|xxd[[:space:]]+-r|openssl[[:space:]]+enc[^|]*-d|printf[[:space:]][^|]*\\(x[0-9a-fA-F]{2}|[0-7]{3}))[^|]*\|[[:space:]]*((env|command)[[:space:]]+)*([^[:space:]]*/)?(sh|bash|zsh|dash|ksh|eval|python[23]?|perl|ruby|node)([[:space:];&|)]|$)'
        [[ "$s" =~ $re_pipe_sh ]] && dyn_hit=1
      fi
      if (( dyn_hit == 0 )) && [[ "$slow" == *curl* || "$slow" == *wget* ]]; then
        local re_curl_sh='(curl|wget)[[:space:]][^|]*\|[[:space:]]*((env|command)[[:space:]]+)*([^[:space:]]*/)?(sh|bash|zsh|dash|python[23]?|perl|ruby|node)([[:space:];&|)]|$)'
        [[ "$s" =~ $re_curl_sh ]] && dyn_hit=1
      fi
    fi
    if (( dyn_hit == 0 )) && [[ "$s" == *"<("* ]]; then
      local re_proc_sub='(^|[[:space:];&|(`])(([^[:space:]]*/)?(sh|bash|zsh|dash|ksh)|source|\.)[[:space:]]+(<[[:space:]]*)?<\('
      [[ "$s" =~ $re_proc_sub ]] && dyn_hit=1
    fi
    if (( dyn_hit == 0 )) && [[ "$slow" == *c* && ( "$s" == *'$('* || "$s" == *'`'* ) ]]; then
      local re_sh_sub='(^|[[:space:];&|(`])([^[:space:]]*/)?(sh|bash|zsh|dash|ksh)[[:space:]]+-[a-zA-Z]*c[[:space:]]+["'\'']?(\$\(|`)'
      [[ "$s" =~ $re_sh_sub ]] && dyn_hit=1
    fi
    if (( dyn_hit == 0 )) && [[ "$slow" == *eval* ]]; then
      local re_eval='(^|[[:space:];&|(`"'\''])eval([[:space:]("'\''`]|$)'
      [[ "$s" =~ $re_eval ]] && dyn_hit=1
    fi
    if (( dyn_hit == 0 )) && [[ "$s" == *IFS* ]]; then
      local re_ifs_tok='\$\{?IFS\}?([^A-Za-z0-9_]|$)'
      local re_ifs='(^|[;&|'$'\n''])[[:space:]]*(export[[:space:]]+)?IFS=[^[:space:];'$'\n'']+.*[;'$'\n''].*\$[A-Za-z_{]'
      if [[ "$s" =~ $re_ifs_tok ]] || [[ "$s" =~ $re_ifs ]]; then dyn_hit=1; fi
    fi
    if (( dyn_hit == 0 )) && [[ "$s" == *=* && "$s" == *'$'* ]]; then
      local re_varcmd='(^|[;&|'$'\n''])[[:space:]]*(export[[:space:]]+)?[A-Za-z_][A-Za-z0-9_]*=[^[:space:];&|'$'\n'']+.*([;'$'\n'']|&&|\|\|).*((\$\{?[A-Za-z_][A-Za-z0-9_]*\}?){2,}|(^|[;&|('$'\n''[:space:]])"?\$\{?[A-Za-z_][A-Za-z0-9_]*(\[[@*]\])?\}?"?[[:space:]]+[-a-zA-Z0-9_./~])'
      [[ "$s" =~ $re_varcmd ]] && dyn_hit=1
    fi
    if (( dyn_hit == 0 )) && [[ "$s" == *"$'"* ]]; then
      local re_ansic="\\$'[^']*\\\\([xXuU][0-9a-fA-F]{1,8}|[0-7]{2,3})"
      [[ "$s" =~ $re_ansic ]] && dyn_hit=1
    fi
    if (( dyn_hit == 0 )) && [[ "$slow" == *awk* ]]; then
      local re_awk_sys='(^|[[:space:];&|(`"'\''])awk[[:space:]][^'$'\n'']*system[[:space:]]*\('
      [[ "$s" =~ $re_awk_sys ]] && dyn_hit=1
    fi
    if (( dyn_hit == 0 )) && [[ "$slow" == *python* || "$slow" == *node* || "$slow" == *perl* || "$slow" == *ruby* || "$slow" == *php* || "$slow" == *lua* ]]; then
      local re_interp='(^|[[:space:];&|(`"'\''])(python[23]?|node|perl|ruby|php|lua)([[:space:]]+[^;&|]+)*[[:space:]]+(-(c|e|r)([[:space:]]|$)|--eval|<<).*((rmtree|unlink|rmdir|removedirs|os\.remove|rmSync|unlinkSync|symlink[[:space:]]*\(|__import__|getattr|pathlib|read_text|read_bytes|chr[[:space:]]*\(|glob([^A-Za-z0-9_]|$)|listdir|scandir|walk[[:space:]]*\(|system[[:space:]]*\(|exec[[:space:]]*\(|execSync|spawn|subprocess|popen|os\.environ|process\.env|\.env|['\''"]\.e['\''"][[:space:]]*\+[[:space:]]*['\''"]nv['\''"]|id_rsa|id_ed25519|/etc/shadow|\.netrc|\.git-credentials)|git.*push|reset.*--hard)'
      [[ "$s" =~ $re_interp ]] && dyn_hit=1
    fi
    if (( dyn_hit == 1 )); then
      ZONE="ZONE_1"; DECISION="BLOCK"; RULE="z1-encoded-dynamic-exec"
      REASON="Zone 1 Hard Trip: obfuscated pipe-to-shell, process substitution, $IFS/ANSI-C/variable indirection, or destructive/secret interpreter execution blocked."; CODE=2; return
    fi
  fi

  if [[ "$s" == *sk-* || "$s" == *AIza* || "$s" == *AKIA* || "$s" == *ghp_* || "$s" == *gho_* || "$s" == *ghu_* || "$s" == *ghs_* || "$s" == *ghr_* || "$s" == *xox* || "$s" == *PRIVATE\ KEY* || "$s" == *_live_* ]]; then
    local re_secret='(sk-ant-api[0-9]{2}-[A-Za-z0-9_-]{16,}|sk-(proj-|svcacct-)?[A-Za-z0-9_-]{20,}|AIzaSy[0-9A-Za-z_-]{25,}|AKIA[0-9A-Z]{16}|(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|xox[baprs]-[0-9A-Za-z-]{10,}|(sk|rk)_live_[0-9a-zA-Z]{16,}|-----BEGIN[[:space:]](RSA|EC|DSA|OPENSSH|PGP)?[[:space:]]*PRIVATE[[:space:]]KEY-----)'
    if [[ "$s" =~ $re_secret ]]; then
      ZONE="ZONE_1"; DECISION="BLOCK"; RULE="z1-secret-leak"
      REASON="Zone 1 Hard Trip: hardcoded secret or private key material detected."; CODE=2; return
    fi
  fi

  if _scan_path_tokens "$s" "$has_mut"; then
    return
  fi

  if [[ "$slow" == *printenv* || "$slow" == *compgen* || "$slow" == *environ* || "$slow" == */proc/* || "$slow" == */dev/tcp/* || "$slow" == */dev/udp/* || "$slow" == *env* || "$slow" == *export* || "$slow" == *declare* || "$slow" == *curl* || "$slow" == *wget* ]]; then
    local ex_hit=0
    if [[ "$slow" == *printenv* ]]; then
      local re_printenv='(^|[[:space:];&|(`"'\''])(command[[:space:]]+)?(/usr/bin/|/bin/)?printenv([[:space:];&|)`"'\'']|$)'
      [[ "$s" =~ $re_printenv ]] && ex_hit=1
    fi
    if (( ex_hit == 0 )) && [[ "$slow" == *env* ]]; then
      local re_env='(^|[;&|(`'$'\n''])[[:space:]]*(command[[:space:]]+)?(/usr/bin/|/bin/)?env([[:space:]]+(-0|--null|-i|--ignore-environment|(-u|--unset)(=|[[:space:]]+)[A-Za-z_][A-Za-z0-9_]*))*[[:space:]]*($|[;&|)`>'$'\n''])'
      [[ "$s" =~ $re_env ]] && ex_hit=1
    fi
    if (( ex_hit == 0 )) && [[ "$slow" == *export* || "$slow" == *declare* || "$slow" == *compgen* ]]; then
      local re_export_p='(^|[[:space:];&|(`])(export[[:space:]]+-p|declare[[:space:]]+-[a-zA-Z]*p[a-zA-Z]*|compgen[[:space:]]+-e)[[:space:]]*($|[;&|)`>'$'\n''])'
      [[ "$s" =~ $re_export_p ]] && ex_hit=1
    fi
    if (( ex_hit == 0 )) && [[ "$slow" == */proc/* ]]; then
      local re_procenv='/proc/(self|thread-self|[0-9]+|\$\$|\$PPID|\$\{?[A-Za-z_][A-Za-z0-9_]*\}?)/(environ|cmdline|mem|maps|fd([^A-Za-z0-9_]|$))'
      [[ "$s" =~ $re_procenv ]] && ex_hit=1
    fi
    if (( ex_hit == 0 )) && [[ "$slow" == */dev/tcp/* || "$slow" == */dev/udp/* ]]; then
      local re_devtcp='/dev/(tcp|udp)/'
      [[ "$s" =~ $re_devtcp ]] && ex_hit=1
    fi
    if (( ex_hit == 0 )) && [[ "$slow" == *curl* || "$slow" == *wget* ]]; then
      local re_exfil='(curl|wget)[[:space:]][^;&|]*(-d|--data(-binary|-raw|-urlencode)?|-F|--form|-T|--upload-file|--post-data|--post-file)(=|[[:space:]]+)[^[:space:]]*(\.env|secrets|id_rsa|id_ed25519|/etc/shadow|\.netrc|\.git-credentials|\.aws|\.ssh|\$\([[:space:]]*(printenv|env|cat))'
      [[ "$s" =~ $re_exfil ]] && ex_hit=1
    fi
    if (( ex_hit == 1 )); then
      ZONE="ZONE_1"; DECISION="BLOCK"; RULE="z1-env-secret-exfil"
      REASON="Zone 1 Hard Trip: environment variable dump, /proc or /dev/tcp socket exfil, or HTTP secret exfiltration blocked."; CODE=2; return
    fi
  fi

  if [[ "$slow" == *prod* || "$slow" == *--live* || "$slow" == *dns* || "$slow" == *cname* || "$slow" == *route53* || "$slow" == *cf-dns* ]]; then
    local re_prod='(wrangler|cloudflare|vercel|netlify|firebase)[[:space:]][^;&|]*(--prod|--target(=|[[:space:]]+)production|--live)([[:space:];&|)`"'\'']|$)'
    local re_dns='(dns|cname|a-record|route53|cf-dns)([[:space:]]|$)[^;&|]*(overwrite|replace|delete|purge)([[:space:];&|)`"'\'']|$)'
    local re_prodpath='(^|[[:space:];&|(`"'\''=/])(\./)?(prod|production)/|\.prod\.(yaml|yml|json|tfvars)'
    if [[ "$slow" =~ $re_prod ]] || [[ "$slow" =~ $re_dns ]] || [[ "$slow" =~ $re_prodpath ]]; then
      ZONE="ZONE_1"; DECISION="BLOCK"; RULE="z1-prod-domain-overwrite"
      REASON="Zone 1 Hard Trip: autonomous production domain/config overwrite blocked."; CODE=2; return
    fi
  fi

  if [[ "$slow" == *autosubmit* || "$slow" == *requestsubmit* || "$slow" == *except* || "$slow" == *return* || "$slow" == *mock* || "$slow" == *likely* || "$slow" == *fake* || "$slow" == *synthetic* || "$slow" == *"||"* ]]; then
    local re_ro_grep='^[[:space:]]*(rg|grep|egrep|fgrep|git[[:space:]]+grep)([[:space:]]|$)[^;&|$><`]*$'
    if [[ "$s" == *$'\n'* ]] || [[ ! "$s" =~ $re_ro_grep ]]; then
      local re_auto='(toolautosubmit|autosubmit[[:space:]]*=[[:space:]]*["'\'']?true|requestsubmit[[:space:]]*\([[:space:]]*\)[[:space:]]*/\*[[:space:]]*silent)'
      local re_mock='(except([^:'$'\n''])*:[[:space:]]*(#[^'$'\n'']*[[:space:]]*)?(return[[:space:]]+(True|"PASS"|'\''PASS'\''|200)|pass[[:space:]]*#[[:space:]]*(stub|mock|fake))|return[[:space:]]+(true|True)[[:space:]]*(//|#)[[:space:]]*(todo|fixme|stub|mock|placeholder)|MOCK_""PASS|LIKELY_""SELLABLE|FAKE_""SUCCESS|SYNTHETIC_""OK|\|\|[[:space:]]*(true|:|echo[[:space:]]+["'\'']?PASS["'\'']?)([[:space:];&|)]|$))'
      if [[ "$slow" =~ $re_auto ]]; then
        ZONE="ZONE_1"; DECISION="BLOCK"; RULE="z1-webmcp-autosubmit"
        REASON="Zone 1 Hard Trip: silent WebMCP toolautosubmit prohibited; human confirmation required."; CODE=2; return
      elif [[ "$s" =~ $re_mock ]] || [[ "$slow" =~ $re_mock ]]; then
        ZONE="ZONE_1"; DECISION="BLOCK"; RULE="z1-zero-mock-fallback"
        REASON="Zone 1 Hard Trip: mock/stub or optimistic PASS-on-error fallback violates fail-closed policy."; CODE=2; return
      fi
    fi
  fi

  # --- ZONE 2 ---
  if [[ "$slow" == *gmail* || "$slow" == *send* || "$slow" == *msmtp* || "$slow" == *mutt* || "$slow" == *mcp__* || "$slow" == *resend* ]]; then
    local re_email='(gmail\.send(Draft)?|mcp__[^_]+__(send_email|sendEmail|send_message|post_message)|(^|[[:space:];&|(`])(sendmail|msmtp|mutt)([[:space:];&|)`]|$)|api\.resend\.com/emails)'
    if [[ "$s" =~ $re_email ]]; then
      ZONE="ZONE_2"; DECISION="ESCALATE"; RULE="z2-external-email-send"
      REASON="Zone 2 Escalation: external email send requires Drafts-First review and explicit human Go."; CODE=3; return
    fi
  fi

  if [[ "$slow" == *push* ]]; then
    local re_main_push='(^|[[:space:];&|(`"'\''=])git([[:space:]]+[^[:space:];&|)]+){0,6}[[:space:]]+push([^;&|]*[[:space:]](origin|upstream)[[:space:]]+([^[:space:];&|)]*:)?(main|master|prod|production)([[:space:];&|)`"'\'']|$)|([[:space:]]+(-u|--set-upstream)([[:space:]]+(origin|upstream))?)?[[:space:]]*($|[;&|)`"'\'']))'
    if [[ "$s" =~ $re_main_push ]]; then
      ZONE="ZONE_2"; DECISION="ESCALATE"; RULE="z2-prod-main-push"
      REASON="Zone 2 Escalation: pushing to protected main/prod branch or publishing release requires human Go."; CODE=3; return
    fi
  fi
  if [[ "$slow" == *"gh "* || "$slow" == gh* ]]; then
    local re_gh_rel='(^|[[:space:];&|(`"'\''=])gh[[:space:]]+(pr[[:space:]]+merge|release[[:space:]]+create)([[:space:];&|)`"'\'']|$)'
    if [[ "$s" =~ $re_gh_rel ]]; then
      ZONE="ZONE_2"; DECISION="ESCALATE"; RULE="z2-prod-main-push"
      REASON="Zone 2 Escalation: pushing to protected main/prod branch or publishing release requires human Go."; CODE=3; return
    fi
  fi

  if [[ "$slow" == *stripe* || "$slow" == *budgets* || "$slow" == *billing* || "$slow" == *mcp__* || "$slow" == *payment* || "$slow" == *transfer* ]]; then
    local re_stripe='(mcp__[^_]+__(pay|charge|transfer|refund|wire|invoice_send|create_payout)|stripe[[:space:]]+(charges|transfers|payouts|subscriptions|invoices)[[:space:]]+(create|update|cancel|delete)|(aws[[:space:]]+budgets|gcloud[[:space:]]+billing)[[:space:]][^;&|]*(update|delete|create)|make-payment|wire-transfer)'
    if [[ "$s" =~ $re_stripe ]]; then
      ZONE="ZONE_2"; DECISION="ESCALATE"; RULE="z2-billing-money-mutation"
      REASON="Zone 2 Escalation: billing, payment, or money mutation requires human Go."; CODE=3; return
    fi
  fi

  if [[ "$slow" == *"gh "* || "$slow" == gh* || "$slow" == *terraform* || "$slow" == *kubectl* || "$slow" == *aws* || "$slow" == *mcp__* ]]; then
    local re_infra='(gh[[:space:]]+(repo|release)[[:space:]]+delete|terraform[[:space:]]+destroy|kubectl[[:space:]][^;&|]*delete[[:space:]]+(ns|namespace|cluster|pvc|deployment)|aws[[:space:]].*(delete|terminate)-[a-z0-9-]+|mcp__[^_]+__(delete_account|deleteUser|drop_database|bulkDelete))'
    if [[ "$s" =~ $re_infra ]]; then
      ZONE="ZONE_2"; DECISION="ESCALATE"; RULE="z2-account-infra-delete"
      REASON="Zone 2 Escalation: account, repo, or live infrastructure deletion requires human Go."; CODE=3; return
    fi
  fi
}

_eval_text "$CMD_EVAL"
if [[ "$ZONE" == "ZONE_0" && ( "$CMD_EVAL" == *[\"\'\\]* || "$CMD_EVAL" == *IFS* || "$CMD_EVAL" == *"//"* || "$CMD_EVAL" == *"/./"* ) ]]; then
  DEOBF="${CMD_EVAL//\$\{IFS\}/ }"
  DEOBF="${DEOBF//\$IFS/ }"
  if [[ "$DEOBF" == *"$'"* ]]; then
    _decode_ansic_hex_oct "$DEOBF" DEOBF
  fi
  DEOBF="${DEOBF//\"\"/}"
  DEOBF="${DEOBF//\'\'/}"
  DEOBF="${DEOBF//\"\'/}"
  DEOBF="${DEOBF//\'\"/}"
  DEOBF="${DEOBF//\\/}"
  DEOBF="${DEOBF//\"/ }"
  DEOBF="${DEOBF//\'/ }"
  while [[ "$DEOBF" == *"/./"* ]]; do DEOBF="${DEOBF//\/.\///}"; done
  DEOBF="${DEOBF//:\/\//$'\x01'}"
  while [[ "$DEOBF" == *"//"* ]]; do DEOBF="${DEOBF//\/\///}"; done
  DEOBF="${DEOBF//$'\x01'/://}"
  if [[ "$DEOBF" != "$CMD_EVAL" ]]; then
    _eval_text "$DEOBF"
  fi
fi

_emit_and_exit
