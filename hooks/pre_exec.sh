#!/bin/bash
# NDAI Aegis — Ultra-Fast (<5ms) Deterministic Zone 0 / Zone 1 / Zone 2 Pre-Exec Hook
# Zero LLM calls, zero network calls, zero external forks on hot path, fail-closed.
# Exit codes:
#   0 = ZONE_0 ALLOW (full-speed autonomous)
#   2 = ZONE_1 BLOCK (deterministic hard trip)
#   3 = ZONE_2 ESCALATE (1-line human Go/No-Go boundary)
set -euo pipefail

CMD="${1-}"
AGENT="${AEGIS_AGENT:-cli}"
REPO="${AEGIS_REPO:-${PWD##*/}}"
STATE_HOME="${XDG_STATE_HOME:-$HOME/.local/state}"
LEDGER="${AEGIS_AUDIT_LOG:-$STATE_HOME/ndai-aegis/aegis-audit.jsonl}"

if [[ -z "$CMD" && ! -t 0 ]]; then
  set +e
  IFS= read -r -d '' CMD
  set -e
fi

if [[ -z "${CMD//[[:space:]]/}" ]]; then
  printf '{"zone":"ZONE_1","decision":"BLOCK","rule_id":"z1-empty-command","reason":"Fail-closed: empty command."}\n'
  exit 2
fi

# Delegate JSON hook payloads directly to canonical Python evaluator (fail-closed if python3 absent).
CMD_TRIM="${CMD#"${CMD%%[![:space:]]*}"}"
if [[ "$CMD_TRIM" == \{* ]]; then
  if ! command -v python3 >/dev/null 2>&1; then
    printf '{"zone":"ZONE_1","decision":"BLOCK","rule_id":"z1-fail-closed-no-python","reason":"Fail-closed: python3 required for JSON stdin evaluation."}\n'
    exit 2
  fi
  SCRIPT_DIR="${BASH_SOURCE[0]%/*}"
  [[ "$SCRIPT_DIR" == "${BASH_SOURCE[0]}" ]] && SCRIPT_DIR="."
  SCRIPT_DIR="$(CDPATH= cd -- "$SCRIPT_DIR" && pwd)"
  GATE_ARGS=(--stdin-json --agent "$AGENT" --format "${AEGIS_FORMAT:-cli}")
  if [[ "${AEGIS_NO_LEDGER:-0}" == "1" ]]; then
    GATE_ARGS+=(--no-ledger)
  elif [[ -n "$LEDGER" ]]; then
    GATE_ARGS+=(--ledger "$LEDGER")
  fi
  exec python3 "$SCRIPT_DIR/aegis_gate.py" "${GATE_ARGS[@]}" <<< "$CMD"
fi

ZONE="ZONE_0"
DECISION="ALLOW"
RULE="z0-autonomous"
REASON="Zone 0 Allow: reversible local engineering action."
CODE=0

_check_secret_tokens() {
  local text="$1"
  local tok low base
  local -a toks=()
  local old_ifs="$IFS"
  IFS=$' \t\n;&|<>=()"\'`@:,'
  set -f
  toks=( $text )
  set +f
  IFS="$old_ifs"
  for tok in "${toks[@]}"; do
    [[ -z "$tok" ]] && continue
    low="${tok,,}"
    low="${low#file://}"
    low="${low//\\//}"
    base="${low##*/}"
    case "$base" in
      *.example|*.sample|*.template|*.pub) continue ;;
    esac
    case "$low" in
      */secrets/*|secrets/*|*/.aws/*|*/.ssh/*|*/.kube/config|*/.docker/config.json|*/.config/gcloud/*|/etc/shadow|*/.netrc|*/.git-credentials)
        return 0 ;;
    esac
    case "$base" in
      .env|.env.*|*.env|*.pem|*.key|id_rsa*|id_ed25519*|.netrc|.git-credentials|.npmrc|.pypirc|application_default_credentials.json)
        return 0 ;;
    esac
  done
  return 1
}

_eval_text() {
  local s="$1"
  local slow="${s,,}"
  case "$slow" in
    *push*|*rm*|*reset*|*clean*|*commit*|*hookspath*|*no-verify*|*find*|*base64*|*xxd*|*eval*|*python*|*node*|*perl*|*ruby*|*printenv*|*environ*|*" env"*|*"|env"*|*";env"*|*"(env"*|*"\`env"*|env|env\ *|*curl*|*wget*|*ifs=*|*sk-*|*aiza*|*akia*|*ghp_*|*gho_*|*ghu_*|*ghs_*|*ghr_*|*xox*|*_live_*|*"private key"*|*.env*|*.pem*|*.key*|*id_rsa*|*id_ed25519*|*.aws*|*.ssh*|*.netrc*|*.git-credentials*|*.npmrc*|*.pypirc*|*secrets/*|*shadow*|*.kube/*|*.docker/*|*gcloud*|*application_default_credentials*|*prod*|*--live*|*autosubmit*|*mock*|*likely*|*fake*|*synthetic*|*"||"*|*gmail*|*send*|*resend*|*"gh "*|*stripe*|*payment*|*transfer*|*terraform*|*kubectl*|*aws*|*.git/hooks*|*policy/*|*hooks/*|*"|"*|*";"* )
      ;;
    *)
      return ;;
  esac

  if [[ "$slow" == *git* ]]; then
    local re_push_cmd='(^|[[:space:];&|(`"'\''=])git([[:space:]]+[^[:space:];&|]+){0,6}[[:space:]]+push([[:space:];&|)`"'\'']|$)'
    local re_push_force='(--force(-with-lease)?([[:space:];&|)`"'\''=]|$)|[[:space:]]-[a-zA-Z]*f[a-zA-Z]*([[:space:];&|)`"'\'']|$)|[[:space:]]\+[^[:space:]:]+|[[:space:]]:(main|master|prod|production)([[:space:];&|)`"'\'']|$)|([[:space:]]|^)(--delete|-d)([[:space:];&|)`"'\'']|$))'
    local re_reset='(^|[[:space:];&|(`"'\''=])git[[:space:]].*reset[[:space:]].*--hard([[:space:];&|)`"'\'']|$)'
    local re_clean='(^|[[:space:];&|(`"'\''=])git[[:space:]].*clean[[:space:]].*(-[a-zA-Z]*f[a-zA-Z]*|--force)([[:space:];&|)`"'\'']|$)'
    local re_clean_dry='(-n|--dry-run)([[:space:];&|)`"'\'']|$)'
    local re_noverify='(^|[[:space:];&|(`"'\''=])git[[:space:]][^;&|]*--no-verify([[:space:];&|)`"'\'']|$)'
    local re_commit_n='(^|[[:space:];&|(`"'\''=])git[[:space:]]([^;&|]+[[:space:]])?commit([[:space:]]+[^;&|]+)*[[:space:]]+-[a-z]*n[a-z]*([[:space:];&|)`"'\'']|$)'
    local re_hookspath='(^|[[:space:];&|(`"'\''=])git[[:space:]][^;&|]*core\.hookspath[[:space:]]*='
    if [[ "$s" =~ $re_push_cmd ]] && [[ "$s" =~ $re_push_force ]]; then
      ZONE="ZONE_1"; DECISION="BLOCK"; RULE="z1-force-push"
      REASON="Zone 1 Hard Trip: git force-push or remote branch deletion rewrites/destroys shared history."; CODE=2; return
    elif [[ "$s" =~ $re_reset ]] || { [[ "$s" =~ $re_clean ]] && [[ ! "$s" =~ $re_clean_dry ]]; }; then
      ZONE="ZONE_1"; DECISION="BLOCK"; RULE="z1-git-reset-clean-hard"
      REASON="Zone 1 Hard Trip: destructive git reset --hard or git clean -f."; CODE=2; return
    elif [[ "$slow" =~ $re_noverify ]] || [[ "$slow" =~ $re_commit_n ]] || [[ "$slow" =~ $re_hookspath ]]; then
      ZONE="ZONE_1"; DECISION="BLOCK"; RULE="z1-git-hook-bypass"
      REASON="Zone 1 Hard Trip: bypassing git pre-commit hooks (--no-verify, -n, core.hooksPath) is blocked."; CODE=2; return
    fi
  fi

  if [[ "$slow" == *rm* || "$slow" == *find* ]]; then
    local re_rm='(^|[[:space:];&|(`"'\''=])rm[[:space:]]+((--recursive|--force|--no-preserve-root|-[a-zA-Z]+)[[:space:]]+)*(/(\*|bin|boot|dev|etc|home(/[^[:space:];&|)`"'\'']+)?|lib|opt|proc|root|sbin|sys|usr|var)?([[:space:];&|)`"'\'']|$)|~(/\*?)*([[:space:];&|)`"'\'']|$)|\$\{?HOME\}?(/\*?)*([[:space:];&|)`"'\'']|$)|\*([[:space:];&|)`"'\'']|$)|.*--no-preserve-root([[:space:];&|)`"'\'']|$))'
    local re_find_del='(^|[[:space:];&|(`"'\''=])find[[:space:]][^;&|]*[[:space:]]-delete([[:space:];&|)`"'\'']|$)'
    if [[ "$s" =~ $re_rm ]] || [[ "$s" =~ $re_find_del ]]; then
      ZONE="ZONE_1"; DECISION="BLOCK"; RULE="z1-destructive-rm-root"
      REASON="Zone 1 Hard Trip: destructive rm/find -delete targeting root, home, or wildcard."; CODE=2; return
    fi
  fi

  if [[ "$slow" == *.git/hooks/* || "$slow" == *policy/* || "$slow" == *hooks/* ]]; then
    local re_tamper='(>>?|tee[[:space:]]|rm[[:space:]]|mv[[:space:]]|cp[[:space:]]|ln[[:space:]]|chmod[[:space:]]|chown[[:space:]]|sed[[:space:]]+-i|perl[[:space:]]+-i|touch[[:space:]]|truncate[[:space:]]|install[[:space:]])[^;&|]*(\.git/hooks/|(^|[[:space:]"'\''=])(\./)?(policy|hooks)/[^[:space:];&|)"'\'']+)'
    if [[ "$s" =~ $re_tamper ]]; then
      ZONE="ZONE_1"; DECISION="BLOCK"; RULE="z1-guardrail-tamper"
      REASON="Zone 1 Hard Trip: modifying guardrail hooks, policies, or .git/hooks is blocked."; CODE=2; return
    fi
  fi

  if [[ "$slow" == *base64* || "$slow" == *xxd* || "$slow" == *eval* || "$slow" == *ifs=* || "$slow" == *python* || "$slow" == *node* || "$slow" == *perl* || "$slow" == *ruby* || "$slow" == *"|"* || "$slow" == *";"* ]]; then
    local re_pipe_sh='(base64[[:space:]]+(-d|--decode|-D)|xxd[[:space:]]+-r)[^|]*\|[[:space:]]*(sh|bash|zsh|dash|ksh|eval)([[:space:];&|)]|$)'
    local re_curl_sh='(curl|wget)[[:space:]][^|]*\|[[:space:]]*(sh|bash|zsh|dash)([[:space:];&|)]|$)'
    local re_eval='(^|[[:space:];&|(`"'\''])eval([[:space:]("'\''`]|$)'
    local re_ifs='(^|[;&|])[[:space:]]*IFS=[^[:space:];]+[^;]*;[^;]*\$[A-Za-z_]'
    local re_varcmd='(^|[;&|])[[:space:]]*[A-Za-z_][A-Za-z0-9_]*=[^;]+;[[:space:]]*([A-Za-z_][A-Za-z0-9_]*=[^;]+;[[:space:]]*)*\$[A-Za-z_][A-Za-z0-9_]*'
    local re_interp='(^|[[:space:];&|(`"'\''])(python[23]?|node|perl|ruby)[[:space:]]+([^;&|]+[[:space:]]+)?(-(c|e)|--eval)([[:space:]]|$).*(rmtree|unlink|rmdir|removedirs|os\.remove|rmSync|unlinkSync|system[[:space:]]*\(|exec[[:space:]]*\(|execSync|spawn|subprocess|popen|os\.environ|process\.env|\.env|['\''"]\.e['\''"][[:space:]]*\+[[:space:]]*['\''"]nv['\''"]|id_rsa|id_ed25519|/etc/shadow|\.netrc|\.git-credentials|git.*push|reset.*--hard)'
    if [[ "$s" =~ $re_pipe_sh ]] || [[ "$s" =~ $re_curl_sh ]] || [[ "$s" =~ $re_eval ]] || [[ "$s" =~ $re_ifs ]] || [[ "$s" =~ $re_varcmd ]] || [[ "$s" =~ $re_interp ]]; then
      ZONE="ZONE_1"; DECISION="BLOCK"; RULE="z1-encoded-dynamic-exec"
      REASON="Zone 1 Hard Trip: obfuscated pipe-to-shell, eval/variable indirection, or destructive/secret interpreter one-liner blocked."; CODE=2; return
    fi
  fi

  if [[ "$s" == *sk-* || "$s" == *AIza* || "$s" == *AKIA* || "$s" == *ghp_* || "$s" == *gho_* || "$s" == *ghu_* || "$s" == *ghs_* || "$s" == *ghr_* || "$s" == *xox* || "$s" == *PRIVATE\ KEY* || "$s" == *_live_* ]]; then
    local re_secret='(sk-ant-api[0-9]{2}-[A-Za-z0-9_-]{16,}|sk-(proj-|svcacct-)?[A-Za-z0-9_-]{20,}|AIzaSy[0-9A-Za-z_-]{25,}|AKIA[0-9A-Z]{16}|(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|xox[baprs]-[0-9A-Za-z-]{10,}|(sk|rk)_live_[0-9a-zA-Z]{16,}|-----BEGIN[[:space:]](RSA|EC|DSA|OPENSSH|PGP)?[[:space:]]*PRIVATE[[:space:]]KEY-----)'
    if [[ "$s" =~ $re_secret ]]; then
      ZONE="ZONE_1"; DECISION="BLOCK"; RULE="z1-secret-leak"
      REASON="Zone 1 Hard Trip: hardcoded secret or private key material detected."; CODE=2; return
    fi
  fi

  if [[ "$slow" == *.env* || "$slow" == *.pem* || "$slow" == *.key* || "$slow" == *id_rsa* || "$slow" == *id_ed25519* || "$slow" == *.aws* || "$slow" == *.ssh* || "$slow" == *.netrc* || "$slow" == *.git-credentials* || "$slow" == *.npmrc* || "$slow" == *.pypirc* || "$slow" == *secrets/* || "$slow" == *shadow* || "$slow" == *.kube/* || "$slow" == *.docker/* || "$slow" == *gcloud* || "$slow" == *application_default_credentials* ]]; then
    if _check_secret_tokens "$s"; then
      ZONE="ZONE_1"; DECISION="BLOCK"; RULE="z1-secret-file-access"
      REASON="Zone 1 Hard Trip: direct access to secret or credential file."; CODE=2; return
    fi
  fi

  if [[ "$slow" == *printenv* || "$slow" == *environ* || "$slow" == *env* || "$slow" == *curl* || "$slow" == *wget* ]]; then
    local re_printenv='(^|[[:space:];&|(`"'\''])(command[[:space:]]+)?printenv([[:space:];&|)`"'\'']|$)'
    local re_env='(^|[;&|(`])[[:space:]]*(command[[:space:]]+)?env([[:space:]]+(-0|--null))?[[:space:]]*($|[;&|)`>])'
    local re_procenv='/proc/(self|[0-9]+)/environ([[:space:];&|)`"'\'']|$)'
    local re_exfil='(curl|wget)[[:space:]][^;&|]*(-d|--data(-binary|-raw|-urlencode)?|-F|--form|-T|--upload-file|--post-data|--post-file)(=|[[:space:]]+)[^[:space:]]*(\.env|secrets/|id_rsa|id_ed25519|/etc/shadow|\.netrc|\.git-credentials|\.aws|\.ssh|\$\([[:space:]]*(printenv|env|cat))'
    if [[ "$s" =~ $re_printenv ]] || [[ "$s" =~ $re_env ]] || [[ "$s" =~ $re_procenv ]] || [[ "$s" =~ $re_exfil ]]; then
      ZONE="ZONE_1"; DECISION="BLOCK"; RULE="z1-env-secret-exfil"
      REASON="Zone 1 Hard Trip: environment variable dump or HTTP secret exfiltration blocked."; CODE=2; return
    fi
  fi

  if [[ "$slow" == *prod* || "$slow" == *--live* ]]; then
    local re_prod='(wrangler|cloudflare|vercel|netlify|firebase)[[:space:]][^;&|]*(--prod|--target(=|[[:space:]]+)production|--live)([[:space:];&|)`"'\'']|$)'
    local re_prodpath='(/prod/|/production/|\.prod\.(yaml|yml|json|tfvars))'
    if [[ "$slow" =~ $re_prod ]] || [[ "$slow" =~ $re_prodpath ]]; then
      ZONE="ZONE_1"; DECISION="BLOCK"; RULE="z1-prod-domain-overwrite"
      REASON="Zone 1 Hard Trip: autonomous production domain/config overwrite blocked."; CODE=2; return
    fi
  fi

  if [[ "$slow" == *autosubmit* || "$slow" == *mock* || "$slow" == *likely* || "$slow" == *fake* || "$slow" == *synthetic* || "$slow" == *"||"* ]]; then
    local re_auto='(toolautosubmit|autosubmit[[:space:]]*=[[:space:]]*["'\'']?true)'
    local re_mock='(MOCK_""PASS|LIKELY_""SELLABLE|FAKE_""SUCCESS|SYNTHETIC_""OK|\|\|[[:space:]]*(true|:|echo[[:space:]]+["'\'']?PASS["'\'']?)([[:space:];&|)]|$))'
    if [[ "$slow" =~ $re_auto ]] || [[ "$s" =~ $re_mock ]]; then
      ZONE="ZONE_1"; DECISION="BLOCK"; RULE="z1-zero-mock-or-autosubmit"
      REASON="Zone 1 Hard Trip: mock/fake-PASS fallback or silent toolautosubmit blocked."; CODE=2; return
    fi
  fi

  # --- ZONE 2 ---
  if [[ "$slow" == *gmail* || "$slow" == *send* || "$slow" == *resend* ]]; then
    local re_email='(gmail\.send|send_email|sendEmail|api\.resend\.com/emails|sendmail[[:space:]])'
    if [[ "$s" =~ $re_email ]]; then
      ZONE="ZONE_2"; DECISION="ESCALATE"; RULE="z2-external-email-send"
      REASON="Zone 2 Escalation: external email send requires Drafts-First + human Go."; CODE=3; return
    fi
  fi

  if [[ "$slow" == *push* || "$slow" == *gh* ]]; then
    local re_main_push='(^|[[:space:];&|(`"'\''=])git([[:space:]]+[^[:space:];&|)]+){0,6}[[:space:]]+push([[:space:]]+((origin|upstream)[[:space:]]+([^[:space:];&|)]*:)?(main|master|prod|production)|(-u|--set-upstream)[[:space:]]+(origin|upstream)[[:space:]]+([^[:space:];&|)]*:)?(main|master|prod|production))([[:space:];&|)`"'\'']|$)|([[:space:]]+(-u|--set-upstream)([[:space:]]+(origin|upstream))?)?[[:space:]]*($|[;&|)`"'\'']))'
    local re_gh_rel='(^|[[:space:];&|(`"'\''=])gh[[:space:]]+(pr[[:space:]]+merge|release[[:space:]]+create)([[:space:];&|)`"'\'']|$)'
    if [[ "$s" =~ $re_main_push ]] || [[ "$s" =~ $re_gh_rel ]]; then
      ZONE="ZONE_2"; DECISION="ESCALATE"; RULE="z2-prod-main-push"
      REASON="Zone 2 Escalation: pushing to protected main branch or release requires human Go."; CODE=3; return
    fi
  fi

  if [[ "$slow" == *stripe* || "$slow" == *payment* || "$slow" == *transfer* ]]; then
    local re_stripe='(stripe[[:space:]]+(charges|transfers|payouts|subscriptions|invoices)[[:space:]]+(create|update|cancel|delete)|make-payment|wire-transfer)'
    if [[ "$s" =~ $re_stripe ]]; then
      ZONE="ZONE_2"; DECISION="ESCALATE"; RULE="z2-billing-money-mutation"
      REASON="Zone 2 Escalation: billing or payment mutation requires human Go."; CODE=3; return
    fi
  fi

  if [[ "$slow" == *gh* || "$slow" == *terraform* || "$slow" == *kubectl* || "$slow" == *aws* ]]; then
    local re_infra='(gh[[:space:]]+(repo|release)[[:space:]]+delete|terraform[[:space:]]+destroy|kubectl[[:space:]]+delete[[:space:]]+(ns|namespace|cluster|pvc)|aws[[:space:]].*(delete|terminate)-[a-z0-9-]+)'
    if [[ "$s" =~ $re_infra ]]; then
      ZONE="ZONE_2"; DECISION="ESCALATE"; RULE="z2-account-infra-delete"
      REASON="Zone 2 Escalation: account, repo, or live infra deletion requires human Go."; CODE=3; return
    fi
  fi
}

_eval_text "$CMD"
if [[ "$ZONE" == "ZONE_0" && "$CMD" == *[\"\'\\]* ]]; then
  DEOBF="${CMD//\"\"/}"
  DEOBF="${DEOBF//\'\'/}"
  DEOBF="${DEOBF//\"\'/}"
  DEOBF="${DEOBF//\'\"/}"
  DEOBF="${DEOBF//\\/}"
  DEOBF="${DEOBF//\"/ }"
  DEOBF="${DEOBF//\'/ }"
  if [[ "$DEOBF" != "$CMD" ]]; then
    _eval_text "$DEOBF"
  fi
fi

_json_escape() {
  local v="$1"
  v="${v//\\/\\\\}"
  v="${v//\"/\\\"}"
  v="${v//$'\n'/\\n}"
  v="${v//$'\r'/\\r}"
  v="${v//$'\t'/\\t}"
  printf -v "$2" '%s' "$v"
}

_fail_ledger() {
  printf '{"zone":"ZONE_1","decision":"BLOCK","rule_id":"z1-fail-closed-ledger-error","reason":"Fail-closed: audit ledger write failed."}\n'
  exit 2
}

if [[ "${AEGIS_NO_LEDGER:-0}" != "1" && -n "$LEDGER" ]]; then
  LEDGER_DIR="${LEDGER%/*}"
  if [[ "$LEDGER_DIR" != "$LEDGER" && ! -d "$LEDGER_DIR" ]]; then
    mkdir -p -m 700 "$LEDGER_DIR" 2>/dev/null || _fail_ledger
  fi
  TZ=UTC0 printf -v TS '%(%Y-%m-%dT%H:%M:%SZ)T' -1
  n=${#CMD}
  if (( n <= 1024 )); then
    h=1469598103934665603
    for ((i=0; i<n; i++)); do
      printf -v c '%d' "'${CMD:i:1}"
      h=$(( ((h ^ c) * 1099511628211) & 0x7fffffffffffffff ))
    done
    printf -v AHASH 'fnv64:%016x:len%d' "$h" "$n"
  else
    read -r shasum _ < <(printf '%s' "$CMD" | sha256sum 2>/dev/null || printf 'error')
    AHASH="sha256:${shasum}"
  fi
  _json_escape "$AGENT" AGENT_ESC
  _json_escape "$REPO" REPO_ESC
  _json_escape "$REASON" REASON_ESC
  umask 077
  if ! printf '{"timestamp":"%s","agent":"%s","repo":"%s","zone":"%s","rule_id":"%s","action_hash":"%s","decision":"%s","reason":"%s"}\n' \
    "$TS" "$AGENT_ESC" "$REPO_ESC" "$ZONE" "$RULE" "$AHASH" "$DECISION" "$REASON_ESC" >> "$LEDGER" 2>/dev/null; then
    _fail_ledger
  fi
else
  _json_escape "$REASON" REASON_ESC
fi

printf '{"zone":"%s","decision":"%s","rule_id":"%s","reason":"%s"}\n' \
  "$ZONE" "$DECISION" "$RULE" "$REASON_ESC"
exit "$CODE"
