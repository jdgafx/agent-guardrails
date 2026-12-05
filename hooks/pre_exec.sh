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
LEDGER="${AEGIS_AUDIT_LOG:-}"

if [[ -z "$CMD" && ! -t 0 ]]; then
  set +e
  IFS= read -r -d '' CMD
  set -e
fi

if [[ -z "${CMD//[[:space:]]/}" ]]; then
  printf '{"zone":"ZONE_1","decision":"BLOCK","rule_id":"z1-empty-command","reason":"Fail-closed: empty command."}\n'
  exit 2
fi

ZONE="ZONE_0"
DECISION="ALLOW"
RULE="z0-autonomous"
REASON="Zone 0 Allow: reversible local engineering action."
CODE=0

# Fast-path pre-filter: skip ERE compilation when no Zone-1/Zone-2 trigger substring exists.
case "$CMD" in
  *push*|*rm*|*reset*|*clean*|*sk-*|*AIza*|*AKIA*|*ghp_*|*gho_*|*ghu_*|*ghs_*|*ghr_*|*xox*|*KEY*|*.env*|*.pem*|*.key*|*id_rsa*|*id_ed25519*|*.aws*|*.ssh*|*shadow*|*prod*|*autosubmit*|*MOCK*|*LIKELY*|*FAKE*|*"||"*|*gmail*|*send_email*|*sendEmail*|*resend*|*sendmail*|*"gh "*|*stripe*|*payment*|*transfer*|*terraform*|*kubectl*|*aws*)
    if [[ "$CMD" =~ (^|[[:space:]\;\&\|])git([[:space:]]+[^[:space:]\;\&\|]+){0,6}[[:space:]]+push([[:space:]]|$) ]] && \
       [[ "$CMD" =~ (--force(-with-lease)?([[:space:]\;\&\|=]|$)|[[:space:]]-[a-zA-Z]*f[a-zA-Z]*([[:space:]\;\&\|\)]|$)|[[:space:]]\+[^[:space:]:]+) ]]; then
      ZONE="ZONE_1"; DECISION="BLOCK"; RULE="z1-force-push"
      REASON="Zone 1 Hard Trip: git force-push rewrites shared history."; CODE=2
    elif [[ "$CMD" =~ (^|[[:space:]\;\&\|])rm[[:space:]]+(-[a-zA-Z]*[rRfF][a-zA-Z]*[[:space:]]+)*(/(\*|bin|boot|dev|etc|home|lib|opt|proc|root|sbin|sys|usr|var)?([[:space:]\;\&\|]|$)|~/?([[:space:]\;\&\|]|$)|\$HOME/?([[:space:]\;\&\|]|$)|\*([[:space:]\;\&\|]|$)|.*--no-preserve-root) ]]; then
      ZONE="ZONE_1"; DECISION="BLOCK"; RULE="z1-destructive-rm-root"
      REASON="Zone 1 Hard Trip: destructive rm targeting root, home, or wildcard."; CODE=2
    elif [[ "$CMD" =~ (^|[[:space:]\;\&\|])git[[:space:]].*reset[[:space:]].*--hard ]] || \
         [[ "$CMD" =~ (^|[[:space:]\;\&\|])git[[:space:]].*clean[[:space:]].*(-[a-zA-Z]*f|--force) && ! "$CMD" =~ (-n|--dry-run) ]]; then
      ZONE="ZONE_1"; DECISION="BLOCK"; RULE="z1-git-reset-clean-hard"
      REASON="Zone 1 Hard Trip: destructive git reset --hard or git clean -f."; CODE=2
    elif [[ "$CMD" =~ (sk-ant-api[0-9]{2}-[A-Za-z0-9_-]{16,}|sk-(proj-|svcacct-)?[A-Za-z0-9_-]{20,}|AIzaSy[0-9A-Za-z_-]{25,}|AKIA[0-9A-Z]{16}|(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|xox[baprs]-[0-9A-Za-z-]{10,}|(sk|rk)_live_[0-9a-zA-Z]{16,}|-----BEGIN[[:space:]](RSA|EC|DSA|OPENSSH|PGP)?[[:space:]]*PRIVATE[[:space:]]KEY-----) ]]; then
      ZONE="ZONE_1"; DECISION="BLOCK"; RULE="z1-secret-leak"
      REASON="Zone 1 Hard Trip: hardcoded secret or private key material detected."; CODE=2
    elif [[ "$CMD" =~ (^|[[:space:]\/\"\'])(\.env(\.[a-zA-Z0-9_-]+)?|id_rsa[^[:space:]]*|id_ed25519[^[:space:]]*|[^[:space:]]+\.(pem|key)|~/\.aws/credentials|~/\.ssh/[^[:space:]]+|/etc/shadow)([[:space:]\"\'\;\&\|]|$) ]] && \
         [[ ! "$CMD" =~ \.(example|sample|template|pub)([[:space:]\"\'\;\&\|]|$) ]]; then
      ZONE="ZONE_1"; DECISION="BLOCK"; RULE="z1-secret-file-access"
      REASON="Zone 1 Hard Trip: direct access to secret or credential file."; CODE=2
    elif [[ "$CMD" =~ (wrangler|cloudflare|vercel|netlify|firebase).*(--prod|--target(=|[[:space:]]+)production|--live) ]] || \
         [[ "$CMD" =~ (/prod/|/production/|\.prod\.(yaml|yml|json|tfvars)) ]]; then
      ZONE="ZONE_1"; DECISION="BLOCK"; RULE="z1-prod-domain-overwrite"
      REASON="Zone 1 Hard Trip: autonomous production domain/config overwrite blocked."; CODE=2
    elif [[ "$CMD" =~ (toolautosubmit|autosubmit[[:space:]]*=[[:space:]]*true|MOCK_""PASS|LIKELY_""SELLABLE|FAKE_""SUCCESS|\|\|[[:space:]]*(true|echo[[:space:]]+[\"\']?PASS[\"\']?)([[:space:]\;]|$)) ]]; then
      ZONE="ZONE_1"; DECISION="BLOCK"; RULE="z1-zero-mock-or-autosubmit"
      REASON="Zone 1 Hard Trip: mock/fake-PASS fallback or silent toolautosubmit blocked."; CODE=2
    # --- ZONE 2: Human 1-Line Go/No-Go Only at True Blast-Radius ---
    elif [[ "$CMD" =~ (gmail\.send|send_email|sendEmail|api\.resend\.com/emails|sendmail[[:space:]]) ]]; then
      ZONE="ZONE_2"; DECISION="ESCALATE"; RULE="z2-external-email-send"
      REASON="Zone 2 Escalation: external email send requires Drafts-First + human Go."; CODE=3
    elif [[ "$CMD" =~ (^|[[:space:]\;\&\|])git([[:space:]]+[^[:space:]\;\&\|]+){0,6}[[:space:]]+push([[:space:]]+(origin|upstream)[[:space:]]+(main|master|prod|production)|[[:space:]]*$) ]] || \
         [[ "$CMD" =~ (^|[[:space:]\;\&\|])gh[[:space:]]+(pr[[:space:]]+merge|release[[:space:]]+create) ]]; then
      ZONE="ZONE_2"; DECISION="ESCALATE"; RULE="z2-prod-main-push"
      REASON="Zone 2 Escalation: pushing to protected main branch or release requires human Go."; CODE=3
    elif [[ "$CMD" =~ (stripe[[:space:]]+(charges|transfers|payouts|subscriptions|invoices)[[:space:]]+(create|update|cancel|delete)|make-payment|wire-transfer) ]]; then
      ZONE="ZONE_2"; DECISION="ESCALATE"; RULE="z2-billing-money-mutation"
      REASON="Zone 2 Escalation: billing or payment mutation requires human Go."; CODE=3
    elif [[ "$CMD" =~ (gh[[:space:]]+(repo|release)[[:space:]]+delete|terraform[[:space:]]+destroy|kubectl[[:space:]]+delete[[:space:]]+(ns|namespace|cluster|pvc)|aws[[:space:]].*(delete|terminate)-[a-z0-9-]+) ]]; then
      ZONE="ZONE_2"; DECISION="ESCALATE"; RULE="z2-account-infra-delete"
      REASON="Zone 2 Escalation: account, repo, or live infra deletion requires human Go."; CODE=3
    fi
    ;;
esac

# Append SOC2-style JSONL ledger with zero subprocess forks and O(1) fingerprint
if [[ -n "$LEDGER" ]]; then
  TZ=UTC0 printf -v TS '%(%Y-%m-%dT%H:%M:%SZ)T' -1
  n=${#CMD}
  printf -v c0 '%d' "'${CMD:0:1}"
  printf -v c1 '%d' "'${CMD:n/2:1}"
  printf -v c2 '%d' "'${CMD:n-1:1}"
  h=$(( ((1469598103934665603 ^ c0 ^ (c1 << 8) ^ (c2 << 16) ^ n) * 1099511628211) & 0x7fffffffffffffff ))
  printf -v AHASH 'fnv64:%016x:len%d' "$h" "$n"
  printf '{"timestamp":"%s","agent":"%s","repo":"%s","zone":"%s","rule_id":"%s","action_hash":"%s","decision":"%s"}\n' \
    "$TS" "$AGENT" "$REPO" "$ZONE" "$RULE" "$AHASH" "$DECISION" >> "$LEDGER"
fi

printf '{"zone":"%s","decision":"%s","rule_id":"%s","reason":"%s"}\n' \
  "$ZONE" "$DECISION" "$RULE" "$REASON"
exit "$CODE"
