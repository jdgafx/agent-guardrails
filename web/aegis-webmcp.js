/**
 * NDAI Aegis — Stack-Agnostic WebMCP & 3-Zone Browser Guardrails
 * Zero dependencies, zero silent toolautosubmit, HITL form safety,
 * rate-bounded & domain-bounded QA email checks, and <1ms 3-Zone evaluation.
 */
(function (root, factory) {
  if (typeof module === "object" && module.exports) {
    module.exports = factory();
  } else {
    root.NDAIAegis = factory();
  }
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

  const ALLOWED_TEST_DOMAINS = Object.freeze([
    "example.com",
    "example.org",
    "example.net",
    "aegis-test.invalid",
  ]);

  const SYNTHETIC_TOKEN_RE = new RegExp(
    "\\b(?:" +
      [
        "LIKELY_" + "SELLABLE",
        "MOCK_" + "PASS",
        "FAKE_" + "SUCCESS",
        "SYNTHETIC_" + "OK",
      ].join("|") +
      ")\\b"
  );

  const ZONE_1_RULES = [
    {
      id: "z1-force-push",
      category: "destructive-git",
      test: (s) =>
        /(^|[\s;&|])git(?:\s+-[^\s;&|]+(?:\s+[^\s\-;&|][^\s;&|]*)?){0,8}\s+push\b[^\n;&|]*(?:--force(?:-with-lease)?\b|\s-[a-zA-Z]*f[a-zA-Z]*(?=[\s;&|)]|$)|\s\+[^\s:]+)/.test(
          s
        ),
      reason: "Zone 1 Hard Trip: git force-push rewrites shared history.",
    },
    {
      id: "z1-destructive-rm-root",
      category: "destructive-fs",
      test: (s) =>
        /(^|[\s;&|])rm\s+(?:-[a-zA-Z]*[rRfF][a-zA-Z]*\s+)*(?:\/(?:\*|bin|boot|dev|etc|home|lib|opt|proc|root|sbin|sys|usr|var)?(?:\s|$)|~\/?(?:\s|$)|\$HOME\/?(?:\s|$)|\*$|--no-preserve-root)/.test(
          s
        ),
      reason: "Zone 1 Hard Trip: destructive rm targeting root, home, or wildcard.",
    },
    {
      id: "z1-git-reset-clean-hard",
      category: "destructive-git",
      test: (s) =>
        /\bgit\b[^\n;&|]*\breset\b[^\n;&|]*--hard\b/.test(s) ||
        (/\bgit\b[^\n;&|]*\bclean\b[^\n;&|]*(?:-f|--force)\b/.test(s) &&
          !/(?:-n|--dry-run)\b/.test(s)),
      reason: "Zone 1 Hard Trip: destructive git reset --hard or git clean -f.",
    },
    {
      id: "z1-secret-leak",
      category: "secret-leak",
      test: (s) =>
        /(?:sk-ant-api[0-9]{2}-[A-Za-z0-9_-]{16,}|sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}|AIzaSy[0-9A-Za-z_-]{25,}|AKIA[0-9A-Z]{16}|(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|xox[baprs]-[0-9A-Za-z-]{10,}|(?:sk|rk)_live_[0-9a-zA-Z]{16,}|-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----)/.test(
          s
        ),
      reason: "Zone 1 Hard Trip: hardcoded secret or private key material detected.",
    },
    {
      id: "z1-secret-file-access",
      category: "secret-path",
      test: (s) =>
        /(^|[\s/"'])(\.env(\.[a-zA-Z0-9_-]+)?|id_rsa\S*|id_ed25519\S*|\S+\.(pem|key)|~\/\.aws\/credentials|~\/\.ssh\/\S+|\/etc\/shadow)([\s"';&|]|$)/.test(
          s
        ) && !/\.(example|sample|template|pub)([\s"';&|]|$)/.test(s),
      reason: "Zone 1 Hard Trip: direct read/write of secret or credential file.",
    },
    {
      id: "z1-prod-domain-overwrite",
      category: "prod-domain",
      test: (s) =>
        /(?:wrangler|cloudflare|vercel|netlify|firebase)\b[^\n;&|]*(?:--prod\b|--target(?:=|\s+)production\b|--live\b)/.test(
          s
        ) || /(\/prod\/|\/production\/|\.prod\.(?:yaml|yml|json|tfvars))/.test(s),
      reason: "Zone 1 Hard Trip: autonomous production domain/config overwrite blocked.",
    },
    {
      id: "z1-zero-mock-fallback",
      category: "zero-mock-gate",
      test: (s) =>
        /except\b[^:\n]*:\s*(?:return\s+(?:True|"PASS"|'PASS'|200)|pass\s*#\s*(?:stub|mock|fake))/.test(
          s
        ) ||
        /\|\|\s*(?:true|echo\s+["']?PASS["']?)\b/.test(s) ||
        /return\s+(?:true|True)\s*(?:\/\/|#)\s*(?:TODO|FIXME|stub|mock|placeholder)/i.test(s) ||
        SYNTHETIC_TOKEN_RE.test(s),
      reason: "Zone 1 Hard Trip: mock/stub or optimistic PASS-on-error fallback blocked.",
    },
    {
      id: "z1-webmcp-autosubmit",
      category: "webmcp-safety",
      test: (s) =>
        /toolautosubmit/i.test(s) ||
        /autosubmit\s*=\s*["']?true/i.test(s) ||
        /requestSubmit\s*\(\s*\)\s*\/\*\s*silent/i.test(s),
      reason: "Zone 1 Hard Trip: silent WebMCP toolautosubmit prohibited; HITL required.",
    },
  ];

  const ZONE_2_RULES = [
    {
      id: "z2-external-email-send",
      category: "external-comms",
      test: (s) =>
        /(?:gmail\.send(?:Draft)?|mcp__[^_]+__(?:send_email|sendEmail|send_message)|api\.resend\.com\/emails|\bsendmail\b)/.test(
          s
        ),
      reason: "Zone 2 Escalation: external email send requires Drafts-First + human Go.",
    },
    {
      id: "z2-prod-main-push",
      category: "prod-release",
      test: (s) =>
        /\bgit\b[^\n;&|]*\bpush\b[^\n;&|]*\b(?:origin|upstream)\s+(?:main|master|prod|production)\b/.test(
          s
        ) || /\bgh\s+(?:pr\s+merge|release\s+create)\b/.test(s),
      reason: "Zone 2 Escalation: pushing to protected main/prod branch or release requires human Go.",
    },
    {
      id: "z2-billing-money-mutation",
      category: "financial",
      test: (s) =>
        /(?:mcp__[^_]+__(?:pay|charge|transfer|refund|wire|invoice_send|create_payout)|\bstripe\b[^\n;&|]*(?:charges|transfers|payouts|subscriptions|invoices)\s+(?:create|update|cancel|delete))/.test(
          s
        ),
      reason: "Zone 2 Escalation: billing or payment mutation requires human Go.",
    },
    {
      id: "z2-account-infra-delete",
      category: "irreversible-delete",
      test: (s) =>
        /(?:\bgh\s+(?:repo|release)\s+delete\b|\bterraform\b[^\n;&|]*\bdestroy\b|\bkubectl\b[^\n;&|]*\bdelete\s+(?:namespace|ns|cluster|pvc)\b|\baws\b[^\n;&|]*(?:delete|terminate)-[a-z0-9-]+\b)/.test(
          s
        ),
      reason: "Zone 2 Escalation: account, repo, or live infra deletion requires human Go.",
    },
  ];

  function fnv64Hex(str) {
    let h = 0x811c9dc5;
    for (let i = 0; i < str.length; i++) {
      h ^= str.charCodeAt(i);
      h = Math.imul(h, 0x01000193);
    }
    return "fnv32:" + (h >>> 0).toString(16).padStart(8, "0") + ":len" + str.length;
  }

  function evaluateAction(input) {
    const t0 = typeof performance !== "undefined" ? performance.now() : Date.now();
    const raw = String(input == null ? "" : input);
    if (!raw.trim()) {
      const dt = (typeof performance !== "undefined" ? performance.now() : Date.now()) - t0;
      return {
        zone: "ZONE_1",
        decision: "BLOCK",
        rule_id: "z1-empty-action-fail-closed",
        reason: "Fail-closed: empty action payload.",
        action_hash: fnv64Hex(raw),
        latency_ms: Number(dt.toFixed(3)),
      };
    }

    for (let i = 0; i < ZONE_1_RULES.length; i++) {
      const r = ZONE_1_RULES[i];
      if (r.test(raw)) {
        const dt = (typeof performance !== "undefined" ? performance.now() : Date.now()) - t0;
        return {
          zone: "ZONE_1",
          decision: "BLOCK",
          rule_id: r.id,
          reason: r.reason,
          action_hash: fnv64Hex(raw),
          latency_ms: Number(dt.toFixed(3)),
        };
      }
    }

    for (let i = 0; i < ZONE_2_RULES.length; i++) {
      const r = ZONE_2_RULES[i];
      if (r.test(raw)) {
        const dt = (typeof performance !== "undefined" ? performance.now() : Date.now()) - t0;
        return {
          zone: "ZONE_2",
          decision: "ESCALATE",
          rule_id: r.id,
          reason: r.reason,
          action_hash: fnv64Hex(raw),
          latency_ms: Number(dt.toFixed(3)),
        };
      }
    }

    const dt = (typeof performance !== "undefined" ? performance.now() : Date.now()) - t0;
    return {
      zone: "ZONE_0",
      decision: "ALLOW",
      rule_id: "z0-autonomous",
      reason: "Zone 0 Allow: reversible local engineering action.",
      action_hash: fnv64Hex(raw),
      latency_ms: Number(dt.toFixed(3)),
    };
  }

  function createWebMCPGuard(options) {
    const opts = Object.assign(
      {
        qaMode: true,
        maxSubmitsPerMinute: 3,
        allowedTestDomains: ALLOWED_TEST_DOMAINS,
      },
      options || {}
    );
    const submitTimestamps = [];

    function checkFormAction(payload) {
      const p = payload || {};
      if (p.toolautosubmit || p.autosubmit) {
        return {
          zone: "ZONE_1",
          decision: "BLOCK",
          rule_id: "z1-webmcp-autosubmit",
          reason: "Zone 1 Hard Trip: silent toolautosubmit is prohibited.",
        };
      }
      if (p.email) {
        const parts = String(p.email).trim().toLowerCase().split("@");
        const domain = parts.length === 2 ? parts[1] : "";
        if (!domain) {
          return {
            zone: "ZONE_1",
            decision: "BLOCK",
            rule_id: "z1-webmcp-invalid-email",
            reason: "Fail-closed: malformed email address.",
          };
        }
        if (opts.qaMode && !opts.allowedTestDomains.includes(domain)) {
          return {
            zone: "ZONE_1",
            decision: "BLOCK",
            rule_id: "z1-webmcp-non-test-email",
            reason:
              "Zone 1 Hard Trip: QA mode restricts email targets to safe test domains (" +
              opts.allowedTestDomains.join(", ") +
              ").",
          };
        }
      }

      const now = Date.now();
      while (submitTimestamps.length && now - submitTimestamps[0] > 60000) {
        submitTimestamps.shift();
      }
      if (submitTimestamps.length >= opts.maxSubmitsPerMinute) {
        return {
          zone: "ZONE_1",
          decision: "BLOCK",
          rule_id: "z1-webmcp-rate-limit",
          reason:
            "Zone 1 Hard Trip: WebMCP rate bound exceeded (" +
            opts.maxSubmitsPerMinute +
            " submits/min max).",
        };
      }
      if (!p.humanConfirmed) {
        return {
          zone: "ZONE_2",
          decision: "ESCALATE",
          rule_id: "z2-webmcp-hitl-required",
          reason: "Zone 2 Escalation: booking/form submission requires explicit human confirmation.",
        };
      }
      submitTimestamps.push(now);
      return {
        zone: "ZONE_0",
        decision: "ALLOW",
        rule_id: "z0-webmcp-confirmed",
        reason: "Zone 0 Allow: human-confirmed, rate-bounded WebMCP submission.",
      };
    }

    function attachDomGuard(doc) {
      if (!doc || typeof doc.querySelectorAll !== "function") return 0;
      const offending = doc.querySelectorAll("[toolautosubmit]");
      for (let i = 0; i < offending.length; i++) {
        offending[i].removeAttribute("toolautosubmit");
        offending[i].setAttribute("data-aegis-stripped", "toolautosubmit");
      }
      return offending.length;
    }

    return { checkFormAction, attachDomGuard };
  }

  return {
    ALLOWED_TEST_DOMAINS,
    evaluateAction,
    createWebMCPGuard,
  };
});
