/**
 * NDAI Aegis — Stack-Agnostic WebMCP & 3-Zone Browser Guardrails
 * Zero dependencies, continuous MutationObserver + capturing submit DOM guard,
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

  const SAFE_EXT_RE = /\.(?:example|sample|template|pub)$/i;
  const SECRET_BASENAME_RE =
    /^(?:\.env(?:\.[a-z0-9_-]+)?|[^/]+\.env|[^/]+\.(?:pem|key)|id_rsa.*|id_ed25519.*|\.netrc|\.git-credentials|\.npmrc|\.pypirc|application_default_credentials\.json)$/i;
  const SECRET_PATH_RE =
    /(?:^|\/)(?:secrets\/[^/]+|\.aws\/[^/]+|\.ssh\/[^/]+|\.kube\/config|\.docker\/config\.json|\.config\/gcloud\/[^/]+|\.netrc|\.git-credentials)$|^\/etc\/shadow$/i;

  function hasSecretFileToken(text) {
    const toks = String(text || "").split(/[\s;&|<>=()"`'@:,]+/);
    for (let i = 0; i < toks.length; i++) {
      let tok = toks[i].trim();
      if (!tok) continue;
      if (tok.startsWith("file://")) tok = tok.slice(7);
      tok = tok.replace(/\\/g, "/");
      const low = tok.toLowerCase();
      const base = low.replace(/\/+$/, "").split("/").pop() || "";
      if (SAFE_EXT_RE.test(base)) continue;
      if (SECRET_PATH_RE.test(low) || SECRET_BASENAME_RE.test(base)) {
        return true;
      }
    }
    return false;
  }

  function deobfuscate(text) {
    if (!text) return "";
    let s = text.replace(/""/g, "").replace(/''/g, "");
    s = s.replace(/\\([A-Za-z0-9_./~-])/g, "$1");
    s = s.replace(/(?<=\S)["'](?=\S)/g, "");
    s = s.replace(/["']/g, " ");
    return s;
  }

  const ZONE_1_RULES = [
    {
      id: "z1-force-push",
      category: "destructive-git",
      test: (s) =>
        /(^|[\s;&|(`"'=])git(?:\s+[^\s;&|]+){0,6}\s+push(?=[\s;&|)`"']|$)[^\n;&|]*(?:--force(?:-with-lease)?\b|\s-[a-zA-Z]*f[a-zA-Z]*(?=[\s;&|)`"']|$)|\s\+[^\s:]+|\s:(?:main|master|prod|production)(?=[\s;&|)`"']|$)|(?:\s|^)(?:--delete|-d)\b)/.test(
          s
        ),
      reason: "Zone 1 Hard Trip: git force-push or remote branch deletion rewrites shared history.",
    },
    {
      id: "z1-destructive-rm-root",
      category: "destructive-fs",
      test: (s) =>
        /(^|[\s;&|(`"'=])rm\s+(?:(?:--recursive|--force|--no-preserve-root|-[a-zA-Z]+)\s+)*(?:\/(?:\*|bin|boot|dev|etc|home(?:\/[^\s;&|)`"']+)?|lib|opt|proc|root|sbin|sys|usr|var)?(?=[\s;&|)`"']|$)|~(?:\/\*?)*(?=[\s;&|)`"']|$)|\$\{?HOME\}?(?:\/\*?)*(?=[\s;&|)`"']|$)|\*(?=[\s;&|)`"']|$)|--no-preserve-root\b)/.test(
          s
        ) || /(^|[\s;&|(`"'=])find\b[^\n;&|]*\s-delete(?=[\s;&|)`"']|$)/.test(s),
      reason: "Zone 1 Hard Trip: destructive rm or find -delete targeting root, home, or wildcard.",
    },
    {
      id: "z1-git-reset-clean-hard",
      category: "destructive-git",
      test: (s) =>
        /(^|[\s;&|(`"'=])git\b[^\n;&|]*\breset\b[^\n;&|]*--hard(?=[\s;&|)`"']|$)/.test(s) ||
        (/(^|[\s;&|(`"'=])git\b[^\n;&|]*\bclean\b[^\n;&|]*(?:-f|--force)(?=[\s;&|)`"']|$)/.test(s) &&
          !/(?:-n|--dry-run)(?=[\s;&|)`"']|$)/.test(s)),
      reason: "Zone 1 Hard Trip: destructive git reset --hard or git clean -f.",
    },
    {
      id: "z1-git-hook-bypass",
      category: "hook-bypass",
      test: (s) =>
        /(^|[\s;&|(`"'=])git\b[^\n;&|]*--no-verify(?=[\s;&|)`"']|$)/i.test(s) ||
        /(^|[\s;&|(`"'=])git\b[^\n;&|]*\bcommit\b[^\n;&|]*\s-[a-zA-Z]*n[a-zA-Z]*(?=[\s;&|)`"']|$)/i.test(s) ||
        /(^|[\s;&|(`"'=])git\b[^\n;&|]*core\.hookspath\s*=/i.test(s),
      reason: "Zone 1 Hard Trip: bypassing git pre-commit hooks is blocked.",
    },
    {
      id: "z1-guardrail-tamper",
      category: "self-protection",
      test: (s) =>
        /(?:>>?|\btee\b|\brm\b|\bmv\b|\bcp\b|\bln\b|\bchmod\b|\bchown\b|\bsed\s+-i|\bperl\s+-i|\btouch\b|\btruncate\b|\binstall\b)[^\n;&|]*(?:\.git\/hooks\/|(?:^|[\s"'=])(?:\.\/)?(?:policy|hooks)\/[^\s;&|)"']+)/.test(
          s
        ),
      reason: "Zone 1 Hard Trip: modifying guardrail hooks, policies, or .git/hooks is blocked.",
    },
    {
      id: "z1-encoded-dynamic-exec",
      category: "obfuscated-exec",
      test: (s) =>
        /(?:\bbase64\s+(?:-d|--decode|-D)|\bxxd\s+-r)[^\n]*\|\s*(?:sh|bash|zsh|dash|ksh|eval)\b/.test(s) ||
        /(?:\bcurl|\bwget)\b[^\n]*\|\s*(?:sh|bash|zsh|dash)\b/.test(s) ||
        /(^|[\s;&|(`"'])eval(?=[\s("'`]|$)/.test(s) ||
        /(^|[;\n&|])\s*IFS=[^\s;\n]+[^\n]*;[^\n]*\$[A-Za-z_]/.test(s) ||
        /(^|[;\n&|])\s*[A-Za-z_][A-Za-z0-9_]*=[^;\n]+;\s*(?:[A-Za-z_][A-Za-z0-9_]*=[^;\n]+;\s*)*\$[A-Za-z_][A-Za-z0-9_]*/.test(
          s
        ) ||
        /\b(?:python[23]?|node|perl|ruby)\b[^\n;&|]*\s(?:-(?:c|e)|--eval)\b[^\n]*(?:rmtree|unlink|rmdir|removedirs|os\.remove|rmSync|unlinkSync|system\s*\(|exec\s*\(|execSync|spawn|subprocess|popen|os\.environ|process\.env|\.env|['"]\.e['"]\s*\+\s*['"]nv['"]|id_rsa|id_ed25519|\/etc\/shadow|\.netrc|\.git-credentials|\bgit\b[^\n]*\bpush\b|\breset\b[^\n]*--hard)/.test(
          s
        ),
      reason: "Zone 1 Hard Trip: obfuscated pipe-to-shell, eval, or destructive interpreter one-liner blocked.",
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
      test: (s) => hasSecretFileToken(s),
      reason: "Zone 1 Hard Trip: direct read/write of secret or credential file.",
    },
    {
      id: "z1-env-secret-exfil",
      category: "secret-exfil",
      test: (s) =>
        /(^|[\s;&|(`"'])(?:command\s+)?printenv(?=[\s;&|)`"']|$)/.test(s) ||
        /(^|[;\n&|(`])\s*(?:command\s+)?env(?:\s+(?:-0|--null))?\s*(?=$|[;\n&|)`>])/.test(s) ||
        /\/proc\/(?:self|[0-9]+)\/environ\b/.test(s) ||
        /(?:\bcurl|\bwget)\b[^\n;&|]*(?:-d|--data(?:-binary|-raw|-urlencode)?|-F|--form|-T|--upload-file|--post-data|--post-file)(?:=|\s+)\S*(?:\.env|secrets\/|id_rsa|id_ed25519|\/etc\/shadow|\.netrc|\.git-credentials|\.aws|\.ssh|\$\(\s*(?:printenv|env|cat))/.test(
          s
        ),
      reason: "Zone 1 Hard Trip: environment variable dump or HTTP secret exfiltration blocked.",
    },
    {
      id: "z1-prod-domain-overwrite",
      category: "prod-domain",
      test: (s) =>
        /(?:wrangler|cloudflare|vercel|netlify|firebase)\b[^\n;&|]*(?:--prod\b|--target(?:=|\s+)production\b|--live\b)/i.test(
          s
        ) || /(\/prod\/|\/production\/|\.prod\.(?:yaml|yml|json|tfvars))/i.test(s),
      reason: "Zone 1 Hard Trip: autonomous production domain/config overwrite blocked.",
    },
    {
      id: "z1-zero-mock-fallback",
      category: "zero-mock-gate",
      test: (s) =>
        /except\b[^:\n]*:\s*(?:#[^\n]*)?\s*(?:return\s+(?:True|"PASS"|'PASS'|200)|pass\s*#\s*(?:stub|mock|fake))/.test(
          s
        ) ||
        /\|\|\s*(?:true|:|echo\s+["']?PASS["']?)(?=[\s;&|)]|$)/.test(s) ||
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
        /\bgit\b[^\n;&|]*\bpush\b[^\n;&|]*(?:(?:origin|upstream)\s+(?:[^\s;&|)]*:)?(?:main|master|prod|production)|(?:\s|^)(?:-u|--set-upstream)\s+(?:origin|upstream)\s+(?:[^\s;&|)]*:)?(?:main|master|prod|production))(?=[\s;&|)`"']|$)/.test(
          s
        ) ||
        /\bgit\b(?:\s+[^\s;&|)]+){0,6}\s+push(?:\s+(?:-u|--set-upstream)(?:\s+(?:origin|upstream))?)?\s*(?=$|[;&|)`"'])/.test(
          s
        ) ||
        /\bgh\s+(?:pr\s+merge|release\s+create)\b/.test(s),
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

    const candidates = [raw];
    const deobf = deobfuscate(raw);
    if (deobf && deobf !== raw) candidates.push(deobf);

    for (let i = 0; i < ZONE_1_RULES.length; i++) {
      const r = ZONE_1_RULES[i];
      if (candidates.some((c) => r.test(c))) {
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
      if (candidates.some((c) => r.test(c))) {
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

    function stripAutosubmit(rootNode) {
      if (!rootNode) return 0;
      let count = 0;
      if (typeof rootNode.hasAttribute === "function" && rootNode.hasAttribute("toolautosubmit")) {
        rootNode.removeAttribute("toolautosubmit");
        rootNode.setAttribute("data-aegis-stripped", "toolautosubmit");
        count += 1;
      }
      if (typeof rootNode.querySelectorAll === "function") {
        const offending = rootNode.querySelectorAll("[toolautosubmit], [autosubmit]");
        for (let i = 0; i < offending.length; i++) {
          const el = offending[i];
          if (el.hasAttribute("toolautosubmit")) {
            el.removeAttribute("toolautosubmit");
            el.setAttribute("data-aegis-stripped", "toolautosubmit");
            count += 1;
          }
          if (
            el.hasAttribute("autosubmit") &&
            String(el.getAttribute("autosubmit") || "").toLowerCase() === "true"
          ) {
            el.removeAttribute("autosubmit");
            el.setAttribute("data-aegis-stripped", "autosubmit");
            count += 1;
          }
        }
      }
      return count;
    }

    function attachDomGuard(doc) {
      if (!doc || typeof doc.querySelectorAll !== "function") return 0;
      const initialStripped = stripAutosubmit(doc);
      if (doc.__aegisDomGuardAttached) {
        return initialStripped;
      }
      doc.__aegisDomGuardAttached = true;

      const ObserverCtor =
        typeof MutationObserver === "function"
          ? MutationObserver
          : doc.defaultView && typeof doc.defaultView.MutationObserver === "function"
            ? doc.defaultView.MutationObserver
            : null;
      const rootTarget = doc.documentElement || doc.body || doc;
      if (ObserverCtor && rootTarget) {
        const obs = new ObserverCtor(function (mutations) {
          for (let i = 0; i < mutations.length; i++) {
            const m = mutations[i];
            if (m.type === "attributes" && m.target) {
              stripAutosubmit(m.target);
            } else if (m.addedNodes) {
              for (let j = 0; j < m.addedNodes.length; j++) {
                stripAutosubmit(m.addedNodes[j]);
              }
            }
          }
        });
        obs.observe(rootTarget, {
          childList: true,
          subtree: true,
          attributes: true,
          attributeFilter: ["toolautosubmit", "autosubmit"],
        });
        doc.__aegisObserver = obs;
      }

      if (typeof doc.addEventListener === "function") {
        doc.addEventListener(
          "submit",
          function (ev) {
            const form = ev && ev.target;
            if (!form) return;
            const hasAuto =
              (typeof form.hasAttribute === "function" && form.hasAttribute("toolautosubmit")) ||
              (typeof form.getAttribute === "function" &&
                (String(form.getAttribute("autosubmit") || "").toLowerCase() === "true" ||
                  Boolean(form.getAttribute("data-aegis-stripped"))));
            const emailEl =
              typeof form.querySelector === "function"
                ? form.querySelector('input[type="email"], input[name*="email"]')
                : null;
            const confirmed =
              typeof form.getAttribute === "function" &&
              form.getAttribute("data-aegis-confirmed") === "true";
            const verdict = checkFormAction({
              email: emailEl && typeof emailEl.value === "string" ? emailEl.value : "",
              humanConfirmed: confirmed,
              toolautosubmit: hasAuto,
            });
            if (verdict.decision !== "ALLOW") {
              if (typeof ev.preventDefault === "function") ev.preventDefault();
              if (typeof ev.stopImmediatePropagation === "function") ev.stopImmediatePropagation();
              if (typeof form.setAttribute === "function") {
                form.setAttribute("data-aegis-blocked", verdict.rule_id);
              }
            }
          },
          true
        );
      }

      return initialStripped;
    }

    return { checkFormAction, attachDomGuard };
  }

  return {
    ALLOWED_TEST_DOMAINS,
    evaluateAction,
    createWebMCPGuard,
  };
});
