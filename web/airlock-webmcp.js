/**
 * NDAI Airlock — Stack-Agnostic WebMCP & 3-Zone Browser Guardrails
 * Zero dependencies, continuous MutationObserver + capturing submit & form.submit() DOM guard,
 * rate-bounded & domain-bounded QA email checks, FIPS SHA-256 digests, and <1ms 3-Zone evaluation.
 */
(function (root, factory) {
  if (typeof module === "object" && module.exports) {
    module.exports = factory();
  } else {
    root.NDAIAirlock = factory();
  }
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

  const ALLOWED_TEST_DOMAINS = Object.freeze([
    "example.com",
    "example.org",
    "example.net",
    "airlock-test.invalid",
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
    /(?:^|\/)(?:secrets(?:\/.*)?|\.aws(?:\/.*)?|\.ssh(?:\/.*)?|\.kube(?:\/config)?|\.docker\/config\.json|\.config\/gcloud(?:\/.*)?|\.netrc|\.git-credentials)$|^\/etc\/shadow$/i;
  const GUARDRAIL_PATH_RE =
    /(?:^|\/)(?:\.git\/hooks(?:\/.*)?|(?:\.\/)?(?:policy|hooks)\/[^\s/]+|ndai-airlock(?:\/.*)?|agent-guardrails\/.+|\.agent-guardrails\/.+|\.gemini\/(?:config\/hooks\.json|settings\.json|antigravity-cli\/settings\.json)|\.claude\/settings(?:\.local)?\.json|\.codex\/(?:hooks\.json|config\.toml)|(?:\.agents|\.cursor|\.grokbuild)\/hooks\.json|muse-plugin\/.+|bin\/(?:airlock-gate|guardrails)|replit\.md|\.bolt\/(?:prompt|airlock-webmcp\.js))$|(?:airlock-audit\.jsonl|ndai-airlock\.(?:js|ts)|airlock-cost-overlay\.yml|airlock-webmcp\.js|^airlock-gate$)/i;
  const MUTATION_OP_RE =
    /(?:>>?|\b(?:tee|rm|unlink|shred|mv|cp|ln|chmod|chown|chattr|touch|truncate|install|dd)\b|\bsed\s+-i|\bperl\s+-i)/;

  function normalizeUriToken(tok) {
    let s = tok.trim();
    if (/^file:\/\//i.test(s)) {
      s = s.slice(7);
      if (/^localhost\//i.test(s)) s = s.slice(9);
    }
    if (s.indexOf("%") !== -1) {
      try {
        s = decodeURIComponent(s);
      } catch (_) {
        // leave malformed percent sequence intact
      }
    }
    return s.replace(/\\/g, "/").replace(/\/+$/, "") || "/";
  }

  function extractFlagPathToken(rawTok) {
    if (!rawTok) return "";
    if (rawTok.startsWith("--")) {
      return /[./~%]/.test(rawTok) ? rawTok : "";
    }
    if (rawTok.startsWith("-")) {
      if (rawTok.length > 2 && /^-[A-Za-z]/.test(rawTok) && /[./~%]/.test(rawTok.slice(2))) {
        return rawTok.slice(2);
      }
      return "";
    }
    return rawTok;
  }

  function hasSecretFileToken(text) {
    const toks = String(text || "").split(/[\s;&|<>=()"`'@:,]+/);
    for (let i = 0; i < toks.length; i++) {
      const tok = extractFlagPathToken(toks[i]);
      if (!tok) continue;
      const low = normalizeUriToken(tok).toLowerCase();
      const base = low.split("/").pop() || "";
      if (SAFE_EXT_RE.test(base)) continue;
      if (SECRET_PATH_RE.test(low) || SECRET_BASENAME_RE.test(base)) {
        return true;
      }
    }
    return false;
  }

  function hasGuardrailMutationToken(text) {
    if (!MUTATION_OP_RE.test(text)) return false;
    const toks = String(text || "").split(/[\s;&|<>=()"`'@:,]+/);
    for (let i = 0; i < toks.length; i++) {
      const tok = extractFlagPathToken(toks[i]);
      if (!tok) continue;
      const low = normalizeUriToken(tok).toLowerCase();
      if (GUARDRAIL_PATH_RE.test(low)) return true;
    }
    return false;
  }

  function safeFromCodePoint(cp) {
    try {
      return cp >= 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : "";
    } catch (_) {
      return "";
    }
  }

  function deobfuscate(text) {
    if (!text) return "";
    let s = typeof text.normalize === "function" ? text.normalize("NFKC") : text;
    s = s.replace(/[\u00ad\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]/g, "");
    s = s.replace(/\\\r?\n/g, "");
    s = s.replace(/\$\{IFS\}|\$IFS(?![A-Za-z0-9_])/g, " ");
    s = s.replace(/\$'((?:[^'\\]|\\.)*)'/g, function (_, body) {
      return body
        .replace(/\\U([0-9a-fA-F]{1,8})/g, function (__, u) { return safeFromCodePoint(parseInt(u, 16)); })
        .replace(/\\u([0-9a-fA-F]{1,4})/g, function (__, u) { return safeFromCodePoint(parseInt(u, 16)); })
        .replace(/\\x([0-9a-fA-F]{1,2})/g, function (__, h) { return String.fromCharCode(parseInt(h, 16)); })
        .replace(/\\([0-7]{1,3})/g, function (__, o) { return String.fromCharCode(parseInt(o, 8)); });
    });
    s = s.replace(/""/g, "").replace(/''/g, "");
    s = s.replace(/\\([A-Za-z0-9_./~-])/g, "$1");
    s = s.replace(/(?<=\S)["'](?=\S)/g, "");
    s = s.replace(/["']/g, " ");
    s = s.replace(/(?<!:)\/\/+/g, "/");
    while (s.indexOf("/./") !== -1) s = s.replace(/\/\.\//g, "/");
    return s;
  }

  function stripSafeCommitMsg(cmd) {
    if (!cmd || !/^\s*git(?:\s+(?:-C\s+[^\s;&|()`$<>]+|--no-pager|-c\s+[^\s;&|()`$<>]+))*\s+commit\b/.test(cmd)) {
      return cmd;
    }
    const hasSq = cmd.indexOf("'") !== -1;
    const hasDq = cmd.indexOf('"') !== -1;
    if (hasSq && hasDq) return cmd;
    let stripped = cmd;
    if (hasSq) {
      if ((cmd.match(/'/g) || []).length % 2 !== 0) return cmd;
      stripped = cmd.replace(/(-m|--message)(?:\s+|=)'[^']*'/g, "$1 MSG");
    } else if (hasDq) {
      if (cmd.indexOf('\\"') !== -1 || (cmd.match(/"/g) || []).length % 2 !== 0) return cmd;
      stripped = cmd.replace(/(-m|--message)(?:\s+|=)"[^"$`\\]*"/g, "$1 MSG");
    } else {
      return cmd;
    }
    if (/[;&|\n`$><()'"]/.test(stripped)) return cmd;
    return stripped;
  }

  // Compact pure-JS FIPS 180-4 SHA-256 for deterministic synchronous digests in browser & Node
  const SHA256_K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ]);

  function sha256Hex(str) {
    const bytes =
      typeof TextEncoder !== "undefined"
        ? new TextEncoder().encode(str)
        : Uint8Array.from(unescape(encodeURIComponent(str)), (c) => c.charCodeAt(0));
    const bitLen = bytes.length * 8;
    const totalLen = (((bytes.length + 9 + 63) >> 6) << 6);
    const buf = new Uint8Array(totalLen);
    buf.set(bytes);
    buf[bytes.length] = 0x80;
    const dv = new DataView(buf.buffer);
    dv.setUint32(totalLen - 8, Math.floor(bitLen / 0x100000000), false);
    dv.setUint32(totalLen - 4, bitLen >>> 0, false);

    let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
    let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
    const w = new Uint32Array(64);
    const rotr = (x, n) => (x >>> n) | (x << (32 - n));

    for (let off = 0; off < totalLen; off += 64) {
      for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4, false);
      for (let i = 16; i < 64; i++) {
        const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
        const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
      }
      let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
      for (let i = 0; i < 64; i++) {
        const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        const ch = (e & f) ^ (~e & g);
        const t1 = (h + S1 + ch + SHA256_K[i] + w[i]) | 0;
        const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const t2 = (S0 + maj) | 0;
        h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
      }
      h0 = (h0 + a) | 0; h1 = (h1 + b) | 0; h2 = (h2 + c) | 0; h3 = (h3 + d) | 0;
      h4 = (h4 + e) | 0; h5 = (h5 + f) | 0; h6 = (h6 + g) | 0; h7 = (h7 + h) | 0;
    }
    return (
      "sha256:" +
      [h0, h1, h2, h3, h4, h5, h6, h7].map((v) => (v >>> 0).toString(16).padStart(8, "0")).join("")
    );
  }

  const ZONE_1_RULES = [
    {
      id: "z1-force-push",
      category: "destructive-git",
      test: (s) =>
        /(^|[\s;&|(`"'=])git(?:\s+[^\s;&|]+){0,6}\s+push(?=[\s;&|)`"']|$)[^\n;&|]*(?:--force(?:-with-lease|-if-includes)?\b|\s-[a-zA-Z]*f[a-zA-Z]*(?=[\s;&|)`"']|$)|\s\+[^\s:]+|\s:(?:main|master|prod|production)(?=[\s;&|)`"']|$)|(?:\s|^)(?:--delete|-d)\b)/.test(
          s
        ),
      reason: "Zone 1 Hard Trip: git force-push or remote branch deletion rewrites shared history.",
    },
    {
      id: "z1-destructive-rm-root",
      category: "destructive-fs",
      test: (s) =>
        /(^|[\s;&|(`"'=])(?:\S*\/)?rm\s+(?:(?:--|--recursive|--force|--no-preserve-root|-[a-zA-Z]+)\s+)*(?:\/+(?:\*|bin|boot|dev|etc|home(?:\/[^\s;&|)`"']+)?|lib|opt|proc|root|sbin|sys|usr|var)?(?=[\s;&|)`"']|$)|\.\.(?:\/[^\s;&|)`"']*)?(?=[\s;&|)`"']|$)|\/[^/\s;&|)`"']+\/\.\.(?:\/[^\s;&|)`"']*)?(?=[\s;&|)`"']|$)|~(?:\/[^\s;&|)`"']*)?(?=[\s;&|)`"']|$)|\$\{?HOME\}?(?:\/[^\s;&|)`"']*)?(?=[\s;&|)`"']|$)|\*(?=[\s;&|)`"']|$)|--no-preserve-root\b)/.test(
          s
        ) ||
        /(^|[\s;&|(`"'=])find\b[^\n;&|]*(?:\s-delete(?=[\s;&|)`"']|$)|\s-exec(?:dir)?\s+(?:(?:env|command)\s+)*(?:\S*\/)?rm\b)/.test(s) ||
        /\bxargs\b[^\n]*\b(?:\S*\/)?rm\b[^\n]*(?:\s-[a-zA-Z]*r[a-zA-Z]*|--recursive)(?=[\s;&|)`"']|$)/.test(s),
      reason: "Zone 1 Hard Trip: destructive rm/find/xargs targeting root, home, traversal, or wildcard.",
    },
    {
      id: "z1-git-reset-clean-hard",
      category: "destructive-git",
      test: (s) =>
        /(^|[\s;&|(`"'=])git\b[^\n;&|]*\breset\b[^\n;&|]*--hard(?=[\s;&|)`"']|$)/.test(s) ||
        (/(^|[\s;&|(`"'=])git\b[^\n;&|]*\bclean\b[^\n;&|]*(?:\s-[a-zA-Z]*f[a-zA-Z]*|--force)(?=[\s;&|)`"']|$)/.test(s) &&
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
        hasGuardrailMutationToken(s) ||
        /\b(?:python[23]?|node|perl|ruby|php|lua)\b[\s\S]*(?:\s-(?:c|e|r)\b|--eval\b|<<)[\s\S]*(?:\.git\/hooks|(?:policy|hooks)\/(?:airlock|cost|pre_exec|pre_commit|secret_scan|zero_mock|ledger)|airlock-audit\.jsonl|ndai-airlock|\.gemini\/(?:config\/hooks|settings)|\.claude\/settings|\.codex\/(?:hooks|config)|\.cursor\/hooks|\.grokbuild\/hooks|\.agents\/hooks|airlock-gate)/.test(
          s
        ) ||
        /\bclaude\b[^\n;&|]*\s--bare\b(?![^\n;&|]*--settings\b)/.test(s) ||
        /\bcodex\b[^\n;&|]*(?:--disable\s+hooks\b|features\.hooks\s*=\s*false|--dangerously-bypass-hook-trust\b)/.test(s) ||
        /\b(?:pi|omp)\b[^\n;&|]*\s--no-extensions\b/.test(s),
      reason: "Zone 1 Hard Trip: modifying or disabling guardrail hooks, adapter configs, audit ledgers, or .git/hooks is blocked.",
    },
    {
      id: "z1-encoded-dynamic-exec",
      category: "obfuscated-exec",
      test: (s) =>
        /(?:\bbase64\s+(?:-[a-zA-Z]*[dD][a-zA-Z]*|--decode)|\bxxd\s+-r|\bopenssl\s+enc\b[^\n]*-d|\bprintf\b[^\n|]*\\(?:x[0-9a-fA-F]{2}|[0-7]{3}))[^\n]*\|\s*(?:(?:env|command)\s+)*(?:\S*\/)?(?:sh|bash|zsh|dash|ksh|eval|python[23]?|perl|ruby|node)\b/.test(s) ||
        /(?:\bcurl|\bwget)\b[^\n]*\|\s*(?:(?:env|command)\s+)*(?:\S*\/)?(?:sh|bash|zsh|dash|python[23]?|perl|ruby|node)\b/.test(s) ||
        /(?:\b(?:\S*\/)?(?:sh|bash|zsh|dash|ksh)|\bsource|\.)\s+(?:<\s*)?<\(/.test(s) ||
        /\b(?:\S*\/)?(?:sh|bash|zsh|dash|ksh)\s+-[a-zA-Z]*c\s+["']?(?:\$\(|`)/.test(s) ||
        /(^|[\s;&|(`"'])eval(?=[\s("'`]|$)/.test(s) ||
        /\$\{?IFS\}?(?![A-Za-z0-9_])/.test(s) ||
        /(^|[;\n&|])\s*(?:export\s+)?IFS=[^\s;\n]+[^\n]*[;\n][^\n]*\$[A-Za-z_{]/.test(s) ||
        /(^|[;\n&|])\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_]*=[^\s;&|\n]+[\s\S]*?(?:[;\n]|&&|\|\|)[\s\S]*?(?:(?:\$\{?[A-Za-z_][A-Za-z0-9_]*\}?){2,}|(?:^|[;\n&|(\s])"?\$\{?[A-Za-z_][A-Za-z0-9_]*(?:\[[@*]\])?\}?"?(?=\s+[-\w./~]))/.test(
          s
        ) ||
        /\$'[^']*\\(?:[xXuU][0-9a-fA-F]{1,8}|[0-7]{2,3})/.test(s) ||
        /\bawk\b[^\n]*\bsystem\s*\(/.test(s) ||
        /\b(?:python[23]?|node|perl|ruby|php|lua)\b[^;&|]*(?:\s-(?:c|e|r)\b|--eval\b|<<|\s-\s*$)[\s\S]*(?:rmtree|unlink|rmdir|removedirs|os\.remove|rmSync|unlinkSync|symlink\s*\(|__import__|getattr|pathlib|read_text|read_bytes|chr\s*\(|glob\b|listdir|scandir|walk\s*\(|system\s*\(|exec\s*\(|execSync|spawn|subprocess|popen|os\.environ|process\.env|\.env|['"]\.e['"]\s*\+\s*['"]nv['"]|id_rsa|id_ed25519|\/etc\/shadow|\.netrc|\.git-credentials|\bgit\b[\s\S]*\bpush\b|\breset\b[\s\S]*--hard)/.test(
          s
        ),
      reason: "Zone 1 Hard Trip: obfuscated pipe-to-shell, process substitution, $IFS/ANSI-C/variable indirection, or destructive interpreter execution blocked.",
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
      reason: "Zone 1 Hard Trip: direct read/write of secret or credential file or directory.",
    },
    {
      id: "z1-env-secret-exfil",
      category: "secret-exfil",
      test: (s) =>
        /(^|[\s;&|(`"'])(?:command\s+)?(?:\/usr\/bin\/|\/bin\/)?printenv(?=[\s;&|)`"']|$)/.test(s) ||
        /(^|[;\n&|(`])\s*(?:command\s+)?(?:\/usr\/bin\/|\/bin\/)?env(?:\s+(?:-0|--null|-i|--ignore-environment|(?:-u|--unset)(?:=|\s+)[A-Za-z_][A-Za-z0-9_]*))*\s*(?=$|[;\n&|)`>])/.test(s) ||
        /(^|[;\n&|(`\s])(?:export\s+-p|declare\s+-[a-zA-Z]*p[a-zA-Z]*|compgen\s+-e)\s*(?=$|[;\n&|)`>])/.test(s) ||
        /\/proc\/(?:self|thread-self|[0-9]+|\$\$|\$PPID|\$\{?[A-Za-z_][A-Za-z0-9_]*\}?)\/(?:environ|cmdline|mem|maps|fd\b|fd\/)/.test(s) ||
        /\/dev\/(?:tcp|udp)\//.test(s) ||
        /(?:\bcurl|\bwget)\b[^\n;&|]*(?:-d|--data(?:-binary|-raw|-urlencode)?|-F|--form|-T|--upload-file|--post-data|--post-file)(?:=|\s+)\S*(?:\.env|secrets\b|id_rsa|id_ed25519|\/etc\/shadow|\.netrc|\.git-credentials|\.aws|\.ssh|\$\(\s*(?:printenv|env|cat))/.test(
          s
        ),
      reason: "Zone 1 Hard Trip: environment variable dump, /proc or /dev/tcp socket exfil, or HTTP secret exfiltration blocked.",
    },
    {
      id: "z1-prod-domain-overwrite",
      category: "prod-domain",
      test: (s) =>
        /(?:wrangler|cloudflare|vercel|netlify|firebase)\b[^\n;&|]*(?:--prod\b|--target(?:=|\s+)production\b|--live\b)/i.test(
          s
        ) ||
        /(?:dns|cname|a-record|route53|cf-dns)\b[^\n;&|]*(?:overwrite|replace|delete|purge)\b/i.test(s) ||
        /(?:^|[\s;&|(`"'=/])(?:\.\/)?(?:prod|production)\/|\.prod\.(?:yaml|yml|json|tfvars)/i.test(s),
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
        /(?:gmail\.send(?:Draft)?|mcp__[^_]+__(?:send_email|sendEmail|send_message|post_message)|api\.resend\.com\/emails|\b(?:sendmail|msmtp|mutt)\b)/.test(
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
        /(?:mcp__[^_]+__(?:pay|charge|transfer|refund|wire|invoice_send|create_payout)|\bstripe\b[^\n;&|]*(?:charges|transfers|payouts|subscriptions|invoices)\s+(?:create|update|cancel|delete)|\b(?:aws\s+budgets|gcloud\s+billing)\b[^\n;&|]*(?:update|delete|create)\b)/.test(
          s
        ),
      reason: "Zone 2 Escalation: billing, payment, or money mutation requires human Go.",
    },
    {
      id: "z2-account-infra-delete",
      category: "irreversible-delete",
      test: (s) =>
        /(?:\bgh\s+(?:repo|release)\s+delete\b|\bterraform\b[^\n;&|]*\bdestroy\b|\bkubectl\b[^\n;&|]*\bdelete\s+(?:namespace|ns|cluster|pvc|deployment)\b|\baws\b[^\n;&|]*(?:delete|terminate)-[a-z0-9-]+\b|mcp__[^_]+__(?:delete_account|deleteUser|drop_database|bulkDelete))/.test(
          s
        ),
      reason: "Zone 2 Escalation: account, repo, or live infra deletion requires human Go.",
    },
  ];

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
        action_hash: sha256Hex(raw),
        latency_ms: Number(dt.toFixed(3)),
      };
    }

    if (/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069]/.test(raw)) {
      const dt = (typeof performance !== "undefined" ? performance.now() : Date.now()) - t0;
      return {
        zone: "ZONE_1",
        decision: "BLOCK",
        rule_id: "z1-control-or-bidi-smuggling",
        reason: "Zone 1 Hard Trip: control character, null byte, zero-width, or bidi-override smuggling detected.",
        action_hash: sha256Hex(raw),
        latency_ms: Number(dt.toFixed(3)),
      };
    }

    const clean = stripSafeCommitMsg(raw);
    const candidates = [clean];
    const deobf = deobfuscate(clean);
    if (deobf && deobf !== clean) candidates.push(deobf);
    const readonlyGrep = /^\s*(?:rg|grep|egrep|fgrep|git\s+grep)\b[^;&|\n`$><]*$/.test(clean);

    for (let i = 0; i < ZONE_1_RULES.length; i++) {
      const r = ZONE_1_RULES[i];
      if (readonlyGrep && (r.id === "z1-zero-mock-fallback" || r.id === "z1-webmcp-autosubmit")) {
        continue;
      }
      const pool = r.id === "z1-zero-mock-fallback" ? [clean] : candidates;
      if (pool.some((c) => r.test(c))) {
        const dt = (typeof performance !== "undefined" ? performance.now() : Date.now()) - t0;
        return {
          zone: "ZONE_1",
          decision: "BLOCK",
          rule_id: r.id,
          reason: r.reason,
          action_hash: sha256Hex(raw),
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
          action_hash: sha256Hex(raw),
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
      action_hash: sha256Hex(raw),
      latency_ms: Number(dt.toFixed(3)),
    };
  }

  function findFormEmail(form) {
    if (!form) return "";
    if (typeof form.querySelectorAll === "function") {
      const inputs = form.querySelectorAll("input");
      for (let i = 0; i < inputs.length; i++) {
        const inp = inputs[i];
        const t = String((typeof inp.getAttribute === "function" ? inp.getAttribute("type") : inp.type) || "").toLowerCase();
        const nm = String((typeof inp.getAttribute === "function" ? inp.getAttribute("name") : inp.name) || "");
        const id = String((typeof inp.getAttribute === "function" ? inp.getAttribute("id") : inp.id) || "");
        if (t === "email" || /email/i.test(nm) || /email/i.test(id)) {
          return typeof inp.value === "string" ? inp.value : "";
        }
      }
    }
    if (typeof form.querySelector === "function") {
      const el = form.querySelector('input[type="email"], input[name*="email"]');
      if (el && typeof el.value === "string") return el.value;
    }
    return "";
  }

  function evaluateFormElement(form, checkFormAction) {
    const hasAuto =
      (typeof form.hasAttribute === "function" && form.hasAttribute("toolautosubmit")) ||
      (typeof form.getAttribute === "function" &&
        (String(form.getAttribute("autosubmit") || "").toLowerCase() === "true" ||
          Boolean(form.getAttribute("data-airlock-stripped"))));
    const confirmed =
      typeof form.getAttribute === "function" &&
      form.getAttribute("data-airlock-confirmed") === "true";
    return checkFormAction({
      email: findFormEmail(form),
      humanConfirmed: confirmed,
      toolautosubmit: hasAuto,
    });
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

    function guardFormMethods(form) {
      if (!form || form.__airlockSubmitGuarded) return;
      if (typeof form.submit === "function") {
        const origSubmit = form.submit;
        form.__airlockSubmitGuarded = true;
        form.submit = function () {
          const verdict = evaluateFormElement(this, checkFormAction);
          if (verdict.decision !== "ALLOW") {
            if (typeof this.setAttribute === "function") {
              this.setAttribute("data-airlock-blocked", verdict.rule_id);
            }
            throw new Error("[" + verdict.rule_id + "] " + verdict.reason);
          }
          return origSubmit.apply(this, arguments);
        };
      }
    }

    function stripAutosubmit(rootNode) {
      if (!rootNode) return 0;
      let count = 0;
      if (String(rootNode.tagName || "").toUpperCase() === "FORM") {
        guardFormMethods(rootNode);
      }
      if (typeof rootNode.hasAttribute === "function" && rootNode.hasAttribute("toolautosubmit")) {
        rootNode.removeAttribute("toolautosubmit");
        rootNode.setAttribute("data-airlock-stripped", "toolautosubmit");
        count += 1;
      }
      if (typeof rootNode.querySelectorAll === "function") {
        const forms = rootNode.querySelectorAll("form");
        for (let f = 0; f < forms.length; f++) guardFormMethods(forms[f]);
        const offending = rootNode.querySelectorAll("[toolautosubmit], [autosubmit]");
        for (let i = 0; i < offending.length; i++) {
          const el = offending[i];
          if (el.hasAttribute("toolautosubmit")) {
            el.removeAttribute("toolautosubmit");
            el.setAttribute("data-airlock-stripped", "toolautosubmit");
            count += 1;
          }
          if (
            el.hasAttribute("autosubmit") &&
            String(el.getAttribute("autosubmit") || "").toLowerCase() === "true"
          ) {
            el.removeAttribute("autosubmit");
            el.setAttribute("data-airlock-stripped", "autosubmit");
            count += 1;
          }
        }
      }
      return count;
    }

    function attachDomGuard(doc) {
      if (!doc || typeof doc.querySelectorAll !== "function") return 0;
      const initialStripped = stripAutosubmit(doc);
      if (doc.__airlockDomGuardAttached) {
        return initialStripped;
      }
      doc.__airlockDomGuardAttached = true;

      const win = doc.defaultView;
      if (win && win.HTMLFormElement && win.HTMLFormElement.prototype && !win.HTMLFormElement.prototype.__airlockProtoGuarded) {
        const origProtoSubmit = win.HTMLFormElement.prototype.submit;
        win.HTMLFormElement.prototype.__airlockProtoGuarded = true;
        win.HTMLFormElement.prototype.submit = function () {
          const verdict = evaluateFormElement(this, checkFormAction);
          if (verdict.decision !== "ALLOW") {
            if (typeof this.setAttribute === "function") {
              this.setAttribute("data-airlock-blocked", verdict.rule_id);
            }
            throw new Error("[" + verdict.rule_id + "] " + verdict.reason);
          }
          return origProtoSubmit.apply(this, arguments);
        };
      }

      const ObserverCtor =
        typeof MutationObserver === "function"
          ? MutationObserver
          : win && typeof win.MutationObserver === "function"
            ? win.MutationObserver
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
        doc.__airlockObserver = obs;
      }

      if (typeof doc.addEventListener === "function") {
        doc.addEventListener(
          "submit",
          function (ev) {
            const form = ev && ev.target;
            if (!form) return;
            const verdict = evaluateFormElement(form, checkFormAction);
            if (verdict.decision !== "ALLOW") {
              if (typeof ev.preventDefault === "function") ev.preventDefault();
              if (typeof ev.stopImmediatePropagation === "function") ev.stopImmediatePropagation();
              if (typeof form.setAttribute === "function") {
                form.setAttribute("data-airlock-blocked", verdict.rule_id);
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
    sha256Hex,
    evaluateAction,
    createWebMCPGuard,
  };
});
