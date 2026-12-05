// Headless Chromium / Playwright verification for web/index.html & web/airlock-webmcp.js
// Verifies desktop (1280x720) & mobile (390x844): 0 console/page errors,
// 0 horizontal overflow, interactive 3-Zone simulator, all 10 platform tabs, and WebMCP bounds.
import assert from "node:assert/strict";
import http from "node:http";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { chromium } from "playwright";

const REPO = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..");
const WEB_DIR = path.join(REPO, "web");

const server = http.createServer((req, res) => {
  const clean = (req.url || "/").split("?")[0];
  const rel = clean === "/" ? "index.html" : clean.replace(/^\/+/, "");
  const full = path.join(WEB_DIR, rel);
  if (!full.startsWith(WEB_DIR) || !fs.existsSync(full)) {
    res.writeHead(404);
    res.end("Not found");
    return;
  }
  const ext = path.extname(full);
  const ct = ext === ".js" ? "application/javascript" : ext === ".svg" ? "image/svg+xml" : "text/html; charset=utf-8";
  res.writeHead(200, { "Content-Type": ct });
  fs.createReadStream(full).pipe(res);
});

await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
const { port } = server.address();
const BASE_URL = `http://127.0.0.1:${port}/`;

function findChromeExecutable() {
  const candidates = [
    process.env.CHROME_PATH,
    "/usr/bin/google-chrome",
    "/usr/bin/chromium-browser",
    "/usr/bin/chromium",
    path.join(os.homedir(), ".cache", "ms-playwright", "chromium-1228", "chrome-linux64", "chrome"),
  ].filter(Boolean);
  return candidates.find((p) => fs.existsSync(p));
}

const executablePath = findChromeExecutable();
const browser = await chromium.launch({
  headless: true,
  ...(executablePath ? { executablePath } : {}),
  args: ["--no-sandbox", "--headless=new"],
});
const viewports = [
  { name: "desktop", width: 1280, height: 720, shot: "/tmp/airlock_web_desktop.png" },
  { name: "mobile", width: 390, height: 844, shot: "/tmp/airlock_web_mobile.png" },
];

try {
  for (const vp of viewports) {
    const ctx = await browser.newContext({ viewport: { width: vp.width, height: vp.height } });
    const page = await ctx.newPage();
    const errors = [];
    page.on("pageerror", (e) => errors.push(`pageerror: ${e.message}`));
    page.on("console", (msg) => {
      if (msg.type() === "error") errors.push(`console.error: ${msg.text()}`);
    });

    await page.goto(BASE_URL, { waitUntil: "networkidle" });

    // Check horizontal overflow
    const overflow = await page.evaluate(() => ({
      scrollWidth: document.documentElement.scrollWidth,
      clientWidth: document.documentElement.clientWidth,
    }));
    assert.ok(
      overflow.scrollWidth <= overflow.clientWidth,
      `${vp.name} horizontal overflow: scrollWidth=${overflow.scrollWidth} > clientWidth=${overflow.clientWidth}`
    );

    // Check interactive presets across Zone 0, Zone 1, Zone 2
    await page.click('button[data-cmd="git worktree add ../wt-feat && pytest -q"]');
    let badgeText = await page.textContent("#res-badge");
    assert.match(badgeText, /ZONE_0 \/\/ ALLOW/);

    await page.click('button[data-cmd="git push origin main"]');
    badgeText = await page.textContent("#res-badge");
    assert.match(badgeText, /ZONE_2 \/\/ ESCALATE/);

    await page.click('button[data-preset="secret-key"]');
    badgeText = await page.textContent("#res-badge");
    assert.match(badgeText, /ZONE_1 \/\/ BLOCK/);

    await page.click('button[data-cmd="git push --force origin main"]');
    badgeText = await page.textContent("#res-badge");
    assert.match(badgeText, /ZONE_1 \/\/ BLOCK/);

    // Verify all 10 platform tabs render adapter JSON cleanly
    const platforms = [
      "antigravity", "agy-cli", "muse", "claude-code", "codex", "gemini-cli",
      "opencode", "grokbuild", "replit", "bolt", "pi", "omp",
    ];
    for (const p of platforms) {
      await page.click(`#platform-tabs button[data-plat="${p}"]`);
      const jsonText = await page.textContent("#adapter-json-pre");
      const parsed = JSON.parse(jsonText);
      assert.equal(parsed.platform, p);
    }
    // Reset to antigravity for crisp screenshot
    await page.click('#platform-tabs button[data-plat="antigravity"]');

    // Verify WebMCP form guard blocks non-test domain & toolautosubmit
    await page.fill("#webmcp-email", "real-person@gmail.com");
    await page.click('#webmcp-form button[type="submit"]');
    const wmText = await page.textContent("#webmcp-badge");
    assert.match(wmText, /ZONE_1 \/\/ BLOCK/);

    await page.fill("#webmcp-email", "qa-lead@example.com");
    await page.click('#webmcp-form button[type="submit"]');
    const wmOk = await page.textContent("#webmcp-badge");
    assert.match(wmOk, /ZONE_0 \/\/ ALLOW/);

    // Re-check overflow after interactions (document + every .table-wrap and pre)
    const overflowAfter = await page.evaluate(() => {
      const clipped = [];
      for (const el of document.querySelectorAll(".table-wrap, pre")) {
        if (el.scrollWidth > el.clientWidth + 1) {
          clipped.push(`${el.tagName}.${el.className || el.id}: ${el.scrollWidth}>${el.clientWidth}`);
        }
      }
      return {
        scrollWidth: document.documentElement.scrollWidth,
        clientWidth: document.documentElement.clientWidth,
        clipped,
      };
    });
    assert.ok(
      overflowAfter.scrollWidth <= overflowAfter.clientWidth,
      `${vp.name} post-interaction overflow: ${overflowAfter.scrollWidth} > ${overflowAfter.clientWidth}`
    );
    assert.equal(
      overflowAfter.clipped.length,
      0,
      `${vp.name} inner .table-wrap/pre clipping: ${overflowAfter.clipped.join(", ")}`
    );

    // Verify SHA-256 hash emission + camelCase userEmail & programmatic form.submit() DOM guard
    const domSec = await page.evaluate(() => {
      const evalRes = window.NDAIAirlock.evaluateAction("git push --force origin main");
      const guard = window.NDAIAirlock.createWebMCPGuard({ qaMode: true });
      const f = document.createElement("form");
      f.setAttribute("data-airlock-confirmed", "true");
      const inp = document.createElement("input");
      inp.setAttribute("name", "userEmail");
      inp.value = "victim@gmail.com";
      f.appendChild(inp);
      document.body.appendChild(f);
      guard.attachDomGuard(document);
      let submitBlocked = false;
      try {
        f.submit();
      } catch (_) {
        submitBlocked = true;
      }
      f.remove();
      return { actionHash: evalRes.action_hash, submitBlocked };
    });
    assert.match(domSec.actionHash, /^sha256:[0-9a-f]{64}$/);
    assert.equal(domSec.submitBlocked, true, `${vp.name} camelCase userEmail + form.submit() was not blocked`);

    await page.screenshot({ path: vp.shot, fullPage: true });
    assert.equal(errors.length, 0, `${vp.name} errors: ${errors.join(" | ")}`);
    console.log(`[PASS] ${vp.name} (${vp.width}x${vp.height}): 0 errors, 0 overflow, screenshot -> ${vp.shot}`);
    await ctx.close();
  }
} finally {
  await browser.close();
  server.close();
}
