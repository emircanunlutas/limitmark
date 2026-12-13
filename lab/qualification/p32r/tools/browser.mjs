// Ordinary browser journey through the fixed SSH-forwarded, closed-intake gateway.
import assert from "node:assert/strict";
import { createHash, X509Certificate } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { resolve } from "node:path";

const [checkout, certPath, secretsPath, destination, countText] = process.argv.slice(2);
const { chromium, devices } = createRequire(resolve(checkout, "package.json"))("@playwright/test");
const count = Number(countText);
assert([2, 4, 8].includes(count));
const origin = "https://127.0.0.1:18643";
const secrets = JSON.parse(readFileSync(secretsPath, "utf8"));
const spki = new X509Certificate(readFileSync(certPath)).publicKey.export({ type: "spki", format: "der" });
const browser = await chromium.launch({ executablePath: process.env.BROWSER_EXECUTABLE || undefined,
  args: ["--ignore-certificate-errors-spki-list=" + createHash("sha256").update(spki).digest("base64")] });
const dataset = { origin, count, browser: browser.version(), startedAt: new Date().toISOString(),
  responses: [], journeys: [], failures: [] };
const blocked = [];
try {
  const contexts = await Promise.all(Array.from({ length: count }, async (_, index) => {
    const visitor = "visitor-" + (index + 1);
    const mobile = index % 2 === 1;
    assert(/^[\w-]{43}$/.test(secrets[visitor]));
    const context = await browser.newContext({ ...(mobile ? devices["Pixel 7"] : { viewport: { width: 1280, height: 900 } }),
      httpCredentials: { username: visitor, password: secrets[visitor], origin }, serviceWorkers: "block" });
    const page = await context.newPage();
    await context.route(url => url.origin !== origin, route => {
      blocked.push({ visitor, protocol: new URL(route.request().url()).protocol });
      return route.abort();
    });
    page.setDefaultTimeout(8000);
    page.setDefaultNavigationTimeout(10000);
    let pass;
    page.on("response", res => {
      if (!res.url().startsWith(origin + "/")) return;
      dataset.responses.push({ kind: "request", visitor, pass, atMs: Date.now(), route: new URL(res.url()).pathname,
        type: res.request().resourceType(), status: res.status(), receipt: res.headers()["x-limitmark-receipt"],
        retryAfter: res.headers()["retry-after"], timing: res.request().timing() });
    });
    page.on("requestfailed", request => {
      if (request.url().startsWith(origin + "/")) dataset.failures.push({ visitor, pass,
        route: new URL(request.url()).pathname, error: request.failure()?.errorText });
    });
    page.on("pageerror", () => dataset.failures.push({ visitor, pass, error: "pageerror" }));
    page.on("console", message => {
      if (message.type() === "error") dataset.failures.push({ visitor, pass, error: "console-error" });
    });
    return { context, async run(label) {
      pass = label;
      const began = performance.now();
      const steps = [];
      async function visit(path, action) {
        const started = performance.now();
        await action();
        await page.waitForURL(origin + path, { waitUntil: "load" });
        await page.locator("main h1").waitFor({ state: "visible" });
        await page.evaluate(() => document.fonts.ready.then(() => undefined));
        await page.waitForFunction(() => !!document.documentElement.style.getPropertyValue("--header-offset"));
        steps.push({ path, ms: performance.now() - started });
      }
      try {
        await visit("/", () => page.goto(origin));
        const fonts = await page.evaluate(async () => {
          for (const text of ["Inter", "İışŞğĞ"]) {
            for (const weight of [400, 500, 600]) {
              const faces = await document.fonts.load(weight + " 16px Inter", text);
              if (!faces.length || faces.some(face => face.status !== "loaded")) return false;
            }
          }
          return true;
        });
        assert(fonts);
        const toggle = page.locator(".menu-toggle");
        if (mobile) {
          await toggle.click();
          assert.equal(await toggle.getAttribute("aria-expanded"), "true");
        }
        await visit("/#hizmetler", () => page.locator('header a[href="/#hizmetler"]').click());
        if (mobile) await page.locator('.menu-toggle[aria-expanded="false"]').waitFor();
        await visit("/gizlilik", () => page.locator('footer a[href="/gizlilik"]').click());
        await visit("/test-yetkilendirmesi", () => page.locator('footer a[href="/test-yetkilendirmesi"]').click());
        if (mobile) await toggle.click();
        await visit("/test-talep-et", () => page.locator('header a[href="/test-talep-et"]').click());
        await visit("/test-yetkilendirmesi", () => page.goBack());
        await visit("/test-talep-et", () => page.goForward());
        assert.equal(await page.locator('form[action="/api/public-inquiries"]').count(), 0);
        dataset.journeys.push({ visitor, pass, steps, ms: performance.now() - began, complete: true });
      } catch (error) {
        dataset.journeys.push({ visitor, pass, steps, ms: performance.now() - began, complete: false, error: error.name });
      }
    } };
  }));
  for (const pass of ["initial", "returning"]) await Promise.all(contexts.map(context => context.run(pass)));
  await Promise.all(contexts.map(({ context }) => context.close()));
} finally {
  await browser.close();
  writeFileSync(destination, JSON.stringify({ ...dataset, blocked, endedAt: new Date().toISOString() }) + "\n",
    { flag: "wx", mode: 0o600 });
}
if (blocked.length || dataset.failures.length || dataset.journeys.some(row => !row.complete) ||
    dataset.responses.some(row => row.status !== 200 || !row.receipt)) process.exitCode = 2;
