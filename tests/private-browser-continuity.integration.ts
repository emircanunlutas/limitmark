import assert from "node:assert/strict";
import { createHash, randomBytes, randomUUID, X509Certificate } from "node:crypto";
import { once } from "node:events";
import { createServer } from "node:net";
import { writeFileSync } from "node:fs";
import { chromium } from "@playwright/test";
import { REPOSITORY_ROOT } from "../lab/evidence/manifest";
import { staticAssetTargets } from "../lab/defense/browser-scope";
import { Collector } from "../lab/defense/collector";
import { startDefenseChain } from "../lab/defense/private-browser/chain";
import { createPrivateBrowserIngress, RECEIPT_HEADER, runLedger } from "../lab/defense/private-browser/ingress";
import { createStagingGateway, visitorCredentials } from "../lab/defense/private-browser/staging-gateway";
import { syntheticTlsCertificate } from "./workers/support/synthetic-tls";

async function unusedPort() {
  const socket = createServer().listen(0, "127.0.0.1");
  await once(socket, "listening");
  const address = socket.address();
  assert(address && typeof address !== "string");
  await new Promise<void>(resolve => socket.close(() => resolve()));
  return address.port;
}

async function main() {
  const reportFile = process.argv[2];
  assert(reportFile, "Pass an output JSON filename");
  const assets = new Set(staticAssetTargets(REPOSITORY_ROOT));
  const collector = new Collector(null);
  collector.enableOriginStreams();
  collector.enableLaneStreams();
  const runId = randomUUID();
  const ingressTls = syntheticTlsCertificate();
  const browserTls = syntheticTlsCertificate();
  const gatewayTls = syntheticTlsCertificate();
  const visitors = ["desktop-a", "mobile-a", "desktop-b", "mobile-b"];
  const passwords = new Map(visitors.map(visitor => [visitor, randomBytes(32).toString("base64url")]));
  const credentials = visitorCredentials(JSON.stringify(Object.fromEntries([...passwords].map(([visitor, password]) =>
    [visitor, createHash("sha256").update(password).digest("hex")]))));
  const audit: Parameters<Parameters<typeof createStagingGateway>[0]["audit"]>[0][] = [];
  const ingressPort = await unusedPort();
  const port = await unusedPort();
  const origin = "https://127.0.0.1:" + port;
  const chain = await startDefenseChain(collector, [...assets], undefined, "finite");
  const ingress = createPrivateBrowserIngress({
    port: ingressPort, planePort: chain.plane.port,
    tls: { ...ingressTls, ca: gatewayTls.cert }, ledger: runLedger(collector, runId), assets,
  });
  const gateway = createStagingGateway({
    ingressPort, browserTls, credentials, ingressTls: { ...gatewayTls, ca: ingressTls.cert },
    audit: event => { audit.push(event); },
  });

  const requests: { url: string; type: string; rsc: boolean }[] = [];
  type CachePass = "initial" | "returning";
  const responses: { visitor: string; pass: CachePass; url: string; type: string; status: number; receipt?: string; contentType?: string }[] = [];
  const errors: string[] = [];
  const fonts: { weight: number; sample: string; loaded: boolean }[] = [];
  const controls: { target: string; status: number; receipt: string | null }[] = [];
  const journeys: { visitor: string; pass: CachePass; complete: boolean; error?: string }[] = [];
  const cache = { initial: { reusedConnection: 0, freshConnection: 0, cacheResponses: 0 },
    returning: { reusedConnection: 0, freshConnection: 0, cacheResponses: 0 } };
  let tlsConnections = 0;
  gateway.on("secureConnection", () => tlsConnections++);
  try {
    await ingress.listen();
    gateway.listen(port, "127.0.0.1");
    await once(gateway, "listening");
    const spki = new X509Certificate(browserTls.cert).publicKey.export({ type: "spki", format: "der" });
    const browser = await chromium.launch({
      executablePath: process.env.BROWSER_EXECUTABLE,
      args: [
        "--ignore-certificate-errors-spki-list=" + createHash("sha256").update(spki).digest("base64"),
        "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1", "--no-proxy-server",
      ],
    });
    try {
      const clients = await Promise.all(visitors.map(async visitor => {
        const mobile = visitor.startsWith("mobile");
        const viewport = mobile ? { width: 390, height: 844 } : { width: 1280, height: 800 };
        const context = await browser.newContext({
          viewport, isMobile: mobile, hasTouch: mobile, deviceScaleFactor: mobile ? 2 : 1,
          httpCredentials: { username: visitor, password: passwords.get(visitor)!, origin },
        });
        const page = await context.newPage();
        page.setDefaultTimeout(8_000);
        let pass: CachePass = "initial";
        const cachedRequests = new Set<string>();
        const cdp = await context.newCDPSession(page);
        await cdp.send("Network.enable");
        cdp.on("Network.requestServedFromCache", ({ requestId }) => cachedRequests.add(requestId));
        cdp.on("Network.responseReceived", ({ requestId, response }) => {
          if (!response.url.startsWith(origin + "/")) return;
          if (cachedRequests.delete(requestId) || response.fromDiskCache || response.fromServiceWorker) cache[pass].cacheResponses++;
          else if (response.connectionReused) cache[pass].reusedConnection++;
          else cache[pass].freshConnection++;
        });
        page.on("request", request => requests.push({
          url: request.url(), type: request.resourceType(), rsc: request.headers().rsc === "1",
        }));
        page.on("response", response => responses.push({
          visitor, pass, url: response.url(), type: response.request().resourceType(), status: response.status(),
          receipt: response.headers()[RECEIPT_HEADER], contentType: response.headers()["content-type"],
        }));
        page.on("requestfailed", request => errors.push(request.url() + " " + request.failure()?.errorText));
        page.on("console", message => { if (message.type() === "error") errors.push(message.location().url + " " + message.text()); });
        page.on("pageerror", error => errors.push(error.message));
        async function navigate(cachePass: CachePass) {
          pass = cachePass;
          try {
            const visit = async (href: string, click: () => Promise<unknown>) => {
              await click();
              await page.waitForURL(origin + href, { waitUntil: "load" });
              await page.locator("main h1").waitFor({ state: "visible" });
              await page.evaluate(() => document.fonts.ready.then(() => undefined));
              await page.waitForFunction(() => document.documentElement.style.getPropertyValue("--header-offset"));
            };
            await visit("/", () => page.goto(origin));
            fonts.push(...await page.evaluate(async () => {
              const results = [];
              for (const weight of [400, 500, 600]) {
                for (const sample of ["Inter", "İışŞğĞ"]) {
                  const faces = await document.fonts.load(weight + " 16px Inter", sample);
                  results.push({ weight, sample, loaded: faces.length > 0 && faces.every(face => face.status === "loaded") });
                }
              }
              return results;
            }));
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
            journeys.push({ visitor, pass, complete: true });
          } catch (error) {
            journeys.push({ visitor, pass, complete: false, error: String(error) });
          }
        }
        return { context, navigate };
      }));
      // New browser contexts begin with empty caches. Repeat in the same contexts with normal cache policy and no interception.
      for (const pass of ["initial", "returning"] as const) {
        await Promise.all(clients.map(client => client.navigate(pass)));
      }
      await Promise.all(clients.map(client => client.context.close()));

      const font = responses.find(response => response.type === "font" && response.url.startsWith(origin + "/"));
      const anonymous = await browser.newContext({ ignoreHTTPSErrors: true });
      for (const target of ["/", ...(font ? [new URL(font.url).pathname] : [])]) {
        const response = await anonymous.request.get(origin + target);
        controls.push({ target, status: response.status(), receipt: response.headers()[RECEIPT_HEADER] ?? null });
        assert.equal((await response.body()).length, 0);
      }
      await anonymous.close();
    } finally {
      await browser.close();
    }

    const fin = await chain.finish(5_000);
    const ledger = [...collector.allRecords()];
    const verdict = collector.finalize();
    writeFileSync(reportFile, JSON.stringify({
      journeys, cache, tlsConnections, requests, responses, errors, fonts, controls, audit, ingress: ingress.counts(), verdict,
    }, null, 2) + "\n", { flag: "wx" });

    assert(fin.app?.drained && fin.boundary?.drained && fin.plane?.drained);
    assert.equal(fin.app.stats.counters.stateMutations, 0);
    assert.equal(verdict.anomalyTotal, 0);
    assert.equal(journeys.filter(journey => journey.complete).length, 8, JSON.stringify(journeys));
    for (const { visitor, pass } of journeys) {
      const delivered = new Set(responses.filter(row => row.visitor === visitor && row.pass === pass).map(row => row.type));
      for (const type of ["document", "script", "stylesheet", "font"]) assert(delivered.has(type), visitor + " " + pass + " " + type);
    }
    assert(cache.initial.reusedConnection > 0 && cache.returning.reusedConnection > 0);
    assert.deepEqual(requests.filter(request => !request.url.startsWith(origin + "/") || request.rsc || new URL(request.url).searchParams.has("_rsc")), []);
    assert.deepEqual(errors, []);
    assert(fonts.every(font => font.loaded), "Inter failed to load for supported weights and Turkish glyphs");
    const fontResponses = responses.filter(response => response.type === "font");
    assert(new Set(fontResponses.map(response => response.url)).size >= 2, "Expected Latin and Latin Extended font delivery");
    for (const response of fontResponses) {
      assert(assets.has(new URL(response.url).pathname));
      assert.match(response.contentType ?? "", /^font\/woff2\b/u);
    }
    for (const response of responses) {
      assert.equal(response.status, 200, response.url);
      const record = ledger.find(row => response.receipt === runId + "." + row.rid);
      assert(record, "Missing chain receipt for " + response.url);
      assert.deepEqual(record.app.map(event => event.kind), ["APP_ADMITTED", "APP_EXECUTED", "APP_COMPLETED"]);
      assert.equal(record.app.at(-1)?.status, 200);
      const gate = audit.find(event => event.kind === "ingress_response" && event.receipt === response.receipt);
      assert(gate && audit.some(event => event.id === gate.id && event.kind === "delivery_finished"));
      assert(audit.some(event => event.id === gate.id && event.kind === "visitor_authorized" && event.visitor === response.visitor));
    }
    const forwarded = audit.filter(event => event.kind === "ingress_response");
    assert(forwarded.every(event => event.status === 200), "A browser request was refused by the chain");
    assert.equal(forwarded.length, responses.length, "An authorized browser response escaped observation");
    assert.equal(controls.length, 2);
    assert(controls.every(control => control.status === 401 && control.receipt === null));
    console.log(`Verified ${responses.length} browser responses, including ${fontResponses.length} font responses, through the private staging gateway.`);
  } finally {
    if (gateway.listening) await new Promise<void>(resolve => gateway.close(() => resolve()));
    await ingress.close();
    await chain.stop();
  }
}

void main().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
