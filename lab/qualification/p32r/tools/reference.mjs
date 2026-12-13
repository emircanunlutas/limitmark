// Bounded loopback baseline for TLS/tunnel/generator headroom. Run while the gateway is stopped.
import { createServer } from "node:https";
import { timingSafeEqual } from "node:crypto";
import { readFileSync } from "node:fs";
import assert from "node:assert/strict";

const [cert, key, visitorFile, size = "32768"] = process.argv.slice(2);
const block = Number(size);
assert(Number.isInteger(block) && block >= 256 && block <= 256 * 1024);
const passwords = JSON.parse(readFileSync(visitorFile, "utf8"));
const allowed = Object.entries(passwords).map(([alias, password]) =>
  Buffer.from("Basic " + Buffer.from(alias + ":" + password).toString("base64")));
const paths = new Set(["/", "/gizlilik", "/test-yetkilendirmesi", "/test-talep-et"]);
const body = Buffer.alloc(block, "x");
let count = 0;
let connections = 0;
const server = createServer({ cert: readFileSync(cert), key: readFileSync(key) }, (req, res) => {
  const value = Buffer.from(req.headers.authorization || "");
  const authorized = allowed.some(item => item.length === value.length && timingSafeEqual(item, value));
  if (!authorized || req.method !== "GET" || !paths.has(req.url)) {
    res.writeHead(authorized ? 404 : 401).end();
    return;
  }
  if (++count > 500_000) {
    res.writeHead(503, { Connection: "close" }).end();
    return;
  }
  res.writeHead(200, { "Content-Length": body.length, "Cache-Control": "no-store" });
  res.end(body);
});
server.maxConnections = 80;
server.keepAliveTimeout = 5000;
server.requestTimeout = 5000;
server.headersTimeout = 5000;
server.setTimeout(5000);
server.on("secureConnection", () => connections++);
function finish() {
  server.close();
  server.closeAllConnections();
  console.log(JSON.stringify({ count, connections, bytesPerResponse: block }));
}
const timer = setTimeout(finish, 15 * 60_000);
function stop() { clearTimeout(timer); finish(); }
process.once("SIGTERM", stop);
process.once("SIGINT", stop);
server.listen(18643, "127.0.0.1", () => console.log(JSON.stringify({
  ready: true, node: process.version, bytesPerResponse: block })));
