import assert from "node:assert/strict";
import { once } from "node:events";
import net from "node:net";
import test from "node:test";
import { createAppRelay } from "../lab/defense/private-browser/app-relay";

test("app relay disables Nagle for split responses on accepted TCP sockets", () => {
  const relay = createAppRelay(() => assert.fail("unexpected connection"), new Set());
  assert.equal(relay.listening, false);
  assert.equal(Reflect.get(relay, "noDelay"), true);
});

for (const mode of ["ordinary", "buffered", "half-close", "premature"] as const) {
  test(`app relay handles ${mode} response completion`, { timeout: 5_000 }, async () => {
    const sockets = new Set<net.Socket>();
    const connections = new Set<net.Socket>();
    const track = (socket: net.Socket) => {
      sockets.add(socket);
      socket.on("error", () => {});
      socket.once("close", () => sockets.delete(socket));
      return socket;
    };
    const port = (server: net.Server) => (server.address() as net.AddressInfo).port;
    const response = Buffer.from("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
    const app = net.createServer({ allowHalfOpen: true }, socket => {
      track(socket).once("data", () => {
        if (mode === "premature") {
          socket.write(response.subarray(0, -3), () => socket.resetAndDestroy());
        } else if (mode === "half-close") {
          socket.once("end", () => socket.end(response));
        } else {
          socket.end(response);
        }
      });
    });
    let releaseWrite: (() => void) | undefined;
    let releasedAfterUpstreamClose = false;
    const relay = createAppRelay(() => {
      const upstream = track(net.connect(port(app), "127.0.0.1"));
      upstream.once("close", () => setImmediate(() => {
        if (!releaseWrite) return;
        releasedAfterUpstreamClose = true;
        releaseWrite();
      }));
      return upstream;
    }, connections);
    let relayClientClosed = Promise.resolve();
    relay.prependListener("connection", (socket: net.Socket) => {
      track(socket);
      relayClientClosed = new Promise(resolve => socket.once("close", resolve));
      if (mode !== "buffered") return;
      // Hold the write callback across upstream close without depending on kernel buffer sizes.
      const write = socket._write.bind(socket);
      socket._write = (chunk, encoding, done) => {
        releaseWrite = () => {
          if (!socket.destroyed) write(chunk, encoding, done);
        };
      };
    });
    let timedOut = false;
    const deadline = setTimeout(() => {
      timedOut = true;
      for (const socket of sockets) socket.destroy();
    }, 3_000);
    try {
      app.listen(0, "127.0.0.1");
      await once(app, "listening");
      relay.listen(0, "127.0.0.1");
      await once(relay, "listening");
      const peer = track(net.connect(port(relay), "127.0.0.1"));
      const received: Buffer[] = [];
      peer.on("data", chunk => received.push(chunk));
      const closed = new Promise(resolve => peer.once("close", resolve));
      await once(peer, "connect");
      const request = "GET / HTTP/1.1\r\n\r\n";
      if (mode === "half-close") peer.end(request);
      else peer.write(request);
      await closed;
      await relayClientClosed;
      assert.equal(timedOut, false);
      const actual = Buffer.concat(received);
      if (mode === "premature") assert.ok(actual.length < response.length);
      else assert.deepEqual(actual, response);
      if (mode === "buffered") assert.equal(releasedAfterUpstreamClose, true);
    } finally {
      clearTimeout(deadline);
      for (const socket of sockets) socket.destroy();
      await Promise.all([app, relay].map(server => new Promise(resolve => server.close(resolve))));
    }
    assert.equal(connections.size, 0);
  });
}

// Lifecycle guarantees that the response-completion cases above do not pin: each test fails if the matching relay line is removed.
type Fixture = { app: net.Server; relay: net.Server; connections: Set<net.Socket>; appSockets: Set<net.Socket>; peers: Set<net.Socket>; relayPort: () => number; close(): Promise<void> };
async function fixture(onApp: (socket: net.Socket) => void, connect?: () => net.Socket): Promise<Fixture> {
  const appSockets = new Set<net.Socket>();
  const peers = new Set<net.Socket>();
  const connections = new Set<net.Socket>();
  const app = net.createServer(socket => {
    appSockets.add(socket);
    socket.on("error", () => {});
    socket.once("close", () => appSockets.delete(socket));
    onApp(socket);
    socket.resume(); // an app that never reads would never notice the relay closing its side
  });
  app.listen(0, "127.0.0.1");
  await once(app, "listening");
  const appPort = (app.address() as net.AddressInfo).port;
  const relay = createAppRelay(connect ?? (() => net.connect(appPort, "127.0.0.1")), connections);
  relay.listen(0, "127.0.0.1");
  await once(relay, "listening");
  return {
    app, relay, connections, appSockets, peers, relayPort: () => (relay.address() as net.AddressInfo).port,
    async close() {
      for (const socket of [...peers, ...appSockets, ...connections]) socket.destroy();
      await Promise.all([app, relay].map(server => new Promise(resolve => server.close(resolve))));
    },
  };
}
const peerTo = (f: Fixture) => {
  const socket = net.connect(f.relayPort(), "127.0.0.1");
  f.peers.add(socket);
  socket.on("error", () => {});
  return socket;
};
const settled = async (condition: () => boolean, ms = 2_000) => {
  const started = Date.now();
  while (!condition() && Date.now() - started < ms) await new Promise(resolve => setTimeout(resolve, 10));
  return condition();
};

test("app relay tears down the app connection and its tracking when the peer aborts mid-response", { timeout: 6_000 }, async () => {
  const f = await fixture(socket => socket.once("data", () => {
    socket.write("HTTP/1.1 200 OK\r\nContent-Length: 100000000\r\n\r\n");
    const timer = setInterval(() => socket.write(Buffer.alloc(16_384)), 5);
    socket.once("close", () => clearInterval(timer));
  }));
  try {
    const peer = peerTo(f);
    await once(peer, "connect");
    peer.write("GET / HTTP/1.1\r\n\r\n");
    await once(peer, "data");
    assert.equal(f.appSockets.size, 1);
    peer.destroy();
    assert.equal(await settled(() => f.appSockets.size === 0 && f.connections.size === 0), true, "the app socket and the relay's tracking are released");
  } finally { await f.close(); }
});

test("app relay closes the peer without an unhandled error when the app connection cannot be made", { timeout: 6_000 }, async () => {
  const unused = net.createServer();
  unused.listen(0, "127.0.0.1");
  await once(unused, "listening");
  const closedPort = (unused.address() as net.AddressInfo).port;
  await new Promise(resolve => unused.close(resolve));
  const f = await fixture(() => {}, () => net.connect(closedPort, "127.0.0.1"));
  try {
    const peer = peerTo(f);
    const closed = new Promise(resolve => peer.once("close", resolve));
    await once(peer, "connect");
    peer.write("GET / HTTP/1.1\r\n\r\n");
    await closed;
    assert.equal(await settled(() => f.connections.size === 0), true);
  } finally { await f.close(); }
});

test("app relay survives a peer reset without an unhandled error and releases the app connection", { timeout: 6_000 }, async () => {
  const f = await fixture(socket => socket.once("data", () => {
    socket.write("HTTP/1.1 200 OK\r\nContent-Length: 100000000\r\n\r\n");
    const timer = setInterval(() => socket.write(Buffer.alloc(16_384)), 5);
    socket.once("close", () => clearInterval(timer));
  }));
  try {
    const peer = peerTo(f);
    await once(peer, "connect");
    peer.write("GET / HTTP/1.1\r\n\r\n");
    await once(peer, "data");
    peer.resetAndDestroy();
    assert.equal(await settled(() => f.appSockets.size === 0 && f.connections.size === 0), true);
  } finally { await f.close(); }
});

test("app relay gives up on a connection that stays idle for its 8 second deadline", { timeout: 15_000 }, async () => {
  const f = await fixture(() => {});
  try {
    const peer = peerTo(f);
    const closed = new Promise(resolve => peer.once("close", resolve));
    await once(peer, "connect");
    peer.write("GET / HTTP/1.1\r\n\r\n");
    const started = Date.now();
    await closed;
    const elapsed = Date.now() - started;
    assert.ok(elapsed >= 7_500 && elapsed < 11_000, `closed after ${elapsed} ms`);
    assert.equal(await settled(() => f.appSockets.size === 0 && f.connections.size === 0), true);
  } finally { await f.close(); }
});

test("app relay releases the app connection when the chain destroys its tracked connections at shutdown", { timeout: 6_000 }, async () => {
  const f = await fixture(() => {});
  try {
    const peer = peerTo(f);
    await once(peer, "connect");
    peer.write("GET / HTTP/1.1\r\n\r\n");
    assert.equal(await settled(() => f.connections.size === 1 && f.appSockets.size === 1), true, "one tracked client and one app connection");
    for (const socket of f.connections) socket.destroy(); // chain.ts stop()
    assert.equal(await settled(() => f.appSockets.size === 0 && f.connections.size === 0), true);
  } finally { await f.close(); }
});
