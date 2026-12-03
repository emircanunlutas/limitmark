import assert from "node:assert/strict";
import { once } from "node:events";
import net from "node:net";
import test from "node:test";
import { createAppRelay } from "../lab/defense/private-browser/app-relay";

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
