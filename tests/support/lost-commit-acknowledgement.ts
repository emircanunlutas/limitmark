import { once } from "node:events";
import net from "node:net";

const COMMIT_COMPLETE = Buffer.from("COMMIT\0");

/**
 * Loopback PostgreSQL relay for fault tests. Exactly once, after a connection sends an INSERT INTO "inquiries" and
 * then COMMIT, the relay discards the server's COMMIT acknowledgement and closes both sides of that connection. The
 * transaction is durable, but the application sees a lost connection. Every other byte is relayed unchanged.
 */
export async function startLostCommitAcknowledgement(upstreamPort: number) {
  let tripped = false;
  const sockets = new Set<net.Socket>();
  const server = net.createServer(client => {
    const upstream = net.connect(upstreamPort, "127.0.0.1");
    sockets.add(client).add(upstream);
    let inquiryWritten = false;
    let committing = false;
    let tail = Buffer.alloc(0);
    client.on("data", chunk => {
      const text = chunk.toString("latin1").toLowerCase();
      if (text.includes('insert into "inquiries"')) inquiryWritten = true;
      if (inquiryWritten && /\bcommit\b/.test(text)) committing = true;
      upstream.write(chunk);
    });
    upstream.on("data", chunk => {
      const window = Buffer.concat([tail, chunk]);
      tail = window.subarray(-COMMIT_COMPLETE.length);
      if (!tripped && committing && window.includes(COMMIT_COMPLETE)) {
        tripped = true;
        client.destroy();
        upstream.destroy();
        return;
      }
      client.write(chunk);
    });
    const close = () => {
      client.destroy();
      upstream.destroy();
      sockets.delete(client);
      sockets.delete(upstream);
    };
    for (const socket of [client, upstream]) {
      socket.on("error", close);
      socket.on("close", close);
    }
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const address = server.address() as net.AddressInfo;
  return {
    port: address.port,
    get tripped() { return tripped; },
    async close() {
      for (const socket of sockets) socket.destroy();
      await new Promise<void>(resolve => server.close(() => resolve()));
    },
  };
}
