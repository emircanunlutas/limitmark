import net from "node:net";

export function createAppRelay(connect: () => net.Socket, connections: Set<net.Socket>): net.Server {
  // Unix socket reads can split a response. Send the tail without waiting for a TCP ACK of the first chunk.
  const relay = net.createServer({ allowHalfOpen: true, noDelay: true }, client => {
    const upstream = connect();
    connections.add(client);
    const abort = () => {
      client.destroy();
      upstream.destroy();
    };
    client.on("error", abort).once("close", () => {
      connections.delete(client);
      upstream.destroy();
    });
    upstream.on("error", abort).once("close", () => {
      // EOF makes pipe end the client's writable side after queued writes drain.
      // A close without EOF cannot complete that sequence.
      if (!upstream.readableEnded) abort();
    });
    client.setTimeout(8_000, abort);
    client.pipe(upstream).pipe(client);
  });
  relay.maxConnections = 256;
  return relay;
}
