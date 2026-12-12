import { once } from "node:events";
import net from "node:net";

type Fault = "drop-acknowledgement" | "hold-before-commit" | "hold-after-commit";

// postgres.js uses an untyped startup packet, then typed messages. Frame the loopback
// stream so the fault fires at the same protocol boundary regardless of TCP segmentation.
function frames(untypedFirst: boolean, emit: (type: string, body: Buffer, packet: Buffer) => void) {
  let pending = Buffer.alloc(0);
  return (chunk: Buffer) => {
    pending = Buffer.concat([pending, chunk]);
    let offset = untypedFirst ? 0 : 1;
    while (pending.length >= offset + 4) {
      const length = pending.readUInt32BE(offset) + offset;
      if (pending.length < length) break;
      const packet = pending.subarray(0, length);
      pending = pending.subarray(length);
      emit(offset === 0 ? "" : String.fromCharCode(packet[0]), packet.subarray(offset + 4), packet);
      offset = 1;
      untypedFirst = false;
    }
  };
}

export async function startInquiryCommitGate(upstreamPort: number, fault: Fault) {
  let tripped = false;
  let reached!: () => void;
  const boundary = new Promise<void>(resolve => { reached = resolve; });
  const sockets = new Set<net.Socket>();
  const server = net.createServer(client => {
    const upstream = net.connect(upstreamPort, "127.0.0.1");
    sockets.add(client).add(upstream);
    let inquiryWritten = false;
    let committing = false;
    let held = false;
    const close = () => {
      client.destroy();
      upstream.destroy();
      sockets.delete(client);
      sockets.delete(upstream);
    };
    const trip = () => {
      held = tripped = true;
      reached();
      if (fault === "drop-acknowledgement") close();
    };
    client.on("data", frames(true, (type, body, packet) => {
      if (held) return;
      if (type === "Q" || type === "P") {
        const text = body.toString("utf8", type === "P" ? body.indexOf(0) + 1 : 0).split("\0", 1)[0].toLowerCase();
        if (text.startsWith('insert into "inquiries"')) inquiryWritten = true;
        if (inquiryWritten && text === "commit") {
          committing = true;
          if (!tripped && fault === "hold-before-commit") return trip();
        }
      }
      upstream.write(packet);
    }));
    upstream.on("data", frames(false, (type, body, packet) => {
      if (held) return;
      if (!tripped && committing && type === "C" && body.toString("utf8") === "COMMIT\0") return trip();
      client.write(packet);
    }));
    for (const socket of [client, upstream]) {
      socket.on("error", close);
      socket.on("close", close);
    }
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const address = server.address() as net.AddressInfo;
  return {
    port: address.port, boundary,
    get tripped() { return tripped; },
    async close() {
      for (const socket of sockets) socket.destroy();
      await new Promise<void>(resolve => server.close(() => resolve()));
    },
  };
}
