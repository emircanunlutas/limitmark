import { fork, type ChildProcess, type ForkOptions } from "node:child_process";
import { join } from "node:path";
import { Socket } from "node:net";
import { REPOSITORY_ROOT } from "../../evidence/manifest";
import { authorityDescriptor, type FiniteRole } from "./finite-profile";
import { HEARTBEAT_MS, HEALTH_LIMIT_MS } from "./finite-wire";

type Result = { type: string; [key: string]: unknown };
type Request = { expect: string; resolve: (value: Result) => void; reject: (reason: Error) => void };
const startup = 70_000;
const failed = () => new Error("Finite peer unavailable");

/**
 * Supervision channel only. At most one control operation per peer, never a retry.
 * Authority traffic uses different, inherited descriptors and does not pass through here.
 */
export class FinitePeer {
  private readonly child: ChildProcess;
  private readonly heartbeat: NodeJS.Timeout;
  private last = performance.now();
  private watching = false;
  private failed = false;
  private stopping = false;
  private request?: Request;
  private readonly closed: Promise<void>;
  private readonly pipes = new Set<number>();

  constructor(
    private readonly kind: "group" | "owner", private readonly abort: (reason: Error) => void,
    topology?: number | readonly [Socket, Socket],
  ) {
    if (process.platform !== "linux") throw failed();
    const path = join(REPOSITORY_ROOT, "lab", "defense", "private-browser", "finite-" + kind + "-main.ts");
    const stdio: Exclude<ForkOptions["stdio"], string | undefined> = ["ignore", "ignore", "ignore", "ipc"];
    if (kind === "group") {
      if (typeof topology === "number") throw failed();
      if (topology) stdio.push("pipe", ...topology);
      else stdio.push("pipe", "pipe", "pipe");
    } else if (topology !== undefined) {
      if (typeof topology !== "number" || !Number.isSafeInteger(topology) || topology < 1 || topology > 128) throw failed();
      for (let i = 0; i < topology; i++) stdio.push("pipe");
    }
    const child = this.child = fork(path, [], {
      cwd: REPOSITORY_ROOT, env: { NODE_ENV: "production", NEXT_TELEMETRY_DISABLED: "1" },
      execArgv: ["--conditions=react-server", "--import", "tsx"],
      stdio,
      serialization: "json",
    });
    if (topology && typeof topology !== "number") for (const endpoint of topology) endpoint.destroy();
    this.heartbeat = setInterval(() => {
      if (performance.now() - this.last > (this.watching ? HEALTH_LIMIT_MS : startup)) this.fail();
    }, HEARTBEAT_MS);
    this.heartbeat.unref();
    this.closed = new Promise(resolve => {
      // A pipe transferred to another process has no local close notification.
      const finish = () => { clearInterval(this.heartbeat); resolve(); };
      child.once("exit", finish);
      child.once("close", finish);
    });
    child.on("error", () => this.fail());
    child.once("disconnect", () => { if (!this.stopping) this.fail(); });
    child.once("exit", (code, signal) => {
      if (!this.stopping || code !== 0 || signal !== null || this.request?.expect !== "exit") return this.fail();
      this.request.resolve({ type: "exit" });
    });
    child.on("message", (raw: Result, handle) => {
      if (handle || !raw || typeof raw.type !== "string") return this.fail();
      if (raw.type === "finite_alive") {
        this.watching = true;
        this.last = performance.now();
        return;
      }
      if (!this.request || raw.type !== this.request.expect || this.stopping) return this.fail();
      this.request.resolve(raw);
    });
  }

  private fail() {
    if (this.failed) return;
    this.failed = true;
    const error = failed();
    this.request?.reject(error);
    this.abort(error);
  }

  /** Transfer the sole parent endpoint once. The group can only inherit the opposite end. */
  pipe(role: FiniteRole | number) {
    if (typeof role === "number" ? this.kind !== "owner" || !Number.isSafeInteger(role) || role < 0 : this.kind !== "group") throw failed();
    const index = typeof role === "number" ? 4 + role : authorityDescriptor(role);
    const endpoint = this.child.stdio[index];
    if (!(endpoint instanceof Socket) || this.pipes.has(index)) throw failed();
    this.pipes.add(index);
    endpoint.on("error", () => this.fail());
    return endpoint;
  }

  command(message: object, expect: string, socket?: Socket, timeout = 10_000): Promise<Result> {
    if (this.failed || this.request || this.stopping || !this.child.connected) return Promise.reject(failed());
    if (expect === "exit") this.stopping = true;
    return new Promise<Result>((resolve, reject) => {
      const timer = setTimeout(() => this.fail(), timeout);
      const done = () => { clearTimeout(timer); this.request = undefined; };
      this.request = {
        expect, resolve: answer => { done(); resolve(answer); }, reject: error => { done(); reject(error); },
      };
      try {
        this.child.send(message, socket, { keepOpen: false }, error => { if (error) this.fail(); });
      } catch { this.fail(); }
    });
  }

  async stop() {
    await this.command({ type: "stop" }, "exit");
    await this.closed;
    if (this.failed) throw failed();
  }

  terminate() {
    this.failed = true;
    this.request?.reject(failed());
    if (this.child.exitCode === null && this.child.signalCode === null) this.child.kill("SIGKILL");
    return this.closed;
  }
}
