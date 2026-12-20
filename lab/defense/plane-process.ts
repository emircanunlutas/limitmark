/**
 * Harness-side handle on the Defense Plane child process. The plane is spawned with an IPC pipe; everything it emits goes straight
 * into the collector, which acknowledges each frame (flow control for the plane's bounded queue).
 *
 * The plane's process exit is observed here. An exit the harness did not ask for is a crash: it is recorded in the collector, and the
 * run is INVALID. Events the plane had already delivered are untouched; events it had not are lost and detected.
 */
import { fork, type ChildProcess } from "node:child_process";
import path from "node:path";
import { REPOSITORY_ROOT } from "../evidence/manifest";
import type { PlaneControl, PlaneInit, PlaneMessage } from "../../defense/plane/protocol";
import type { L2Params } from "../../defense/plane/l2-protocol";
import type { FenceRequest, FinalityReport } from "../../defense/core/finality";
import type { DrainTarget } from "../../defense/core/ledger";
import type { CollectorSink, PlaneFin } from "./collector";
import type { RoleLaunch } from "./private-browser/finite-role";

const PLANE_ENTRY = path.join(REPOSITORY_ROOT, "defense", "plane", "main.ts");
/** The Slice-3 production entry (L2 always present, no injected dependency). */
export const PLANE_L2_ENTRY = path.join(REPOSITORY_ROOT, "defense", "plane", "main-l2.ts");

/**
 * `l2` is meaningful only to an entry whose composition has L2. `ingress` (the one reviewed fixed public bind) and `telemetry` (one tick per
 * interval) are field-qualification options: absent, the plane binds 127.0.0.1 on an ephemeral port and emits no ticks, exactly as before.
 * `assets` (browser delivery) is the protected build's exact static asset list; absent, no asset is admitted.
 */
export type PlaneStartOptions = Omit<PlaneInit, "type"> & { l2?: L2Params; ingress?: { ip: string; port: number }; telemetry?: { tickMs: number }; assets?: readonly string[]; authorizationPage?: true; localOpenReads?: true; privateReadPool?: true; privateInquiryKey?: string };

export class PlaneProcess {
  private exited = false;
  private stopping = false;
  private finWaiter: ((fin: PlaneFin | null) => void) | null = null;
  private readonly exitWaiters: (() => void)[] = [];
  private readonly extraListeners: ((message: { type: string }) => void)[] = [];

  private constructor(private readonly child: ChildProcess, private readonly collector: CollectorSink, readonly port: number) {
    child.on("message", (raw) => this.onMessage(raw as PlaneMessage));
    child.on("exit", (code, signal) => {
      this.exited = true;
      if (!this.stopping) this.collector.planeExited(`plane exited unexpectedly: code ${code ?? "none"} signal ${signal ?? "none"}`);
      this.finWaiter?.(null);
      for (const wake of this.exitWaiters.splice(0)) wake();
    });
  }

  static async start(collector: CollectorSink, options: PlaneStartOptions, timeoutMs = 20_000, entry: string = PLANE_ENTRY, authority?: RoleLaunch): Promise<PlaneProcess> {
    if (authority && entry !== PLANE_L2_ENTRY) throw new Error("Expected private L2 composition");
    const child = fork(authority ? path.join(REPOSITORY_ROOT, "lab/defense/private-browser/finite-plane-main.ts") : entry, [], {
      execArgv: process.execArgv, cwd: REPOSITORY_ROOT,
      stdio: ["ignore", "ignore", "ignore", "ipc", ...(authority ? [authority.fd] : [])], serialization: "json",
    });
    authority?.attach(child);
    return new Promise<PlaneProcess>((resolve, reject) => {
      let instance: PlaneProcess | null = null;
      const timer = setTimeout(() => { child.kill("SIGKILL"); reject(new Error("the defense plane did not become ready")); }, timeoutMs);
      const early = (raw: unknown) => {
        const message = raw as PlaneMessage;
        if (message.type === "ready") {
          clearTimeout(timer);
          child.off("message", early);
          instance = new PlaneProcess(child, collector, message.port);
          resolve(instance);
        }
      };
      child.on("message", early);
      child.once("exit", () => { if (instance === null) { clearTimeout(timer); reject(new Error("the defense plane exited before it was ready")); } });
      child.send({ type: "init", ...options } satisfies PlaneControl);
    });
  }

  private onMessage(message: PlaneMessage): void {
    if (message.type === "events") {
      const received = this.collector.ingestFrame(message);
      this.send({ type: "ack", received });
    } else if (message.type === "fin_result") {
      // A fenced FIN (continuous evidence) is answered with the producer's finality report; it is passed on unchanged.
      const { finality, drainTarget } = message as { finality?: FinalityReport; drainTarget?: DrainTarget };
      const fin: PlaneFin = {
        drained: message.drained, channel: message.channel, advisory: message.advisory,
        ...(finality !== undefined && { finality }), ...(drainTarget !== undefined && { drainTarget }),
      };
      this.collector.planeFinished(fin);
      this.finWaiter?.(fin);
    } else if (typeof (message as { type?: unknown }).type === "string") {
      for (const listener of this.extraListeners) listener(message as { type: string });
    }
  }

  /** Harness-only: a listener for message types the standard plane protocol does not define (a harness entry's own replies). */
  onExtra(listener: (message: { type: string }) => void): void { this.extraListeners.push(listener); }

  /** Harness-only: sends a control message the standard protocol does not define. Reachable only over this IPC pipe. */
  sendControl(message: object): void { if (!this.exited && this.child.connected) this.child.send(message, () => undefined); }

  private send(message: PlaneControl): void {
    if (!this.exited && this.child.connected) this.child.send(message, () => undefined);
  }

  get hasExited(): boolean { return this.exited; }

  /** The child process id (the exposure proof and the /proc sampler need it). */
  get pid(): number | undefined { return this.child.pid; }

  /** Test/lab control: arms an L1 fault on the next `remaining` evaluations. Only reachable through this IPC pipe. */
  injectFault(kind: "throw" | "hang" | "sign", remaining: number): void { this.send({ type: "fault", kind, remaining }); }

  /**
   * Asks the plane to drain its channel and report its final state. Null when the plane is gone or does not answer in time. With a
   * `fence` (continuous evidence), the plane first fences that segment and reports its finality (defense/core/finality.ts).
   */
  async finish(timeoutMs: number, fence?: FenceRequest): Promise<PlaneFin | null> {
    if (this.exited) return null;
    return new Promise<PlaneFin | null>((resolve) => {
      const timer = setTimeout(() => { this.finWaiter = null; resolve(null); }, timeoutMs);
      this.finWaiter = (fin) => { clearTimeout(timer); this.finWaiter = null; resolve(fin); };
      this.send({ type: "fin", ...(fence !== undefined && { fence }) } as PlaneControl);
    });
  }

  /** Simulates a crash: the process is killed without any chance to flush. */
  crash(): void { if (!this.exited) this.child.kill("SIGKILL"); }

  async stop(timeoutMs = 5_000): Promise<void> {
    this.stopping = true;
    if (this.exited) return;
    this.send({ type: "stop" });
    await new Promise<void>((resolve) => {
      const timer = setTimeout(() => { this.child.kill("SIGKILL"); }, timeoutMs);
      this.exitWaiters.push(() => { clearTimeout(timer); resolve(); });
      if (this.exited) { clearTimeout(timer); resolve(); }
    });
  }
}
