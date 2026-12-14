"""Convert authorized local P3.2R evidence into node_exporter textfile gauges."""
import argparse
from collections import Counter, defaultdict
from datetime import datetime
import json
import math
import os
from pathlib import Path
import re
import sys
import tempfile
import time
try:
    import resource
except ImportError:
    resource = None


LINE_LIMIT = 4 * 1024 ** 2
DOCUMENT_LIMIT = 64 * 1024 ** 2
AUDIT_LIMIT = 1024 ** 3
RUN_ID = re.compile(r"[a-z0-9][a-z0-9-]{2,30}", re.ASCII)
SAFE_LABEL = re.compile(r"[a-zA-Z0-9_.:-]{1,80}", re.ASCII)
COMPONENTS = {"gate": "gate-container", "edge": "edge-container", "app": "app-container"}
WORKLOADS = {"gateway", "collector-ingress-relay", "app-slot", "plane", "boundary", "guarded-next-app"}
GATEWAY_EVENTS = {"visitor_denied", "visitor_authorized", "gateway_queued", "gateway_refused",
                  "gateway_cancelled", "ingress_response", "upstream_failure", "delivery_finished",
                  "delivery_reset"}
REFUSALS = {"shutdown", "post-busy", "socket-busy", "queue-full", "visitor-wait-limit", "queue-deadline"}
GUARD_REASONS = {"component-disappeared", "listener-boundary", "cgroup-oom", "evidence-storage-headroom",
                 "chain-status", "producer-finality", "memory-headroom", "window-time-limit",
                 "sample-count-limit", "watchdog-error", "watchdog-signal"}
ROUTES = {"/": "home", "/gizlilik": "privacy", "/test-yetkilendirmesi": "authorization",
          "/test-talep-et": "inquiry-page"}


def numeric(value):
    return type(value) in (int, float) and math.isfinite(value) and value >= 0


def decimal(value):
    return int(value) if isinstance(value, str) and value.isascii() and value.isdecimal() else None


def safe(value):
    return value if isinstance(value, str) and SAFE_LABEL.fullmatch(value) else "unknown"


def limited_text(path, limit):
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("evidence exceeds size limit")
    return raw.decode("utf-8-sig")


def document(path):
    value = json.loads(limited_text(path, DOCUMENT_LIMIT))
    if not isinstance(value, dict):
        raise ValueError("expected JSON object")
    return value


def records(path):
    """Read newline-terminated objects from a stopped producer."""
    if path.stat().st_size > AUDIT_LIMIT:
        raise ValueError("JSONL exceeds size limit")
    with path.open("rb") as stream:
        consumed = 0
        while raw := stream.readline(LINE_LIMIT + 1):
            consumed += len(raw)
            if consumed > AUDIT_LIMIT or len(raw) > LINE_LIMIT or not raw.endswith(b"\n"):
                raise ValueError("oversized or torn JSONL")
            value = json.loads(raw.decode("utf-8-sig"))
            if not isinstance(value, dict):
                raise ValueError("expected JSONL object")
            yield value


def latest_sample(path):
    """Bounded reverse read of the latest complete line while the producer is active."""
    with path.open("rb") as stream:
        size = stream.seek(0, os.SEEK_END)
        start = max(0, size - 2 * LINE_LIMIT - 2)
        stream.seek(start)
        tail = stream.read(size - start)
    lines = tail.split(b"\n")
    if start:
        lines = lines[1:]
    if len(lines) < 2 or len(lines[-2]) > LINE_LIMIT:
        raise ValueError("no complete bounded sampler record")
    value = json.loads(lines[-2].decode("utf-8-sig"))
    if not isinstance(value, dict):
        raise ValueError("expected sampler object")
    return value


def iso_seconds(value):
    if not isinstance(value, str):
        raise ValueError("missing timestamp")
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        raise ValueError("timestamp lacks timezone")
    return parsed.timestamp()


def percentile(values, percent):
    return values[math.ceil(len(values) * percent / 100) - 1]


class Metrics:
    def __init__(self, run, mode, stage):
        self.context = {"run": run, "data_mode": mode, "stage": stage}
        self.rows = {}

    def observe(self, name, value, **labels):
        if not numeric(value):
            return
        labels = self.context | labels
        if not all(SAFE_LABEL.fullmatch(label) for label in labels.values()):
            raise ValueError("invalid metric label")
        key = (name, tuple(sorted(labels.items())))
        if key in self.rows:
            raise ValueError("duplicate metric series")
        self.rows[key] = value

    def latency(self, values, **labels):
        self.observe("latency_samples", len(values), **labels)
        if values:
            values = sorted(values)
            for quantile in (50, 95, 99):
                self.observe("latency_seconds", percentile(values, quantile) / 1000,
                             quantile=f"p{quantile}", **labels)

    def timestamp(self, source, timestamp):
        self.observe("source_timestamp_seconds", timestamp, source=source)

    def exposition(self):
        previous = None
        for (name, labels), value in sorted(self.rows.items()):
            if previous != name:
                yield f"# TYPE p32r_{name} gauge\n"
                previous = name
            suffix = ",".join(f'{key}="{label}"' for key, label in labels)
            yield f"p32r_{name}{{{suffix}}} {value}\n"


def pressure(m, text, kind, **labels):
    for line in (text or "").splitlines():
        scope, _, fields = line.partition(" ")
        if scope in ("some", "full"):
            parsed = dict(field.split("=", 1) for field in fields.split())
            m.observe("pressure_ratio", float(parsed["avg10"]) / 100,
                      resource=kind, scope=scope, **labels)


def mesh_host(m, row):
    ticks = row.get("ticksPerS")
    cpu = next((line.split()[1:] for line in (row.get("stat") or "").splitlines()
                if line.startswith("cpu ")), [])
    if numeric(ticks) and ticks > 0 and len(cpu) >= 8:
        # Guest counters already appear within user/nice and must not be added again.
        for mode, value in zip(("user", "nice", "system", "idle", "iowait", "irq", "softirq", "steal"), cpu):
            m.observe("host_cpu_seconds", int(value) / ticks, state=mode)
    for kind in ("cpu", "memory", "io"):
        pressure(m, row.get(f"pressure/{kind}"), kind, component="host")
    for line in (row.get("diskstats") or "").splitlines():
        _, _, device, *values = line.split()
        if SAFE_LABEL.fullmatch(device) and not device.startswith(("loop", "ram")) and len(values) >= 11:
            for name, index, scale in (("read_operations", 0, 1), ("write_operations", 4, 1),
                                       ("read_seconds", 3, 1000), ("write_seconds", 7, 1000),
                                       ("busy_seconds", 9, 1000), ("weighted_seconds", 10, 1000),
                                       ("in_progress", 8, 1)):
                m.observe(f"disk_{name}", int(values[index]) / scale, device=device)
    for line in (row.get("net/dev") or "").splitlines()[2:]:
        interface, _, stat = line.strip().partition(":")
        values = stat.split()
        if SAFE_LABEL.fullmatch(interface) and len(values) >= 12:
            for direction, offset in (("receive", 0), ("transmit", 8)):
                for name, index in (("bytes", 0), ("errors", 2), ("drops", 3)):
                    m.observe(f"network_{name}", int(values[offset + index]), interface=interface,
                              direction=direction)
    if numeric(ticks) and ticks > 0 and isinstance(row.get("hostProcesses"), list):
        # Process snapshots are sparse. Never turn an absent 10s inventory into a zero.
        ssh = Counter()
        for _, name, _, cpu_ticks in row["hostProcesses"]:
            if name in {"ssh", "sshd", "sshd-session"}:
                ssh[name] += cpu_ticks
        # The sum can fall when workers exit. Raw samples remain the PID/start-time analysis source.
        for role, total in ssh.items():
            m.observe("ssh_live_process_cpu_seconds", total / ticks, role=role)


def scrape_sampler(m, row):
    if not numeric(row.get("atMs")):
        raise ValueError("missing sampler timestamp")
    m.timestamp("sampler", row["atMs"] / 1000)
    for metric, field in (("host_memory_available_bytes", "hostMemoryAvailable"),
                          ("evidence_disk_free_bytes", "freeBytes"), ("gateway_audit_bytes", "auditBytes")):
        m.observe(metric, row.get(field))
    if isinstance(row.get("listeners"), list):
        m.observe("listener_boundary_ok", int(set(row["listeners"]) == {"127.0.0.1:18642", "127.0.0.1:18643"}))
    processes = Counter()
    observed_workloads = set()
    for part, group in row.get("groups", {}).items():
        if part not in COMPONENTS:
            continue
        component = COMPONENTS[part]
        m.observe("component_up", 1, component=component)
        for name, source in (("cgroup_cpu_seconds", "usage_usec"), ("cgroup_throttled_seconds", "throttled_usec")):
            value = group.get("cpu", {}).get(source)
            if numeric(value):
                m.observe(name, value / 1_000_000, component=component)
        for kind in ("current", "max"):
            m.observe("cgroup_memory_bytes", decimal(group.get(f"memory.{kind}")), kind=kind, component=component)
        for kind in ("anon", "file", "kernel", "slab", "sock", "shmem"):
            m.observe("cgroup_memory_bytes", group.get("memory", {}).get(kind), kind=kind, component=component)
        for event in ("oom", "oom_kill", "high", "max"):
            m.observe("cgroup_memory_events", group.get("events", {}).get(event), event=event, component=component)
        for kind in ("cpu", "memory", "io"):
            pressure(m, group.get(f"{kind}.pressure"), kind, component=component)
        for proc in group.get("processes", []):
            for workload in set(proc.get("labels", ())) & WORKLOADS:
                observed_workloads.add(workload)
                # Main thread only. Delay accounting disabled is missing data.
                schedstat = proc.get("schedstat", {}).get(str(proc.get("pid")))
                if row.get("sys/kernel/sched_schedstats") == "1" and schedstat:
                    fields = schedstat.split()
                    if len(fields) >= 2:
                        processes[workload] += int(fields[1])
    for workload in observed_workloads:
        m.observe("component_up", 1, component=workload)
    for workload, value in processes.items():
        m.observe("main_thread_live_wait_seconds", value / 1_000_000_000, component=workload)
    mesh_host(m, row)


def chain_status(m, status):
    if status.get("schema") != "private-browser-continuous-status-v1":
        raise ValueError("unexpected chain status schema")
    m.timestamp("chain", iso_seconds(status["updatedAt"]))
    state = status.get("state")
    if state in {"running", "starting", "stopped", "failed", "stopping"}:
        m.observe("chain_running", int(state == "running"))
        m.observe("chain_state", 1, state=state)
    for key in ("tlsErrors", "httpRefusals", "busyRefusals", "evidenceRefusals", "admitted", "inFlight"):
        m.observe("ingress_events", status.get("ingress", {}).get(key), event=key)
    store = status.get("store", {})
    m.observe("chain_bytes", store.get("bytes"))
    m.observe("chain_segments", store.get("segments"))
    if type(store.get("verdict", {}).get("ok")) is bool:
        m.observe("chain_storage_ok", int(store["verdict"]["ok"]))
    evidence = status.get("evidence", {})
    for key in ("opened", "sealed", "complete", "incomplete", "sealFailures", "lateEvents", "final",
                "notFinal", "postSealEvents", "fencedArrivals", "finalityViolations"):
        m.observe("chain_events", evidence.get("totals", {}).get(key), event=key)
    for stream in ("plane", "boundary", "app"):
        for event in ("dropped", "violations", "fenced"):
            m.observe("chain_stream_events", evidence.get("streams", {}).get(stream, {}).get(event),
                      stream=stream, event=event)


def scrape_live(evidence):
    def emit(m):
        scrape_sampler(m, latest_sample(evidence / "samples.jsonl"))
        if (evidence / "chain/finality-violation.json").is_file():
            m.observe("finality_violation", 1)
        stop = evidence / "guard-stop.txt"
        if stop.is_file():
            stamp, reason = limited_text(stop, 1024).strip().split(maxsplit=1)
            m.timestamp("guard-stop", iso_seconds(stamp))
            m.observe("watchdog_stop", 1, reason=reason if reason in GUARD_REASONS else "unknown")
    return emit




def route_class(path):
    if path in ROUTES:
        return ROUTES[path]
    if isinstance(path, str) and path.startswith("/_next/static/"):
        return "asset"
    return "unknown"


def http_status(code):
    return str(code) if type(code) is int and 100 <= code <= 599 else "unknown"


def status_outcome(row):
    if row.get("error"):
        return "deadline" if row["error"] == "deadline" else "transport-error"
    return http_status(row.get("status"))


def client_window(m, path, window, receipt_routes):
    outcomes = Counter()
    durations = defaultdict(list)
    phases = Counter()
    drops = Counter()
    terminal = None
    last_timestamp = None
    headroom_cpu = []
    headroom_loop = []
    for row in records(path):
        kind = row.get("kind")
        if kind not in {"request", "start", "end", "skip", "generator"} or terminal is not None:
            raise ValueError("unexpected read-window record")
        phases[kind] += 1
        if kind == "generator":
            if numeric(row.get("cpuCores")):
                headroom_cpu.append(row["cpuCores"])
            if numeric(row.get("eventLoopP99Ms")):
                headroom_loop.append(row["eventLoopP99Ms"])
        if kind == "skip":
            reason = row.get("reason")
            drops[reason if reason in {"in-flight-cap", "scheduler-late"} else "unknown"] += 1
        if kind == "request":
            route = route_class(row.get("route"))
            outcome = status_outcome(row)
            outcomes[route, outcome] += 1
            receipt = row.get("receipt")
            if receipt:
                if receipt in receipt_routes:
                    raise ValueError("duplicate client receipt")
                receipt_routes[receipt] = route
            for column, timing in (("ttfbMs", "client-ttfb"), ("fullMs", "client-full")):
                if numeric(row.get(column)):
                    durations[timing, route, outcome].append(row[column])
        if kind == "end":
            terminal = row
        if numeric(row.get("atMs")):
            last_timestamp = row["atMs"]
    if last_timestamp is not None:
        m.observe("window_timestamp_seconds", last_timestamp / 1000, window=window, source="reads")
    accounted = bool(terminal and phases["start"] == 1 and
                     terminal.get("issued") == phases["request"] == terminal.get("observed") and
                     terminal.get("skipped") == phases["skip"] and
                     terminal.get("planned") == phases["request"] + phases["skip"])
    m.observe("generator_schedule_accounted", int(accounted), window=window)
    m.observe("window_items", phases["request"], window=window, event="terminal-observed")
    if terminal:
        for field in ("issued", "planned", "observed", "skipped", "errors", "refused", "unexpected", "maxPending"):
            m.observe("window_items", terminal.get(field), window=window, event=field)
        m.observe("generator_normal_closeout", int(terminal.get("stopReason") == "schedule-complete"), window=window)
    for reason in ("in-flight-cap", "scheduler-late", "unknown"):
        if accounted or reason in drops:
            m.observe("generator_drops", drops[reason], window=window, reason=reason)
    for (route, status), count in outcomes.items():
        m.observe("window_outcomes", count, window=window, route=route, status=status)
    for (timing, route, status), values in durations.items():
        m.latency(values, timing=timing, window=window, route=route, status=status)
    if headroom_cpu:
        m.observe("generator_peak_cpu_cores", max(headroom_cpu), window=window)
    if headroom_loop:
        m.observe("generator_max_sampled_loop_p99_seconds", max(headroom_loop) / 1000, window=window)
    return accounted


def browser_window(m, path, window, receipt_routes):
    report = document(path)
    m.observe("window_timestamp_seconds", iso_seconds(report["endedAt"]), window=window, source="browser")
    counts = Counter()
    journeys = report["journeys"]
    for row in journeys:
        disposition = ("passed" if row["complete"] else
                       row.get("error") if row.get("error") in {"Error", "AssertionError", "TimeoutError"} else "unknown-failure")
        counts[disposition] += 1
    for row in report["responses"]:
        if receipt := row.get("receipt"):
            if receipt in receipt_routes:
                raise ValueError("duplicate client receipt")
            receipt_routes[receipt] = route_class(row.get("route"))
    for status in ("passed", "Error", "AssertionError", "TimeoutError", "unknown-failure"):
        m.observe("browser_journeys", counts[status], window=window, status=status)
    for metric, key in (("browser_request_failures", "failures"), ("browser_blocked_requests", "blocked")):
        m.observe(metric, len(report[key]), window=window)


def gateway_window(m, path, routes):
    events = Counter()
    refused = Counter()
    cancelled = Counter()
    delivered = Counter()
    latencies = defaultdict(list)
    pending = {}
    gateway_receipts = set()
    first = None
    last = None
    for row in records(path):
        kind = row["kind"]
        ident = row["id"]
        if kind not in GATEWAY_EVENTS or not isinstance(ident, str):
            raise ValueError("unexpected gateway event")
        now = iso_seconds(row["at"])
        if first is None:
            first = now
        if last is not None and now < last:
            raise ValueError("gateway clock moved backwards")
        last = now
        events[kind] += 1
        # The gateway opens a fresh audit and gives each request a new UUID. Every later event belongs to an
        # open authorized request and occurs at most once, so duplicated, orphaned or replayed lines are corrupt.
        if kind == "visitor_authorized":
            if ident in pending:
                raise ValueError("repeated gateway authorization")
            pending[ident] = {"kinds": set()}
        elif kind != "visitor_denied":
            if ident not in pending:
                raise ValueError("gateway event for an unknown or closed request")
            if kind in pending[ident]["kinds"]:
                raise ValueError("repeated gateway event")
            pending[ident]["kinds"].add(kind)
        if kind in {"ingress_response", "delivery_reset", "upstream_failure"} and (receipt := row.get("receipt")) is not None:
            if receipt in gateway_receipts:
                raise ValueError("duplicate gateway receipt")
            gateway_receipts.add(receipt)
        if kind in {"gateway_refused", "gateway_cancelled", "upstream_failure", "ingress_response"} or (
                kind == "delivery_reset" and row.get("receipt")):
            state = pending.get(ident, {})
            route = routes.get(row.get("receipt"), "unknown")
            status = http_status(row.get("status"))
            if kind in {"gateway_refused", "gateway_cancelled"}:
                outcome = row.get("admissionRefusal")
                if kind == "gateway_refused":
                    refused[outcome if outcome in REFUSALS else status] += 1
                else:
                    reason = row.get("cancellation")
                    cancelled[reason if reason in {"connection-closed", "earlier-response-failed"} else "unknown"] += 1
            if (queued := state.get("queued")) is not None:
                delta_ms = round((now - queued) * 1000)
                latencies[route, kind, status].append(delta_ms)
            if kind == "ingress_response" and ident in pending:
                state["response"] = (route, status)
                state.pop("queued", None)
            else:
                pending.pop(ident, None)
        if kind == "gateway_queued":
            if ident not in pending or "queued" in pending[ident]:
                raise ValueError("unpaired gateway queue event")
            pending[ident]["queued"] = now
        if kind in {"delivery_reset", "delivery_finished"}:
            state = pending.pop(ident, {})
            if kind == "delivery_finished":
                delivered[state.get("response", ("unknown", "unknown"))] += 1
        if len(pending) > 4096 or events["delivery_finished"] > 2_000_000:
            raise ValueError("gateway aggregation limit reached")
    if first is None:
        raise ValueError("empty gateway audit")
    for kind in GATEWAY_EVENTS:
        m.observe("gateway_events", events[kind], event=kind)
    m.timestamp("gateway", last)
    m.observe("gateway_audit_span_seconds", last - first)
    m.observe("gateway_pending_at_export", len(pending))
    m.observe("gateway_queued_without_outcome", sum("queued" in row for row in pending.values()))
    for reason, count in refused.items():
        m.observe("gateway_refusals", count, reason=reason)
    for reason, count in cancelled.items():
        m.observe("gateway_cancellations", count, reason=reason)
    for (route, status), count in delivered.items():
        m.observe("gateway_delivered", count, route=route, status=status)
    for (route, kind, status), values in latencies.items():
        m.latency(values, route=route, status=status, timing="gateway-queue-to-outcome", outcome=kind)


def audit_reconciliation(m, report):
    for key in ("admitted", "clientReceipts"):
        m.observe("reconciliation", report.get(key), finding=key)
    for key in ("clientVsJournalStatus", "chainWithoutClientObservation", "directoriesWithNoSummary"):
        if key in report:
            m.observe("reconciliation", len(report[key]), finding=key)
    for key in ("gatewayWithoutChain", "chainWithoutGateway", "clientWithoutGateway",
                "clientVsGatewayStatus", "deliveredWithoutClientObservation"):
        if key in report.get("gateway", {}):
            m.observe("reconciliation", len(report["gateway"][key]), finding=key)
    if "segments" in report:
        m.observe("reconciliation", len(report["segments"]), finding="segments-verified-by-reconciler")
        m.observe("reconciliation", sum(not row["complete"] for row in report["segments"]),
                  finding="incomplete-segments")


def db_reconciliation(m, report):
    m.observe("database_reconciliation", report.get("journals"), finding="journals")
    for key in ("commits", "duplicateInquiryAttributions", "inquiriesWithoutSinglePendingOutbox",
                "mutationWithoutAttribution"):
        if key in report:
            m.observe("database_reconciliation", len(report[key]), finding=key)
    if "commits" in report:
        m.observe("database_reconciliation", sum(len(row["mutationRows"]) != 1 for row in report["commits"]),
                  finding="commits-without-single-mutation")


def capture_checks(m, report):
    """Optional observed commissioning metrics. Estimates have an explicit metric name."""
    m.timestamp("commissioning", iso_seconds(report["observedAt"]))
    for key, metric in (("clockOffsetSeconds", "clock_absolute_offset_seconds"),
                        ("leaseRemainingSeconds", "lease_remaining_seconds"),
                        ("estimatedSpendUsd", "estimated_spend_usd"),
                        ("observedSpendUsd", "observed_spend_usd"),
                        ("fsyncProbeP99Seconds", "fsync_probe_p99_seconds")):
        m.observe(metric, report.get(key))
    if type(report.get("hostIdChanged")) is bool:
        m.observe("host_changed", int(report["hostIdChanged"]))


def file_state(m, evidence):
    found = False
    for part, component in COMPONENTS.items():
        path = evidence / f"{part}.state.json"
        if not path.is_file():
            continue
        found = True
        state = document(path)
        if type(state.get("Running")) is bool:
            m.observe("component_up", int(state["Running"]), component=component)
        m.observe("component_exit_code", state.get("ExitCode"), component=component)
        if type(state.get("OOMKilled")) is bool:
            m.observe("component_oom_exit", int(state["OOMKilled"]), component=component)


    return found


def collect(m, source, emit, **labels):
    # Publish each source transactionally so a malformed record cannot leak partial counts.
    isolated = Metrics(m.context["run"], m.context["data_mode"], m.context["stage"])
    try:
        result = emit(isolated)
        success = result is not False
    except (OSError, ValueError, TypeError, KeyError, AttributeError, IndexError, OverflowError):
        # Evidence may contain credentials and host paths. Send only the source class to stderr.
        print(f"{source}: missing or invalid measurement", file=sys.stderr)
        success = False
    else:
        if m.rows.keys() & isolated.rows.keys():
            raise ValueError("duplicate metric sources")
        m.rows.update(isolated.rows)
    m.observe("source_ok", int(success), source=source, **labels)
    return success


def output_metrics(path, metrics):
    if path.suffix != ".prom":
        raise ValueError("use a dedicated node_exporter .prom file")
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", newline="\n", dir=path.parent,
                                     prefix=".p32r-", suffix=".tmp", delete=False) as stream:
        temporary = Path(stream.name)
        try:
            stream.writelines(metrics.exposition())
            stream.flush()
            os.fsync(stream.fileno())
            stream.close()
            temporary.chmod(0o644)
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", choices=("sample", "closeout"))
    parser.add_argument("run")
    parser.add_argument("evidence", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--historical", action="store_true")
    parser.add_argument("--reads", type=Path, action="append", default=[])
    parser.add_argument("--browser", type=Path, action="append", default=[])
    parser.add_argument("--gateway", type=Path)
    parser.add_argument("--reconciliation", type=Path)
    parser.add_argument("--db-comparison", type=Path)
    parser.add_argument("--checks", type=Path)
    args = parser.parse_args()
    if not RUN_ID.fullmatch(args.run):
        parser.error("run must match the accepted run ID format")
    if len(args.reads) + len(args.browser) > 16:
        parser.error("at most sixteen closeout windows")
    if args.stage == "sample" and any((args.reads, args.browser, args.gateway, args.reconciliation, args.db_comparison)):
        parser.error("read finished windows and optional reports during closeout")
    if args.output.resolve().is_relative_to(args.evidence.resolve()):
        parser.error("write metrics outside the evidence directory")

    start_wall = time.monotonic()
    start_cpu = time.process_time()
    metrics = Metrics(args.run, "historical" if args.historical else "live", args.stage)
    results = []
    if args.stage == "sample":
        results.append(collect(metrics, "live-sample", scrape_live(args.evidence)))
        results.append(collect(metrics, "chain", lambda m: chain_status(m, document(args.evidence / "chain/status.json"))))
        if args.checks is not None:
            results.append(collect(metrics, "commissioning", lambda m: capture_checks(m, document(args.checks))))
    else:
        receipt_routes = {}

        def read_window(m, path, window, convert, found):
            result = convert(m, path, window, found)
            if receipt_routes.keys() & found.keys() or len(receipt_routes) + len(found) > 1_000_000:
                raise ValueError("duplicate receipt across windows or receipt join limit reached")
            return result

        for source, files, convert in (("reads", args.reads, client_window), ("browser", args.browser, browser_window)):
            for index, path in enumerate(files):
                window = f"{source}-{index + 1}"
                # Failed windows may have yielded receipts before parsing stopped. Do not publish those joins.
                found = {}
                success = collect(metrics, source, lambda m: read_window(m, path, window, convert, found),
                                  window=window)
                if success:
                    receipt_routes.update(found)
                results.append(success)
        if args.gateway:
            results.append(collect(metrics, "gateway", lambda m: gateway_window(m, args.gateway, receipt_routes)))
        for source, path, handler in (
            ("reconciliation", args.reconciliation, audit_reconciliation),
            ("database", args.db_comparison, db_reconciliation),
            ("commissioning", args.checks, capture_checks),
        ):
            if path is not None:
                results.append(collect(metrics, source, lambda m: handler(m, document(path))))
        if any((args.evidence / f"{part}.state.json").is_file() for part in COMPONENTS):
            results.append(collect(metrics, "component-exit", lambda m: file_state(m, args.evidence)))
    metrics.observe("converter_cpu_seconds", time.process_time() - start_cpu)
    metrics.observe("converter_wall_seconds", time.monotonic() - start_wall)
    if resource is not None:
        peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        if sys.platform == "linux":
            metrics.observe("converter_peak_rss_bytes", peak * 1024)
    metrics.observe("converter_timestamp_seconds", time.time())
    output_metrics(args.output, metrics)
    return 0 if results and all(results) else 2


if __name__ == "__main__":
    sys.exit(main())
