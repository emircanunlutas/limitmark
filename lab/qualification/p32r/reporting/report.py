"""Summarize preserved P3.2R evidence without starting or controlling experiments."""
import argparse
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
import hashlib
import json
import math
from pathlib import Path, PureWindowsPath
import re
import sys


class Broken(Exception):
    """Required evidence cannot be interpreted."""


class Missing(Broken):
    """Required evidence is absent or unfinished."""


def require(condition, message):
    if not condition:
        raise Broken(message)


def count(value):
    return type(value) is int and value >= 0


def numeric(value):
    return type(value) is int or type(value) is float and math.isfinite(value)


def timestamp(value):
    when = datetime.fromisoformat(value)
    require(when.utcoffset() is not None, "timestamp lacks UTC offset")
    return when


def object_(value):
    require(isinstance(value, dict), "expected an object")
    return value


def array(value):
    require(isinstance(value, list), "expected an array")
    return value


def source_path(root, relative):
    require(isinstance(relative, str) and relative, "invalid evidence path")
    path = Path(relative)
    require(re.fullmatch(r"[A-Za-z0-9_./ -]+", relative)
            and not path.is_absolute() and not PureWindowsPath(relative).anchor
            and "\\" not in relative and ":" not in relative and ".." not in path.parts,
            "evidence path must be portable and relative")
    path = (root / path).resolve()
    require(path.is_relative_to(root), "evidence path escapes root")
    return path


def source_json(path):
    text = path.read_text(encoding="utf-8-sig")
    try:
        return object_(json.loads(text))
    except json.JSONDecodeError as error:
        if not text.endswith("\n") and (error.pos == len(text) or error.msg.startswith("Unterminated string")):
            raise Missing("unfinished JSON document") from error
        raise


def jsonl(path):
    with path.open(encoding="utf-8-sig") as stream:
        for line in stream:
            if not line.endswith("\n"):
                raise Missing("unfinished JSONL line")
            yield object_(json.loads(line))


def stats(values):
    require(all(numeric(value) and value >= 0 for value in values), "invalid latency sample")
    ordered = sorted(values)
    n = len(ordered)
    return {"n": n, **{f"p{p}": ordered[(n * p + 99) // 100 - 1] if n else None
                       for p in (50, 95, 99)}}


CLIENT_STOPS = {
    "generator-headroom": ("instrumentation", True),
    "evidence-backpressure": ("instrumentation", True),
    "transport-error-rate": ("transport", True),
    "unexpected-status": ("unattributed", False),
    "sustained-refusal": ("product", False),
    "operator": ("operator", False),
    "operator-hangup": ("operator", False),
}

WATCHDOG_STOPS = {
    "watchdog-error": ("instrumentation", True),
    "watchdog-signal": ("unattributed", True),
    "component-disappeared": ("unattributed", False),
    "chain-status": ("unattributed", True),
    "cgroup-oom": ("product", False),
    "producer-finality": ("product", True),
    "listener-boundary": ("product", True),
    "evidence-storage-headroom": ("infrastructure", True),
    "memory-headroom": ("infrastructure", True),
    "window-time-limit": ("safety-limit", False),
    "sample-count-limit": ("instrumentation", True),
}


def marker(path):
    time, reason = path.read_text(encoding="utf-8-sig").strip().split(" ", 1)
    require(re.fullmatch(r"[a-z][a-z0-9-]*", reason), "invalid watchdog reason")
    return {"at": timestamp(time).isoformat(), "reason": reason}


def closeout(path):
    data = source_json(path)
    require(data.get("schema") == "p32r-closeout-v1", "invalid closeout schema")
    started, ended = timestamp(data["stopRequestedAt"]), timestamp(data["finishedAt"])
    require(ended >= started, "closeout ends before stop request")
    require(data.get("outcome") in {"normal", "abnormal"} and count(data.get("exitCode")),
            "invalid closeout outcome or exit code")
    require(data["outcome"] != "normal" or data["exitCode"] == 0, "normal closeout has nonzero exit code")
    require(re.fullmatch(r"[a-z][a-z0-9-]*", data["reason"]), "invalid closeout reason")
    return {key: data[key] for key in ("outcome", "exitCode", "reason", "stopRequestedAt", "finishedAt")}


def component_state(path):
    # `docker inspect -f '{{json .State}}'` of a stopped container, as stack.sh preserves it at closeout.
    data = source_json(path)
    require(type(data.get("Running")) is bool and type(data.get("OOMKilled")) is bool and count(data.get("ExitCode")),
            "invalid component state")
    failed = data.get("Dead") is True or data.get("Status") == "dead" or bool(data.get("Error"))
    exited = (data.get("Status") == "exited" and data.get("Restarting") is False and
              data.get("Paused") is False and data.get("Dead") is False and data.get("Error") == "" and
              count(data.get("Pid")) and data["Pid"] == 0)
    if exited and not data["Running"] and not data["ExitCode"] and not data["OOMKilled"]:
        require(timestamp(data["FinishedAt"]).year > 1, "gateway has no finish time")
    return {"running": data["Running"], "exitCode": data["ExitCode"], "oomKilled": data["OOMKilled"],
            "exited": exited, "failed": failed,
            "finishedAt": data.get("FinishedAt")}


def read_window(path):
    start = end = None
    sequences = set()
    outcomes, skips = Counter(), Counter()
    generator = {"peakCpuCores": None, "peakEventLoopP99Ms": None}
    durations = defaultdict(list)
    finished, errors, unexpected, issue = 0, 0, 0, 0
    receipts, without_receipt = [], 0
    for row in jsonl(path):
        kind = row.get("kind")
        require(end is None, "row after end")
        if kind == "start":
            require(start is None, "duplicate start row")
            require(all(count(row.get(key)) and row[key] > 0 for key in ("seconds", "rate")), "invalid schedule")
            require(row.get("mode") in ("fresh", "reuse") and
                    ("overload" not in row or type(row["overload"]) is bool),
                    "invalid window settings")
            start = row
            continue
        require(start is not None, "missing start row")
        if kind == "end":
            end = row
        elif kind == "generator":
            for raw, label in (("cpuCores", "peakCpuCores"), ("eventLoopP99Ms", "peakEventLoopP99Ms")):
                require(numeric(row.get(raw)) and row[raw] >= 0, "invalid generator sample")
                if generator[label] is None or row[raw] > generator[label]:
                    generator[label] = row[raw]
        else:
            require(kind in ("skip", "request"), "unknown client row")
            sequence = row["sequence"]
            require(count(sequence) and sequence not in sequences and sequence < start["rate"] * start["seconds"],
                    "invalid or duplicate schedule slot")
            sequences.add(sequence)
            if kind == "skip":
                require(row.get("reason") in ("in-flight-cap", "scheduler-late"), "unknown skip reason")
                skips[row["reason"]] += 1
                continue
            status = row.get("status")
            if status is not None:
                require(type(status) is int and 100 <= status <= 599, "invalid HTTP status")
                outcomes[str(status)] += 1
                unexpected += status not in (200, 503)
            error = row.get("error")
            require(error is None or isinstance(error, str) and bool(error), "invalid request error")
            if error:
                errors += 1
            else:
                require(status is not None, "terminal request has no status or error")
            issue += status == 200 and not error
            finished += 1
            receipt = row.get("receipt")
            require(receipt is None or isinstance(receipt, str) and bool(receipt), "invalid request receipt")
            if receipt:
                receipts.append(receipt)
            elif status == 200 and not error:
                without_receipt += 1
            if status == 200 and not error:
                for key in ("ttfbMs", "fullMs"):
                    if key in row:
                        durations[key].append(row[key])
    if end is None:
        raise Missing("no client end row")
    planned = start["seconds"] * start["rate"]
    stop = end["stopReason"]
    require(re.fullmatch(r"[a-z][a-z0-9-]*", stop), "invalid client stop reason")
    skipped = sum(skips.values())
    expected = {"planned": planned, "issued": finished, "observed": finished, "skipped": skipped,
                "refused": outcomes["503"], "errors": errors, "unexpected": unexpected}
    checked = {key: value for key, value in expected.items() if key != "unexpected" or key in end}
    require(all(count(end.get(key)) and end[key] == checked[key] for key in checked), "client end counters disagree with rows")
    require(stop != "schedule-complete" or planned == finished + skipped, "schedule slots missing despite normal end")
    return {**expected, "successful": issue, "statusCounts": dict(outcomes), "skipReasons": dict(skips),
            "latencyMs": {key: stats(durations[key]) for key in ("ttfbMs", "fullMs")},
            "generator": generator, "stopReason": stop, "overload": start.get("overload"), "mode": start["mode"],
            "receipts": receipt_summary(receipts), "successfulWithoutReceipt": without_receipt}


def receipt_summary(receipts):
    # Chain receipts are "<chain run ID>.r<n>". The join binds client evidence to these runs and counts.
    return {"count": len(receipts), "chainRuns": sorted({receipt.rsplit(".", 1)[0] for receipt in receipts})}


def browser(path):
    data = source_json(path)
    if not data.get("endedAt"):
        raise Missing("no browser end timestamp")
    require(timestamp(data["endedAt"]) >= timestamp(data["startedAt"]), "browser timestamps out of order")
    require(type(data.get("count")) is int and data["count"] in (2, 4, 8), "invalid browser context count")
    journeys, statuses, failures = set(), Counter(), Counter()
    receipts = []
    trip_durations = []
    for row in array(data["journeys"]):
        visitor, phase = row["visitor"], row["pass"]
        require(phase in ("initial", "returning") and re.fullmatch(r"visitor-[1-8]", visitor),
                "invalid browser context or phase")
        require((visitor, phase) not in journeys and type(row.get("complete")) is bool, "invalid browser journey")
        journeys.add((visitor, phase))
        if row["complete"]:
            trip_durations.append(row["ms"])
        else:
            failures["incomplete-journey"] += 1
    for response in array(data["responses"]):
        status = response["status"]
        require(type(status) is int and 100 <= status <= 599, "invalid browser response status")
        statuses[str(status)] += 1
        receipt = response.get("receipt")
        require(receipt is None or isinstance(receipt, str), "invalid browser receipt")
        if receipt:
            receipts.append(receipt)
        else:
            failures["response-without-receipt"] += 1
    failures.update("page-or-console-error" if row.get("error") in ("pageerror", "console-error")
                    else "request-failed" for row in array(data["failures"]))
    failures["external-request-blocked"] = len(array(data["blocked"]))
    expected_journeys = {(f"visitor-{i}", phase) for i in range(1, data["count"] + 1)
                         for phase in ("initial", "returning")}
    if journeys != expected_journeys:
        raise Missing("browser did not write every expected journey")
    require(not trip_durations or sum(statuses.values()) > 0, "completed journey has no responses")
    return {"plannedJourneys": len(expected_journeys), "successfulJourneys": len(trip_durations),
            "statusCounts": dict(statuses), "failures": dict(failures), "journeyLatencyMs": stats(trip_durations),
            "receipts": receipt_summary(receipts)}


def primary_latency(row):
    n = row["n"]
    require(count(n), "invalid gateway observation count")
    result = {key: row.get(key) for key in ("p50", "p95", "p99")}
    values = list(result.values())
    require((n > 0 and all(numeric(value) and value >= 0 for value in values)
             and values == sorted(values)) or (n == 0 and all(value is None for value in values)),
            "invalid gateway latency percentiles")
    return {"n": n, **result}


def reconciliation(path):
    data = source_json(path)
    keys = ("directoriesWithNoSummary", "clientVsJournalStatus")
    results = {key: len(array(data[key])) for key in keys if key in data}
    require("clientVsJournalStatus" in results, "missing client/journal comparison")
    segments = [object_(row) for row in array(data["segments"])]
    require(segments and all(isinstance(row.get("runId"), str) and row["runId"] and type(row.get("complete")) is bool
                             for row in segments), "invalid chain segment summary")
    results["segments"] = len(segments)
    results["unsealedSegments"] = sum(row["complete"] is not True for row in segments)
    results["segmentRunIds"] = sorted({row["runId"] for row in segments})
    results["markedFinalityViolations"] = sum(row["markedViolation"] is True for row in segments)
    for key in ("admitted", "clientReceipts"):
        require(count(data.get(key)), "invalid reconciliation count")
        results[key] = data[key]
    if "gateway" in data:
        gateway = object_(data["gateway"])
        for key in ("gatewayWithoutChain", "chainWithoutGateway", "clientWithoutGateway",
                    "clientVsGatewayStatus", "deliveredWithoutClientObservation"):
            results[key] = len(array(gateway[key]))
        results["gatewayEvents"] = object_(gateway["eventCounts"])
        results["refusalsByReason"] = object_(gateway["refusals"])
        require(all(count(value) for values in (results["gatewayEvents"], results["refusalsByReason"])
                    for value in values.values()), "invalid gateway outcome count")
        results["queueEntryToOutcomeMs"] = primary_latency(object_(gateway["queueEntryToOutcomeMs"]))
    return results


def db_comparison(path):
    data = source_json(path)
    commits = array(data["commits"])
    comparisons = {key: len(array(data[key])) for key in ("duplicateInquiryAttributions",
                   "inquiriesWithoutSinglePendingOutbox", "mutationWithoutAttribution")}
    return {"commits": len(commits), **comparisons,
            "commitsWithoutSingleMutation": sum(len(array(row["mutationRows"])) != 1 for row in commits),
            "commitsWithoutSingleBoundaryProof": sum(len(array(row["boundaryProofRows"])) != 1 for row in commits)}


def chain_status(path):
    data = source_json(path)
    require(data.get("schema") == "private-browser-continuous-status-v1", "invalid chain status schema")
    totals = object_(data["evidence"]["totals"])
    fields = ("incomplete", "postSealEvents", "finalityViolations", "lateEvents", "sealFailures")
    require(data.get("state") in {"starting", "running", "stopping", "stopped"} and
            all(count(totals.get(key)) for key in fields), "invalid chain state")
    return {"state": data["state"], **{key: totals[key] for key in fields}}


def cpu_stat(sample):
    text = sample.get("stat")
    if text is None:
        return None
    values = str(text).splitlines()[0].split()
    require(values[0] == "cpu" and len(values) >= 9, "invalid host CPU statistics")
    return [int(value) for value in values[1:9]]


def resource_trends(path):
    first = last = None
    minimum = {"hostMemoryAvailable": None, "freeBytes": None}
    audit = {"startBytes": None, "endBytes": None, "maxBytes": None}
    cpu_max = dict.fromkeys(("app", "edge", "gate"))
    memory_max = dict(cpu_max)
    steal_max = None
    n = 0
    for sample in jsonl(path):
        require(numeric(sample.get("elapsedS")) and sample["elapsedS"] >= 0, "invalid sampler elapsed time")
        if last is not None:
            elapsed = sample["elapsedS"] - last["elapsedS"]
            require(elapsed > 0, "sampler time did not advance")
            before, after = cpu_stat(last), cpu_stat(sample)
            if before is not None and after is not None:
                deltas = [a - b for a, b in zip(after, before)]
                require(min(deltas) >= 0, "host CPU counters reset")
                if sum(deltas):
                    steal_max = max(steal_max or 0, 100 * deltas[7] / sum(deltas))
        for key in minimum:
            if (value := sample.get(key)) is not None:
                require(count(value), "invalid sampler gauge")
                minimum[key] = value if minimum[key] is None else min(minimum[key], value)
        if (value := sample.get("auditBytes")) is not None:
            require(count(value), "invalid sampler audit bytes")
            audit["maxBytes"] = value if audit["maxBytes"] is None else max(audit["maxBytes"], value)
        if first is None:
            first = sample
        for role in memory_max:
            group = sample["groups"].get(role, {})
            if (value := group.get("memory.current")) is not None:
                value = int(value)
                require(count(value), "invalid cgroup memory gauge")
                memory_max[role] = max(memory_max[role] or 0, value)
            previous = last["groups"].get(role, {}) if last else {}
            before = previous.get("cpu", {}).get("usage_usec")
            after = group.get("cpu", {}).get("usage_usec")
            if before is not None and after is not None:
                require(count(before) and count(after) and after >= before, "invalid or reset cgroup CPU counter")
                cpu_max[role] = max(cpu_max[role] or 0, (after - before) / (elapsed * 1e6))
        last = sample
        n += 1
    if n == 0:
        raise Missing("sampler produced no rows")
    audit["startBytes"], audit["endBytes"] = first.get("auditBytes"), last.get("auditBytes")
    return {"samples": n, "durationSeconds": last["elapsedS"] - first["elapsedS"],
            "peakHostStealPercent": steal_max, "minHostMemoryAvailableBytes": minimum["hostMemoryAvailable"],
            "minFreeDiskBytes": minimum["freeBytes"], "audit": audit,
            "peakProductCgroupCpuCores": cpu_max, "peakProductCgroupMemoryBytes": memory_max}


def contextual_metrics(path, root):
    data = source_json(path)
    require(data.get("schema") == "p32r-context-v1", "invalid contextual metrics schema")
    result = {}
    for entry in array(data["metrics"]):
        name, value, unit, provenance, raw = (entry[key] for key in ("name", "value", "unit", "provenance", "source"))
        require(re.fullmatch(r"[a-z][a-zA-Z0-9]*", name) and name not in result, "invalid or repeated context metric")
        require(isinstance(unit, str) and re.fullmatch(r"[\w%./-]{1,16}", unit, flags=re.ASCII), "invalid unit")
        require(provenance in ("measured", "estimate", "missing"), "invalid measurement provenance")
        if provenance == "missing":
            require(value is None, "missing metric has a value")
        else:
            require(numeric(value), "invalid context measurement")
        if raw is not None:
            source_path(root, raw)
        require(provenance == "missing" or raw is not None and source_path(root, raw).is_file(),
                "measurement has no preserved source")
        result[name] = {"value": value, "unit": unit, "provenance": provenance, "source": raw}
    return result


def custody(path, run_id):
    data = source_json(path)
    status, integrity, anchored = data["status"], data["integrity"], data["anchored"]
    require(status in {"complete", "incomplete", "invalid"} and
            integrity in {"verified", "unsealed", "failed"} and type(anchored) is bool, "invalid custody result")
    if data.get("runId") is not None:
        require(data["runId"] == run_id, "custody result belongs to another run")
    if integrity == "verified":
        require(data.get("runId") == run_id and re.fullmatch(r"[a-f0-9]{64}", data["manifestSha256"]),
                "verified custody result has no run or hash")
    return {"status": status, "integrity": integrity, "anchored": anchored,
            "manifestSha256": data.get("manifestSha256"), "exportId": data.get("exportId")}


def file_digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest(), path.stat().st_size


READERS = {"read": read_window, "browser": browser}
SOURCES = {
    "watchdog": marker, "closeout": closeout, "reconciliation": reconciliation, "database": db_comparison,
    "chainStatus": chain_status, "sampler": resource_trends, "context": contextual_metrics, "custody": custody,
    "gatewayState": component_state,
}
ID = r"[a-z0-9][a-z0-9-]{0,63}"
# Campaign environments must declare every independent evidence class. A local smoke may omit them.
CAMPAIGN_SOURCES = ("watchdog", "sampler", "reconciliation", "chainStatus", "custody", "gatewayState")
REQUIRED_SOURCES = {"cloud-vm": CAMPAIGN_SOURCES, "bare-metal": CAMPAIGN_SOURCES}


def experiment(root, plan):
    run_id = plan["runId"]
    require(re.fullmatch(ID, run_id) and plan["class"] in ("local", "cloud-vm", "bare-metal"),
            "invalid run ID or environment class")
    source_specs = object_(plan["sources"])
    require(set(source_specs) <= SOURCES.keys() and "closeout" in source_specs, "unknown source or missing closeout")
    clients = array(plan["clients"])
    require(clients or "watchdog" in source_specs, "run needs client or watchdog evidence")
    require(set(plan) <= {"runId", "class", "sources", "clients", "package"}, "unknown run plan field")
    issue_rows, inputs, results, client_results = [], [], {}, []
    abnormal, incomplete, invalid = False, False, False

    def issue(domain, reason, source, *, unfinished=False, invalidating=False, stopped=False):
        nonlocal abnormal, incomplete, invalid
        issue_rows.append({"domain": domain, "reason": reason, "source": source,
                           "unfinished": unfinished, "invalidating": invalidating})
        abnormal |= stopped
        incomplete |= unfinished
        invalid |= invalidating

    def ingest(kind, relative, reader, *arguments):
        path = source_path(root, relative)
        entry = {"kind": kind, "source": relative, "state": "present", "sha256": None, "bytes": None}
        inputs.append(entry)
        try:
            entry["sha256"], entry["bytes"] = file_digest(path)
            return reader(path, *arguments)
        except (FileNotFoundError, Missing) as error:
            entry["state"] = "incomplete"
            issue("instrumentation", str(error) if isinstance(error, Missing) else "expected file missing",
                  relative, unfinished=True)
        except (Broken, OSError, ValueError, KeyError, IndexError, TypeError) as error:
            entry["state"] = "invalid"
            issue("instrumentation", str(error) if isinstance(error, Broken) else type(error).__name__,
                  relative, invalidating=True)
        return None

    for kind in REQUIRED_SOURCES.get(plan["class"], ()):
        if kind not in source_specs:
            issue("instrumentation", f"required {kind} evidence not declared", "plan", unfinished=True)
    if plan["class"] in REQUIRED_SOURCES and not clients:
        issue("instrumentation", "required client evidence not declared", "plan", unfinished=True)
    for kind, relative in source_specs.items():
        args = (root,) if kind == "context" else (run_id,) if kind == "custody" else ()
        results[kind] = ingest(kind, relative, SOURCES[kind], *args)

    for client in clients:
        kind, relative, transport, scope = (client[key] for key in ("kind", "path", "transport", "scope"))
        require(kind in READERS and transport in ("loopback", "ssh-forward")
                and scope in ("application", "reference"), "invalid client plan")
        data = ingest(kind, relative, READERS[kind])
        client_results.append({"kind": kind, "transport": transport, "scope": scope,
                               "latencyInterpretation": "transport-influenced" if transport == "ssh-forward"
                               else "local-client-side", "source": relative, "measurement": data})
        if data is None:
            continue
        if scope == "application" and kind == "read" and data["successfulWithoutReceipt"]:
            issue("unattributed", "successful read without receipt", relative)
        if kind == "read":
            stop = data["stopReason"]
            if stop != "schedule-complete":
                domain, disqualifies = CLIENT_STOPS.get(stop, ("unattributed", True))
                issue(domain, stop, relative, invalidating=disqualifies, stopped=True)
            if data["skipped"]:
                issue("instrumentation", "generator skipped schedule slots", relative, invalidating=True)
            generator = data["generator"]
            if (generator["peakCpuCores"] is not None and generator["peakCpuCores"] >= 0.8 or
                    generator["peakEventLoopP99Ms"] is not None and generator["peakEventLoopP99Ms"] >= 25):
                issue("instrumentation", "strict generator headroom breached in observed samples",
                      relative, invalidating=True)
            if data["errors"] or data["unexpected"]:
                issue("unattributed", "client saw transport errors or unexpected HTTP statuses", relative)
            if data["refused"] and data["overload"] is not True and stop != "sustained-refusal":
                issue("unattributed", "client saw refusals outside a declared overload window", relative)
        elif sum(data["failures"].values()) or set(data["statusCounts"]) - {"200"}:
            issue("unattributed", "browser journey or request check failed", relative)
    require(len({entry["source"] for entry in inputs}) == len(inputs), "evidence source listed more than once")

    finalized = results["closeout"]
    guard = results.get("watchdog")
    if guard is not None:
        guard_at = timestamp(guard["at"])
        planned_signal = bool(
            guard["reason"] == "watchdog-signal" and finalized and finalized["outcome"] == "normal"
            and finalized["reason"] == "scheduled-closeout"
            and timestamp(finalized["stopRequestedAt"]) < guard_at + timedelta(seconds=1)
            and guard_at <= timestamp(finalized["finishedAt"])
        )
        guard["corroboratedScheduledSignal"] = planned_signal
        if not planned_signal:
            domain, disqualifies = WATCHDOG_STOPS.get(guard["reason"], ("unattributed", True))
            issue(domain, guard["reason"], source_specs["watchdog"], invalidating=disqualifies, stopped=True)
    if finalized is not None and finalized["outcome"] == "abnormal":
        issue("unattributed", finalized["reason"], source_specs["closeout"], stopped=True)
    gateway = results.get("gatewayState")
    gateway_known = "gatewayState" not in source_specs and plan["class"] not in REQUIRED_SOURCES
    if gateway is not None:
        # The gateway exits 0 only after draining every evidence token and the audit writer. Any other exit
        # (audit latch, deadline with durability unknown, SIGKILL after the stop timeout, OOM) leaves the
        # audit evidence of the run unproven, whatever the runner's own closeout says.
        source = source_specs["gatewayState"]
        if gateway["exitCode"] != 0 or gateway["oomKilled"] or gateway["failed"]:
            issue("unattributed", "gateway exited abnormally (exit code %d%s)" % (
                gateway["exitCode"], ", OOM killed" if gateway["oomKilled"] else ""),
                source, unfinished=True, stopped=True)
        elif gateway["running"] or not gateway["exited"]:
            issue("instrumentation", "gateway still running at closeout" if gateway["running"] else
                  "gateway lacks a terminal Docker state", source, unfinished=True)
        elif finalized:
            finished = timestamp(gateway["finishedAt"])
            if finished < timestamp(finalized["stopRequestedAt"]):
                issue("unattributed", "gateway exited before the requested stop", source,
                      unfinished=True, stopped=True)
            elif finished > timestamp(finalized["finishedAt"]):
                issue("instrumentation", "gateway exited after reported closeout", source, unfinished=True)
            else:
                gateway_known = True

    chain = results.get("chainStatus")
    if chain:
        if chain["state"] != "stopped":
            issue("instrumentation", "required chain closeout absent", source_specs["chainStatus"], unfinished=True)
        if chain["incomplete"] or chain["sealFailures"]:
            issue("unattributed", "chain reports incomplete evidence or seal failures", source_specs["chainStatus"],
                  unfinished=True)
        if any(chain[key] for key in ("postSealEvents", "finalityViolations", "lateEvents")):
            issue("product", "chain reports a finality anomaly", source_specs["chainStatus"], invalidating=True)
    recon = results.get("reconciliation")
    if recon:
        joined = source_specs["reconciliation"]
        if recon.get("directoriesWithNoSummary"):
            issue("instrumentation", "segments lack summary", joined, unfinished=True)
        if recon["unsealedSegments"]:
            issue("instrumentation", "chain segment is not sealed", joined, unfinished=True)
        observed = [entry["measurement"] for entry in client_results
                    if entry["scope"] == "application" and entry["measurement"] is not None]
        if len(observed) == sum(entry["scope"] == "application" for entry in client_results):
            if sum(item["receipts"]["count"] for item in observed) != recon["clientReceipts"]:
                issue("instrumentation", "receipt join does not match the declared client evidence", joined,
                      invalidating=True)
            if not {run for item in observed for run in item["receipts"]["chainRuns"]} <= set(recon["segmentRunIds"]):
                issue("instrumentation", "client receipts belong to another chain run", joined, invalidating=True)
        if recon.get("deliveredWithoutClientObservation"):
            issue("unattributed", "gateway delivered responses the client did not observe", joined)
        if any(recon.get(key) for key in ("markedFinalityViolations", "clientVsJournalStatus", "gatewayWithoutChain",
                                         "chainWithoutGateway", "clientWithoutGateway", "clientVsGatewayStatus")):
            issue("unattributed", "audit join or finality mismatch", source_specs["reconciliation"], invalidating=True)
    db_result = results.get("database")
    if db_result and any(value for key, value in db_result.items() if key != "commits"):
        issue("unattributed", "independent database/audit comparison is unresolved", source_specs["database"],
              invalidating=True)

    export = results.get("custody")
    if export and export["status"] == "invalid":
        issue("instrumentation", "custody verifier rejected export", source_specs["custody"], invalidating=True)
    elif export and not (export["status"] == "complete" and export["integrity"] == "verified" and export["anchored"]):
        issue("instrumentation", "export lacks anchored complete verification", source_specs["custody"], unfinished=True)
    elif export:
        bind_inputs_to_export(root, plan, export, inputs, issue, source_specs["custody"])
    termination = "abnormal" if abnormal else (
        "normal" if gateway_known and finalized is not None and ("watchdog" not in results or guard is not None) else "unknown")
    validation = "incomplete" if incomplete else "invalid" if invalid else "valid"
    return {"runId": run_id, "class": plan["class"], "validation": validation,
            "termination": termination, "anomalies": issue_rows, "inputs": inputs, "clients": client_results,
            "closeout": finalized, "watchdog": guard, "gateway": gateway, "resources": results.get("sampler"),
            "audit": recon, "chain": chain, "database": db_result, "export": export, "context": results.get("context")}


def bind_inputs_to_export(root, plan, export, inputs, issue, receipt):
    # An anchored export only supports this report if the bytes read here are the bytes it preserved.
    if "package" not in plan:
        issue("instrumentation", "anchored export is not bound to the report inputs", receipt, unfinished=True)
        return
    package = source_path(root, plan["package"])
    try:
        manifest_bytes = (package / "manifest.json").read_bytes()
        manifest = object_(json.loads(manifest_bytes))
        require(hashlib.sha256(manifest_bytes).hexdigest() == export["manifestSha256"]
                and manifest.get("runId") == plan["runId"] and manifest.get("exportId") == export["exportId"],
                "export manifest does not match the anchored custody result")
        preserved = {(object_(item)["sha256"], item["bytes"]) for item in array(manifest["files"])}
    except (Broken, OSError, ValueError, KeyError) as error:
        issue("instrumentation", str(error) if isinstance(error, Broken) else "export manifest unreadable",
              plan["package"], invalidating=True)
        return
    for entry in inputs:
        if entry["kind"] not in ("custody", "context") and entry["sha256"] is not None and \
                (entry["sha256"], entry["bytes"]) not in preserved:
            issue("instrumentation", "report input is not in the anchored export", entry["source"], invalidating=True)


def report(root, plan, mode):
    require(plan.get("schema") == "p32r-report-plan-v1" and re.fullmatch(ID, plan["campaignId"]),
            "invalid plan schema or campaign ID")
    expected = array(plan["runs"])
    require(expected and (mode != "experiment" or len(expected) == 1), "expected a run plan for each experiment")
    require(len({item["runId"] for item in expected}) == len(expected), "duplicate run ID")
    runs = [experiment(root, item) for item in expected]
    summary = {status: sum(run["validation"] == status for run in runs)
               for status in ("valid", "invalid", "incomplete")}
    return {"schema": "p32r-report-v1", "campaignId": plan["campaignId"], "kind": mode,
            "generatedAt": datetime.now(timezone.utc).isoformat(), "summary": summary, "runs": runs}


def show(value):
    if value is None:
        return "missing"
    return f"{value:.3f}" if isinstance(value, float) else str(value)


def format_reading(record):
    value = record["value"]
    return "missing" if value is None else f"{value} {record['unit']} ({record['provenance']})"


def latency_text(entry):
    if entry is None:
        return "missing"
    return f"p50 {show(entry['p50'])}, p95 {show(entry['p95'])}, p99 {show(entry['p99'])} ms (n={entry['n']})"


def markdown(report_data):
    title = "Morning stability report" if report_data["kind"] == "morning" else "Experiment summary"
    lines = [f"# {title}", "", f"Campaign {report_data['campaignId']}. Generated at {report_data['generatedAt']}.",
             "", ", ".join(f"{n} {status}" for status, n in report_data["summary"].items()) + "."]
    for run in report_data["runs"]:
        lines += ["", f"## {run['runId']}", "", f"{run['class']}. Evidence {run['validation']}. Termination {run['termination']}.", ""]
        for client in run["clients"]:
            result = client["measurement"]
            source = client["source"]
            if result is None:
                lines.append(f"- {client['kind']} evidence unavailable ({source}).")
                continue
            if client["kind"] == "read":
                lines.append(
                    f"- Read window ({client['scope']}, {result['mode']}). {result['successful']} successful, "
                    f"{result['issued']} issued, {result['observed']} terminal, {result['planned']} planned, "
                    f"{result['refused']} HTTP 503, {result['skipped']} skips, {result['errors']} request errors "
                    f"({source}).")
                lines.append(f"- {client['latencyInterpretation']} TTFB "
                             f"{latency_text(result['latencyMs']['ttfbMs'])}. Full response "
                             f"{latency_text(result['latencyMs']['fullMs'])}.")
            else:
                classes = ", ".join(f"{n} {kind}" for kind, n in sorted(result["failures"].items()) if n)
                lines.append(f"- Browser journeys {result['successfulJourneys']}/{result['plannedJourneys']}. "
                             f"Observed failure classes {classes or '0'}. "
                             f"{client['latencyInterpretation']} journey latency "
                             f"{latency_text(result['journeyLatencyMs'])} ({source}).")
        audit = run["audit"] or {}
        lines.append(f"- Gateway queue-entry to outcome {latency_text(audit.get('queueEntryToOutcomeMs'))}.")
        if audit:
            refs = [f"{kind}={n}" for kind, n in sorted(audit.get("refusalsByReason", {}).items())]
            lines.append(f"- Gateway refusals by reason {', '.join(refs) or ('0' if 'refusalsByReason' in audit else 'missing')}. "
                         f"Client receipts {show(audit.get('clientReceipts'))}.")
        resources = run["resources"]
        if resources:
            lines.append(f"- Sampler retained {resources['samples']} rows covering {resources['durationSeconds']:.3f} s. "
                         f"Minimum free bytes {show(resources['minFreeDiskBytes'])}. "
                         f"Peak steal % {show(resources['peakHostStealPercent'])}. "
                         f"Audit bytes {show(resources['audit']['startBytes'])} to {show(resources['audit']['endBytes'])}.")
        else:
            lines.append("- Host resource trends missing.")
        watchdog = run["watchdog"]
        lines.append(f"- Watchdog {watchdog['reason']} at {watchdog['at']}." if watchdog else "- Watchdog evidence missing.")
        export = run["export"]
        lines.append(f"- Export {export['status']}, {export['integrity']}, anchored {export['anchored']}."
                     if export else "- Export verification missing.")
        for name, value in (run["context"] or {}).items():
            lines.append(f"- {name} {format_reading(value)}.")
        for anomaly in run["anomalies"]:
            lines.append(f"- {anomaly['domain']} | {anomaly['reason']} ({anomaly['source']}).")
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("experiment", "morning"))
    parser.add_argument("root", type=Path, help="private root holding raw evidence")
    parser.add_argument("plan", type=Path, help="local plan JSON")
    parser.add_argument("--format", choices=("json", "markdown"), default="json")
    args = parser.parse_args()
    try:
        root = args.root.resolve(strict=True)
        require(root.is_dir(), "evidence root is not a directory")
        output = report(root, source_json(args.plan), args.mode)
    except (Broken, OSError, ValueError, KeyError, TypeError) as error:
        print(f"Could not create report. {error}", file=sys.stderr)
        return 2
    print(json.dumps(output, indent=2, allow_nan=False) if args.format == "json" else markdown(output))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
