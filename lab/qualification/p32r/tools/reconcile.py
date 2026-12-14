"""Recompute client/gateway/chain or direct-ingress/chain coverage after stopping the run."""
import argparse
import collections
import hashlib
import json
import math
from pathlib import Path
import re


def rows(path):
    with path.open(encoding="utf-8-sig") as stream:
        for number, line in enumerate(stream, 1):
            if not line.endswith("\n"):
                raise ValueError(f"{path}:{number}: incomplete line, preserve original")
            yield json.loads(line)


def stats(values):
    values = sorted(values)
    if not values:
        return {"n": 0}
    return {"n": len(values), **{label: values[math.ceil(p * len(values)) - 1] for label, p in
        (("p50", .5), ("p95", .95), ("p99", .99), ("max", 1))}}


def clients(paths, verified):
    receipts = {}
    phases = {}
    for path in paths:
        combined = path.suffix == ".json"
        records = iter(json.loads(path.read_text(encoding="utf-8-sig"))["responses"]) if combined else rows(path)
        kinds = collections.Counter()
        outcomes = collections.Counter()
        modes = collections.Counter()
        durations = collections.defaultdict(list)
        final = None
        for row in records:
            kinds[row["kind"]] += 1
            if row["kind"] == "end":
                final = row
            if row["kind"] != "request":
                continue
            if (receipt := row.get("receipt")):
                if receipt in receipts:
                    raise ValueError("Duplicate client receipt")
                receipts[receipt] = row["status"] if kind == "ingress_response" else None
                if receipt not in verified:
                    raise ValueError("Client receipt has no matching chain admission")
            status = row.get("status")
            outcome = "transport_error" if row.get("error") else str(status)
            outcomes[(row["visitor"], row["route"], outcome)] += 1
            if "reused" in row:
                modes[str(row["reused"])] += 1
            for col in ("ttfbMs", "fullMs", "lagMs", "tlsMs"):
                if isinstance(row.get(col), (int, float)):
                    durations[f"{row['route']} {outcome} {col}"].append(row[col])
        phases[str(path)] = {"kinds": dict(kinds), "outcomes": [
            {"visitor": visitor, "route": route, "outcome": outcome, "count": count}
            for (visitor, route, outcome), count in sorted(outcomes.items())],
            "latencyMs": {key: stats(value) for key, value in sorted(durations.items())},
            "reuse": dict(modes), "closeout": final,
            "scheduleAccounted": combined or bool(final and final["issued"] == kinds["request"]
                and final["skipped"] == kinds["skip"] and final["planned"] == kinds["request"] + kinds["skip"])}
    return receipts, phases


def chain(path):
    matches = set()
    statuses = {}
    summaries = list(path.glob("*/summary.json"))
    if not summaries:
        raise ValueError("No chain summaries")
    segment_results = []
    for summary in sorted(summaries):
        segment = json.loads(summary.read_text(encoding="utf-8-sig"))
        journal = summary.parent / "journal.jsonl"
        with journal.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        declared = segment["journal"]
        if digest != declared["sha256"] or journal.stat().st_size != declared["bytes"]:
            raise ValueError(f"Journal digest or size mismatch: {journal}")
        segment_results.append({"directory": summary.parent.name, "runId": segment["runId"],
                                "complete": segment["complete"], "journalSha256": digest,
                                "markedViolation": (summary.parent / "finality-violation.json").exists()})
        for event in rows(journal):
            rid = event.get("rid")
            if not isinstance(rid, str) or not re.fullmatch(r"r[0-9]+", rid):
                continue
            receipt = f"{segment['runId']}.{rid}"
            if event.get("k") == "SENT":
                if receipt in matches:
                    raise ValueError("Duplicate chain reservation")
                matches.add(receipt)
            elif event.get("src") == "h" and event.get("k") == "CLIENT_COMPLETED":
                statuses[receipt] = event.get("status")
    return matches, statuses, segment_results


def gateway(path, observed):
    refusals = collections.Counter()
    counts = collections.Counter()
    keyed = {}
    receipts = {}
    waits = []
    for row in rows(path):
        kind = row["kind"]
        counts[kind] += 1
        event = keyed.setdefault(row["id"], {})
        if kind in event:
            raise ValueError(f"Repeated gateway event {kind}")
        event[kind] = row
        if kind == "gateway_refused":
            refusals[row.get("admissionRefusal") or str(row["status"])] += 1
        if kind in {"ingress_response", "delivery_reset", "upstream_failure"} and (receipt := row.get("receipt")):
            if receipt in receipts:
                raise ValueError("Duplicate gateway receipt")
            receipts[receipt] = row["status"] if kind == "ingress_response" else None
    from datetime import datetime
    for event in keyed.values():
        end = event.get("ingress_response") or event.get("gateway_refused") or event.get("gateway_cancelled") or event.get("delivery_reset") or event.get("upstream_failure")
        if end and (queue := event.get("gateway_queued")):
            waits.append((datetime.fromisoformat(end["at"]) - datetime.fromisoformat(queue["at"])).total_seconds() * 1000)
    return receipts, {"eventCounts": dict(counts), "refusals": dict(refusals), "queueEntryToOutcomeMs": stats(waits),
        "deliveredWithoutClientObservation": sorted(
            event["ingress_response"]["receipt"] for event in keyed.values()
            if "delivery_finished" in event and event.get("ingress_response", {}).get("receipt")
            and event["ingress_response"]["receipt"] not in observed)}


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("segments", type=Path)
    cli.add_argument("output", type=Path)
    cli.add_argument("clients", type=Path, nargs="+")
    cli.add_argument("--gateway", type=Path)
    args = cli.parse_args()
    admitted, statuses, segments = chain(args.segments)
    observed, phases = clients(args.clients, admitted)
    result = {"segments": segments, "directoriesWithNoSummary": sorted(p.name for p in args.segments.iterdir()
                if p.is_dir() and not (p / "summary.json").exists()), "phases": phases, "admitted": len(admitted), "clientReceipts": len(observed),
              "clientVsJournalStatus": sorted(key for key, status in observed.items()
                    if key in statuses and statuses[key] != status)}
    if args.gateway:
        gateway_receipts, gate = gateway(args.gateway, observed)
        result["gateway"] = gate | {
            "receipts": len(gateway_receipts),
            "gatewayWithoutChain": sorted(gateway_receipts.keys() - admitted),
            "chainWithoutGateway": sorted(admitted - gateway_receipts.keys()),
            "clientWithoutGateway": sorted(observed.keys() - gateway_receipts.keys()),
            "clientVsGatewayStatus": sorted(key for key in observed.keys() & gateway_receipts.keys()
                                           if observed[key] != gateway_receipts[key])}
    else:
        result["chainWithoutClientObservation"] = sorted(admitted - observed.keys())
    with args.output.open("x", encoding="utf-8") as stream:
        json.dump(result, stream, indent=2)
        stream.write("\n")
