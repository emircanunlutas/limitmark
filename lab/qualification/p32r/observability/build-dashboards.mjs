import { readFileSync, writeFileSync } from "node:fs";

const datasource = { type: "prometheus", uid: "p32r-prometheus" };
const run = 'run=~"$run",data_mode=~"$data_mode"';
const query = (name, labels) => "p32r_" + name + "{" + run + (labels ? "," + labels : "") + "}";
// Evaluate age on every query. A stopped writer can leave an indefinitely
// scrapeable textfile with a successful parse bit and old timestamps.
const identity = "on(run,data_mode,instance,job,stage)";
const live = (source) => {
  const labels = 'stage="sample",data_mode="live",job="p32r-exporter"';
  const stamp = query("source_timestamp_seconds", labels + ',source="' + source + '"');
  const converted = query("converter_timestamp_seconds", labels);
  const parsed = query("source_ok", labels + ',source="' + (source === "sampler" ? "live-sample" : source) + '"');
  const check = [
    "(" + parsed + " == 1)",
    "(time() - " + stamp + " < 15)",
    "(" + stamp + " <= " + identity + " " + converted + ")",
    "(time() - " + converted + " >= 0)",
    "(time() - " + converted + " < 15)",
    "(time() - timestamp(" + converted + ") >= 0)",
    "(time() - timestamp(" + converted + ") < 10)",
  ].join(" and " + identity + " ");
  return "(" + check + ' and on(instance,job) (up{job="p32r-exporter"} == 1)' +
    ' and on(instance,job) (node_textfile_scrape_error{job="p32r-exporter"} == 0))';
};
const fresh = (expr, source) => "(" + expr + ") and " + identity + " " + live(source);
const health = (source) => live(source) + " or " + identity +
  ' (0 * ' + query("converter_timestamp_seconds", 'stage="sample",data_mode="live",job="p32r-exporter"') + ')';

const sample = (name, labels) => fresh(query(name, labels), "sampler");
const rate = (name, labels) => fresh("rate(" + query(name, labels) + "[30s])", "sampler");
const age = (name) => "time() - " + query(name);

const inventory = {
  health: {
    title: "Application and request outcomes",
    panels: [
      ["Live component state", "short", sample("component_up"), "{{component}}", "A sample proves presence for its listed components. The closeout panel carries exit information."],
      ["Container closeout and exit code", "short", query("component_exit_code"), "{{component}}", "Container exit status from stack stop records."],
      ["Listener boundary and chain", "short", [
        [sample("listener_boundary_ok"), "Listener boundary"],
        [fresh(query("chain_running"), "chain"), "Chain running"],
        [fresh(query("chain_storage_ok"), "chain"), "Chain storage verdict"],
      ]],
      ["Ingress counters and in-flight", "short", fresh(query("ingress_events"), "chain"), "{{event}}"],
      ["Delivered outcomes by route and status", "short", query("gateway_delivered"), "{{route}} {{status}}", "Closeout count. Exact client receipt joins supply route class. Unknown includes responses with no matching client receipt."],
      ["Delivered per audit second", "reqps", query("gateway_delivered") + " / on(run,data_mode,instance,stage) group_left() (" + query("gateway_audit_span_seconds") + " > 0)", "{{route}} {{status}}", "Run-average over first to last gateway audit timestamp, including gaps. Use per-window raw evidence for a rate estimand."],
      ["Generator closeout counts", "short", query("window_items"), "{{window}} {{event}}", "Planned and issued require a terminal record. Terminal-observed counts parsed request events."],
      ["Read response outcomes", "short", query("window_outcomes"), "{{window}} {{route}} {{status}}", "Includes deadline and transport errors."],
      ["Browser journey outcomes", "short", query("browser_journeys"), "{{window}} {{status}}", "Failure classes come from the accepted browser driver."],
      ["Watchdog outcome", "short", query("watchdog_stop"), "{{reason}}", "A stop record is evidence of the watchdog reason. Its absence needs independent closeout confirmation."],
    ],
  },
  latency: {
    title: "Legitimate-user latency and admission",
    panels: [
      ["Primary server queue-to-outcome p50/p95/p99", "s", query("latency_seconds", 'timing="gateway-queue-to-outcome"'), "{{route}} {{outcome}} {{status}} {{quantile}}", "Nearest rank among queued requests with terminal gateway events. Direct dispatch has no queue-entry timestamp. Refused/cancelled routes without receipts remain unknown."],
      ["Server queue-to-outcome sample count", "short", query("latency_samples", 'timing="gateway-queue-to-outcome"'), "{{route}} {{outcome}} {{status}}"],
      ["Transport-influenced TTFB and full time", "s", query("latency_seconds", 'timing=~"client-ttfb|client-full"'), "{{window}} {{route}} {{status}} {{timing}} {{quantile}}", "Client time includes transport and the local or forwarded path."],
      ["Client timing sample count", "short", query("latency_samples", 'timing=~"client-ttfb|client-full"'), "{{window}} {{route}} {{status}} {{timing}}"],
      ["Gateway admission and delivery events", "short", query("gateway_events"), "{{event}}"],
      ["Gateway refusals and cancellations", "short", [[query("gateway_refusals"), "refused {{reason}}"], [query("gateway_cancellations"), "cancelled {{reason}}"]]],
      ["Gateway unfinished at closeout", "short", [[query("gateway_pending_at_export"), "Pending"], [query("gateway_queued_without_outcome"), "Queued without outcome"]]],
      ["Generator scheduler and in-flight-cap drops", "short", query("generator_drops"), "{{window}} {{reason}}", "Generator-side evidence. A zero requires an accounted schedule or observed records of that drop reason."],
    ],
  },
  resources: {
    title: "Resource utilization and monitoring overhead",
    panels: [
      ["Product cgroup CPU and throttling", "short", [[rate("cgroup_cpu_seconds"), "{{component}} CPU"], [rate("cgroup_throttled_seconds"), "{{component}} throttled"]], "", "CPU seconds per second. One core fully occupied is 1."],
      ["Product cgroup memory by kind", "bytes", sample("cgroup_memory_bytes"), "{{component}} {{kind}}", "Kinds may overlap. Chart as separate gauges."],
      ["Memory events", "short", sample("cgroup_memory_events"), "{{component}} {{event}}"],
      ["Host and product pressure (10-second average)", "percentunit", sample("pressure_ratio"), "{{component}} {{resource}} {{scope}}"],
      ["Host CPU utilization, iowait and steal", "percentunit", rate("host_cpu_seconds") + " / on(run,data_mode,instance,stage) group_left() sum by(run,data_mode,instance,stage)(" + rate("host_cpu_seconds") + ")", "{{state}}", "Aggregate guest CPU-state shares. Steal is visible where the kernel reports it."],
      ["Runnable wait and SSH process CPU", "s", [
        [sample("main_thread_live_wait_seconds"), "{{component}} running-main-thread summed wait"],
        [sample("ssh_live_process_cpu_seconds"), "{{role}} live CPU sum"],
      ], "", "Cumulative amounts for currently visible processes. Membership changes can lower totals. Use raw PID/start ticks for rates."],
      ["Generator peak CPU and sampled event-loop p99", "short", [[query("generator_peak_cpu_cores"), "{{window}} peak cores"]]],
      ["Generator maximum sampled event-loop p99", "s", query("generator_max_sampled_loop_p99_seconds"), "{{window}}"],
      ["Node disk await", "s", "(" + rate("disk_read_seconds") + " + " + rate("disk_write_seconds") + ") / ((" + rate("disk_read_operations") + " + " + rate("disk_write_operations") + ") > 0)", "{{device}}", "Elapsed disk I/O seconds divided by completed operations. Empty when no operations were observed."],
      ["Node disk busy fraction and queue depth", "short", [
        [rate("disk_busy_seconds"), "{{device}} busy fraction"],
        [rate("disk_weighted_seconds"), "{{device}} mean weighted queue"],
        [sample("disk_in_progress"), "{{device}} instantaneous in progress"],
      ], "", "Disks and their partitions can represent the same I/O. Use device metadata for attribution."],
      ["Evidence disk and host memory headroom", "bytes", [[sample("evidence_disk_free_bytes"), "Evidence filesystem free"], [sample("host_memory_available_bytes"), "Host memory available"]]],
      ["Network throughput", "Bps", rate("network_bytes"), "{{interface}} {{direction}}"],
      ["Network error and drop deltas per second", "short", [[rate("network_errors"), "{{interface}} {{direction}} errors"], [rate("network_drops"), "{{interface}} {{direction}} drops"]]],
      ["Monitoring overhead CPU", "short", [
        ["rate(process_cpu_seconds_total{job=\"p32r-ops\"}[30s])", "Prometheus (cores)"],
        ["rate(process_cpu_seconds_total{job=\"p32r-exporter\"}[30s])", "Node Exporter {{role}} (cores)"],
      ]],
      ["Converter overhead per invocation", "s", [[query("converter_cpu_seconds"), "{{stage}} CPU seconds"], [query("converter_wall_seconds"), "{{stage}} wall seconds"]]],
      ["Monitoring resident memory and converter peak", "bytes", [
        ['process_resident_memory_bytes{job=~"p32r-ops|p32r-exporter"}', "{{job}} {{role}} RSS"],
        [query("converter_peak_rss_bytes"), "{{stage}} converter peak RSS"],
      ]],
      ["Observed fsync-probe p99", "s", fresh(query("fsync_probe_p99_seconds"), "commissioning"), "{{role}}", "Optional commissioning measurement. Gateway fsync timing has no export in the baseline."],
    ],
  },
  integrity: {
    title: "Audit and measurement integrity",
    panels: [
      ["Evidence and converter age", "s", [[age("source_timestamp_seconds"), "{{source}} {{stage}}"], [age("converter_timestamp_seconds"), "{{stage}} converter"]], "", "Historical imports show the age of the original evidence. Negative age can reveal clock skew."],
      ["Source parse and scrape state", "short", [
        [query("source_ok"), "{{source}} {{window}} parsed"],
        ['up{job=~"p32r-exporter|p32r-ops"}', "{{job}} {{role}} up"],
        ['node_textfile_scrape_error{job="p32r-exporter"}', "{{role}} textfile error"],
      ], "", "Parse success does not establish freshness. Check Current live inputs. Missing series are unavailable."],
      ["Current live inputs", "short", [[health("sampler"), "Sampler {{run}} {{instance}}"], [health("chain"), "Chain {{run}} {{instance}}"]], "", "Only 1 means fresh at evaluation. Zero or no series means unavailable. Read the age panel for clock skew and historical imports."],
      ["Generator accountability and normal closeout", "short", [[query("generator_schedule_accounted"), "{{window}} accounted"], [query("generator_normal_closeout"), "{{window}} completed"]]],
      ["Audit volume and evidence chain", "bytes", [[sample("gateway_audit_bytes"), "Gateway audit"], [fresh(query("chain_bytes"), "chain"), "Chain bytes"]]],
      ["Chain segment progression and anomalies", "short", [[fresh(query("chain_segments"), "chain"), "Store segments"], [fresh(query("chain_events"), "chain"), "{{event}}"], [fresh(query("chain_stream_events"), "chain"), "{{stream}} {{event}}"]]],
      ["Finality violation latch", "short", query("finality_violation"), "Violation marker present"],
      ["Receipt coverage and status disagreements", "short", query("reconciliation"), "{{finding}}", "Counts from the existing bidirectional receipt verifier, including directories lacking summaries."],
      ["Independent database comparison", "short", query("database_reconciliation"), "{{finding}}", "Emitted only when an independent comparison record exists."],
      ["Clock offset and lease remaining", "s", [[fresh(query("clock_absolute_offset_seconds"), "commissioning"), "Observed clock offset"], [fresh(query("lease_remaining_seconds"), "commissioning"), "Recorded lease remaining"]]],
      ["Host migration check", "short", fresh(query("host_changed"), "commissioning"), "{{role}} changed"],
      ["Observed and estimated spend", "currencyUSD", [[fresh(query("observed_spend_usd"), "commissioning"), "Observed"], [fresh(query("estimated_spend_usd"), "commissioning"), "Estimated"]]],
    ],
  },
};

function variable(name, field, selector) {
  const expression = "label_values(" + selector + "," + field + ")";
  return { name, type: "query", datasource, query: expression, definition: expression,
    refresh: 2, multi: false, includeAll: true, allValue: ".+", current: { text: "All", value: "$__all" } };
}

function dashboard(key, definition) {
  return {
    uid: "p32r-" + key, title: definition.title, editable: false, schemaVersion: 41, version: 1,
    tags: ["p32r", "lab"], timezone: "utc", refresh: "10s", time: { from: "now-30m", to: "now" },
    links: [{ type: "dashboards", title: "Campaign dashboards", tags: ["p32r"], includeVars: true, keepTime: true }],
    templating: { list: [
      variable("data_mode", "data_mode", "p32r_converter_timestamp_seconds"),
      variable("run", "run", 'p32r_converter_timestamp_seconds{data_mode=~"$data_mode"}'),
    ] },
    panels: definition.panels.map(([title, unit, expressions, legend, description], index) => ({
      id: index + 1, type: "timeseries", title, description, datasource,
      gridPos: { w: 12, h: 8, x: index % 2 * 12, y: Math.floor(index / 2) * 8 },
      fieldConfig: { defaults: { unit, custom: { spanNulls: false } }, overrides: [] },
      targets: (Array.isArray(expressions) ? expressions : [[expressions, legend]])
        .map(([expr, legendFormat], target) => ({ expr, legendFormat, datasource,
          refId: String.fromCharCode(65 + target), range: true })),
    })),
  };
}

const check = process.argv.slice(2).join(" ");
if (check !== "" && check !== "--check") throw new Error("usage: node build-dashboards.mjs [--check]");
for (const [key, definition] of Object.entries(inventory)) {
  const path = new URL("./dashboards/" + key + ".json", import.meta.url);
  const content = JSON.stringify(dashboard(key, definition)) + "\n";
  if (check === "--check") {
    if (readFileSync(path, "utf8").replace(/\r\n/g, "\n") !== content)
      throw new Error("Regenerate dashboard " + key);
  } else {
    writeFileSync(path, content);
  }
}
