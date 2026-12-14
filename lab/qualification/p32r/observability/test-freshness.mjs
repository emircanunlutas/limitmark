// Emit a promtool unit-test input from the actual generated dashboard expressions.
// node test-freshness.mjs > freshness.json && promtool test rules freshness.json
import { readFileSync } from "node:fs";
import assert from "node:assert/strict";
const panel = (file, title, n = 0) => {
  const data = JSON.parse(readFileSync(new URL("./dashboards/" + file + ".json", import.meta.url)));
  return data.panels.find(p => p.title === title).targets[n].expr
    .replaceAll("$run", ".+").replaceAll("$data_mode", ".+");
};
const liveState = panel("health", "Live component state");
const chainState = panel("health", "Listener boundary and chain", 1);
const signal = panel("integrity", "Current live inputs", 0);
const base = 'data_mode="live",instance="target",job="p32r-exporter",run="check",stage="sample"';
const exporter = 'instance="target",job="p32r-exporter"';
const tests = [];
for (const [name, change, valid] of [
  ["current", {}, true], ["just inside age bound", { stamp: 45.001 }, true],
  ["age limit", { stamp: 45 }], ["observed frozen input", { stamp: 44.154 }],
  ["future", { stamp: 61 }], ["future converter", { converted: 61 }],
  ["converter behind input", { converted: 56 }], ["old converter", { converted: 40 }],
  ["no sampler timestamp", { stamp: null }], ["no converter", { converted: null }],
  ["parse error", { parsed: 0 }], ["missing parse", { parsed: null }],
  ["scrape failure", { up: 0 }], ["textfile error", { text: 1 }],
  ["historical", { historical: true }], ["different run", { mismatch: true }],
  ["stopped scraper", { stopped: true }], ["closeout", { closeout: true }],
]) {
  const c = { stamp: 58, converted: 59, up: 1, parsed: 1, text: 0, ...change };
  const labels = c.historical ? base.replace("live","historical") :
    c.closeout ? base.replace("sample","closeout") : base;
  const inputs = [];
  const add = (key, extra, value, context = labels) => {
    if (value !== null) inputs.push({ series: key + "{" + context + extra + "}",
      values: (c.stopped ? "" : "_ _ ") + value });
  };
  add("up", "", c.up, exporter);
  add("node_textfile_scrape_error", "", c.text, exporter);
  add("p32r_component_up", ',component="app"', 1);
  add("p32r_chain_running", "", 1);
  add("p32r_converter_timestamp_seconds", "", c.converted);
  for (const source of ["sampler","chain"]) {
    add("p32r_source_ok", ',source="' + (source === "sampler" ? "live-sample" : source) + '"', c.parsed);
    add("p32r_source_timestamp_seconds", ',source="' + source + '"', c.stamp,
      c.mismatch ? labels.replace("check", "other") : labels);
  }
  const test = (expr, labels, value = 1) => ({ expr, eval_time: "1m",
    exp_samples: labels ? [{ labels, value }] : [] });
  const absent = c.historical || c.closeout || c.converted === null;
  tests.push({ name, interval: "30s", input_series: inputs, promql_expr_test: [
    test(liveState, valid && 'p32r_component_up{' + base + ',component="app"}'),
    test(chainState, valid && "p32r_chain_running{" + base + "}"),
    test(signal, valid ? 'p32r_source_ok{' + base + ',source="live-sample"}' :
      absent ? null : "{" + base + "}", valid ? 1 : 0),
  ] });
}
assert.equal(tests.length, 18);
console.log(JSON.stringify({ evaluation_interval: "5s", tests }));

