import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { existsSync, readFileSync, readdirSync } from "node:fs";
import path from "node:path";
import { test } from "node:test";

/**
 * Slice 3 static rules: what did NOT change, what the production module graphs contain, and where the harness-only collapse
 * implementation may and may not exist. These are source-level facts, pinned so a later edit cannot quietly widen them.
 */
const root = path.join(__dirname, "..");
const rel = (file: string) => path.relative(root, file).replace(/\\/g, "/");
const read = (file: string) => readFileSync(path.join(root, file), "utf8").replace(/\r\n/g, "\n");
const code = (file: string) => read(file).replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:"'`])\/\/.*$/gm, "$1");
function tsFiles(directory: string): string[] {
  return readdirSync(directory, { withFileTypes: true }).flatMap((entry) => {
    const full = path.join(directory, entry.name);
    return entry.isDirectory() ? tsFiles(full) : entry.name.endsWith(".ts") ? [full] : [];
  });
}

/** SHA-256 of the BASELINE (7714fb3) text of every Slice-1/2 file Slice 3 must not touch, line endings normalised. */
const BASELINE_SHA256: Readonly<Record<string, string>> = {
  "defense/plane/main.ts": "3273b13ff4539a93926e1aea6d7e0215594076b94c5bdbc966b732cf190ff624",
  "defense/plane/protocol.ts": "c552f41dce55e2ec56f22d1a76af371ab3d2c1a001bc5e9e956fff7e670d38b1",
  "defense/plane/semantic-gate.ts": "9a791020c16bb15a83efbfb9fe3447fa88f50682726c516fc17a9b763eaef0d0",
  "defense/core/composer.ts": "522113192a0cb5d2444a0342977eb329885d2b93e678bab28b2ce0a34d7900c1",
  "defense/core/hop-proof.ts": "57bc3cb90dca8abfc20bea9aead2fc570e66a8e22f64733ba626584256a0aeea",
  "defense/core/hop-admission.ts": "a0b9376a9cc1779676d994d67b2c790a95d45aaca5c1097800c4b8fc4db8b8ae",
  "defense/core/replay-guard.ts": "d4b014a4140628bef1650a456395a78dc071175fdb514216454b0b692023a639",
  "defense/core/semantic-request.ts": "58e6b14771078f49403831b71808eccfa2b601262c3cc34a88c0d051533b8b36",
  "defense/core/lineage.ts": "497163e7bc2ef7cdc7f9fa1fa0629f419e0ad7fd42e0f56cbecadc80b6bbea35",
  "defense/layers/a7-shape-gate.ts": "b2cf12b71b6ef97811a18b8af76c44296be771230eab857e224141e58fa1f55f",
  "defense/boundary/boundary.ts": "7e1a5cdde911a07ec9434f0e68010b8c5a72c7f1bfa01a5c8a071b76ad72cea9",
  "defense/boundary/main.ts": "008cc9a81c61c64362a376097599cb05bd3d9dde58807f6e1c6dac99775bc151",
  "defense/boundary/protocol.ts": "9da59a5e8864d6b4e1444908f9508a75ac62f86b6284b28ccc2d6643953ab817",
  "defense/origin/app-guard.ts": "caa6e9f6853b930f083ce379a7535c6100035e093afbbb0aad62ce8d471a95b2",
  "defense/origin/app-main.ts": "ce5eda008f69e2034ff4348b9b21af6a016ec361260f511b1520f6f463b48472",
  "defense/origin/app-protocol.ts": "489e3f1b8976f6e498d5f620f551c9adab0a4b4e4591ab389ee06a1a93ca3a48",
  "defense/origin/synthetic-origin.ts": "0157a0b3cf6c18dccf506fe9878a71d96dce0c025ba94f04a4907f53301d8ea2",
  "lab/defense/ba0-run.ts": "b9e32ca9d3682bdc72fce893080b323d3fa048d323ae2bbd67dbd3d4b5c83762",
  "lab/defense/ba0-origin-run.ts": "b2ed7c9a2e0cdb1938673cdc8cd4f3f4b69a286f5581e5cae00b12b805a33205",
  "lab/defense/accounting.ts": "b158ba72c94b9d0f29022ce96b613f17aca87d0754329962f80901e87c4f3d01",
  "lab/defense/origin-accounting.ts": "70e2b8eb08d346ef49422e2540efd4631b53ca6b4d083eb6d540c4d2af08b6f7",
  "lab/defense/canary.ts": "f824959f854a8a917bd9dee790dfd6a11345908a3ee2bed58f37722dea00b757",
  "lab/defense/thresholds.ts": "6142556b7a05fbeb8bdf629c8d5c8866e6947b14aa73ac44bfcfe22736ebc5ae",
  "lab/defense/origin-thresholds.ts": "cb61dfdb3a770efc0096181ba521f9715369a77d07f927cd1c2eb7e316a78621",
  "lab/defense/hostile-corpus.ts": "8d92e01911b77661d2e7bb0e596caffe5f84b1041ffc2b28fea10b63cdd54791",
  "lab/defense/direct-corpus.ts": "379fac4d783f9f4dfd6ba1c1384ead27b4a1cb0ed9e66848edb8845086376d54",
  "lab/defense/semantic-corpus.ts": "5de980ff9c8e087d4878047c9431803b947411c1ee91fcc839c9bfeef2b2c9d8",
  "lab/defense/hop-keys.ts": "12377c240cfa2fd201e606972608338da6eeb29df5e6108ddd76874b3d0e90d4",
  "lab/defense/origin-processes.ts": "55a251f1c5a41813bf3373be0b740a5c52688931fedbf9c0a23fbda951760236",
};

/**
 * PR #86 independent acceptance amendment: prevent a purged proof from replaying after wall-clock rollback during a long runtime.
 * These two files add only the latched ClockFence detection and the fail-closed admission gate. The original baseline hashes remain
 * above; every other pin is unchanged. The new bytes are pinned just as strictly, and defense-admission.test.ts exercises both PB/BA
 * replay rejection, latch persistence, and ordinary proofs seven days into a stable runtime. This does not accept the continuous
 * evidence-finality profile or alter any signing, proof-lifetime, replay-capacity, isolation or producer module-graph rule.
 */
const CLOCK_SECURITY_AMENDMENT_SHA256: Readonly<Record<string, string>> = {
  "defense/core/hop-admission.ts": "30db917c656890a10e2206913e7ab97801877752dbce981ff80afb241e5a8ffd",
  "defense/core/replay-guard.ts": "37b3955b44a85fe39dd55479f32a10e248f5b43d361d7baa7aa6d258c05f3659",
};

/**
 * PR #86 evidence-finality amendment (contract `producer-fence-v1`, defense/core/finality.ts). The continuous runtime must be able to
 * fence a sealed evidence segment at every producer: without it, a request whose Plane egress had already failed could still be admitted,
 * forwarded and executed by the Boundary and App after its segment was sealed as complete (reproduced with the real processes). These three
 * Boundary files add only: an OPTIONAL `admit` predicate that can turn an admission or an attributed refusal into an unattributed 403
 * (never the reverse), the FIN's optional fence and its report, and the bookkeeping wrapper around the existing emitter. No signing, proof,
 * replay, lifetime, routing, listener or control-message rule changes; without a fence (every other composition) behaviour is identical.
 * The original baseline hashes remain above; the new bytes are pinned exactly, and the structural test below pins the amendment's shape.
 */
const FINALITY_FENCE_AMENDMENT_SHA256: Readonly<Record<string, string>> = {
  "defense/boundary/boundary.ts": "96250a8dd1010ad039a5d05b29d5d10dd61cf1159a3f4d415eddbfb44c7a31ac",
  "defense/boundary/main.ts": "e96ba3f12fdb456104d9d723187c1e825b8b4961860bb68289beb4c4e9804b5c",
  "defense/boundary/protocol.ts": "b764f762f343ae4b781685b0274c39f9082bbdb157cab77811090e08412c63c2",
};

/**
 * Private read-only scope check and proof-bound refusal accounting. Other profiles retain the prior admission policy. boundary.ts also
 * records the one terminal event of a refusal whose response was already destroyed (a client that vanished during the body read), which
 * previously left the arrival without a terminal event and its segment's producer fence open (tests/defense-boundary-read-scope.test.ts).
 */
const READ_SCOPE_AMENDMENT_SHA256: Readonly<Record<string, string>> = {
  "defense/boundary/boundary.ts": "d9f6888cffba379fc321399dcf428e1cdc4ea2a30ada00491d5b6f7150d22db4",
  "defense/boundary/main.ts": "4214c31ff091a9a5bc352673e983849ac3499578df12c854df76172a7c4b87dc",
  "defense/boundary/protocol.ts": "beecf5bd42a8eb1038a9b532e99c2f72a2c47bfd6f7643331867819fbf680a08",
  "defense/core/lineage.ts": "783d7cfe44289a22c05363d073b4407d73c393bc1c4918d410f1128f56aff40c",
};

/** Finite private inquiry permits one exact POST after hop admission. The read-only and finality baseline pins remain above. */
const PRIVATE_INQUIRY_AMENDMENT_SHA256: Readonly<Record<string, string>> = {
  "defense/boundary/boundary.ts": "c008e5d9c0891135627f21b1712cd0d35c727099ad34c9b71b25fff8ca338178",
  "defense/boundary/main.ts": "fe043aeb7d4c2a21f2c3e4be8360f0c4b1235508fdc8ea41b9b6c4d75679a6fd",
  "defense/boundary/protocol.ts": "071605abbe29fc3bcca80447d49aeb1df2d6f9826211470b2248ee35e7fc3416",
};

/** CR3 private GET transport and complete-body relay. Admission, proofs, replay and finality remain pinned. */
const TRANSPORT_AMENDMENT_SHA256: Readonly<Record<string, string>> = {
  "defense/boundary/boundary.ts": "20bf38182d253b0def6734239f9904e14d9000c7de0f9a67cdeb1a71e46bb7f0",
};

/** CR4 extends the reviewed surface to the complete-body barrier and socket ownership. */
const OWNERSHIP_SHA256: Readonly<Record<string, string>> = {
  "defense/boundary/boundary.ts": "94f4db7879a34252f9386cab130f0e1e0a346c0ddf14468b31a3fcef691115d0",
  "defense/core/lineage.ts": "9df031d139f794d44f5db237751b39c300ad6d5212e9a6e144f66f62ff92013e",
  "defense/boundary/main.ts": "51065a9e89f322a519a8f94e2d851dd81cebe9519fcf41fa3007c30d88e7f7c7",
  "defense/transport/private-read-pool.ts": "a96a39fceb601bc4ca75cafccb9492375aeaf60dc632d158dc8d0f201fdee7ac",
  "defense/transport/relay-body.ts": "f3e1c14023a41b03dccc55937200455c883cafc0e8fb8ef15ec3eab3b7f5a4c7",
  "defense/transport/request-owner.ts": "011dc8e1ad56f3970fb755ab1f22a8d79484dd6cdd95765502b4ec8b0a405c2e",
};

/** Snapshot L1 decisions, release completed slots and index settled replay entries by expiry.
 * Original pins above remain the review baseline. No policy, proof or retention constants change. */
const PRESSURE_AMENDMENT_SHA256: Readonly<Record<string, string>> = {
  "defense/plane/semantic-gate.ts": "d75ada5e5dc08187bfe43538d9e0e9a5b0befca120682e669b767dd19d4f1d67",
  "defense/core/composer.ts": "f93939e983b319d02338d4f0a0963d8daf5d8d9c8199c65b5e4eb0c5848246f7",
  "defense/core/replay-guard.ts": "eb95fad3f5032112c3bbd86c836ec6e02cf56a19fd0f3e6ebd2d1e8c2e5d66af",
};

/** Bounded replay storage and ticket settlement. All preceding hashes, proof checks, retention and clock fence stay pinned. */
const REPLAY_STORAGE_AMENDMENT_SHA256: Readonly<Record<string, string>> = {
  "defense/core/replay-guard.ts": "17c904dfe2b7014c31778a79360c13c8c9a378636a314d1a989507034df9c459",
};

/** L1 collects header facts during validation and decodes form components once. Bounds, verdicts and grammar stay fixed. */
const L1_PARSING_AMENDMENT_SHA256: Readonly<Record<string, string>> = {
  "defense/layers/a7-shape-gate.ts": "7fb22adbf0de88b11a7310fe0c4a3a429f378d4e5a94fadb4d619ea27da40228",
};

/** Canonical header construction and equality retain the closed ordered set and exact wire representation. */
const CANONICAL_PAIRS_AMENDMENT_SHA256: Readonly<Record<string, string>> = {
  "defense/core/semantic-request.ts": "6ce3a5e9fd1900952482e0b882e1452d43eb70c71f1f904f38868dd74f4f4cdf",
};

/** L1 reads only the supplied byte span and still bounds the field count before splitting or decoding. */
const L1_FORM_SCAN_AMENDMENT_SHA256: Readonly<Record<string, string>> = {
  "defense/layers/a7-shape-gate.ts": "3137ebe1651af20b1b0f6599721cb6e82a53023d676be6a22ea5ca55a22c4951",
};

/** The proof decoder checks UTF-8 before conversion and records header facts during ordered pair validation. */
const PROOF_DECODING_AMENDMENT_SHA256: Readonly<Record<string, string>> = {
  "defense/core/hop-proof.ts": "6eb35d907be20b647acb9ecf75330e87271bdcc16565317898fc92aa46919be5",
};

/**
 * DC2012-F1 fenced-drain amendment (contract `producer-fence-v1` unchanged). A fenced FIN under continuous traffic must finish once every
 * event emitted before the fence is acknowledged; the strict drain waited for channel quiescence, which sustained traffic never reaches.
 * These two Boundary files add only: the delivery target captured in the same synchronous step as the fence, the fenced drain to that
 * target, and the reply's optional `drainTarget` beside the finality report. An unfenced FIN (final shutdown, every finite composition) keeps
 * the strict drain and carries no target. No signing, proof, replay, lifetime, routing, listener or admission rule changes. The prior pins
 * remain above; the new bytes are pinned exactly, and the structural test below pins the amendment's shape.
 */
const FENCED_DRAIN_AMENDMENT_SHA256: Readonly<Record<string, string>> = {
  "defense/boundary/main.ts": "474c709e9c87ebe08e424d12eb6c1fe5e9fd68eb3689275b7f5582a4fc6f5e44",
  "defense/boundary/protocol.ts": "eaed80cdd5928d09b985fc51d659b5c5f16e366a1a36195cf7f816cd67a8a9bc",
};

/** The complete input is already in memory for each proof tag and byte digest. Both keep the same SHA-256 encoding. */
const DIGEST_AMENDMENT_SHA256: Readonly<Record<string, string>> = {
  "defense/core/hop-proof.ts": "1e92db3fd9f4359b66daaea23d7e08e29834af632de34601f73e5e7282b21250",
  "defense/core/semantic-request.ts": "c30a76cbd67ad68092d1f0ebc04bc8fe530454d0a8735e6189071b25cda4bd82",
};

/** The app projects its verified header facts while checking the merged view, before the existing replay commit. */
const GUARD_FACTS_AMENDMENT_SHA256: Readonly<Record<string, string>> = {
  "defense/origin/app-guard.ts": "9b49bf61b81be42fd23b28d562904d1a5f9e43ffe9dfb8e2c51f4d5333be8916",
};

/**
 * Finite private groups. Signatures and lineage are still verified in each verifier before a
 * role-bound replay reservation. The optional counters record successful calls, the Boundary
 * applies an extra scope restriction and private read pools accept validated socket budgets.
 * Pair each new pin with the prior reviewed pin so another amendment cannot silently override it.
 */
const FINITE_AMENDMENT_SHA256: Readonly<Record<string, readonly [string, string]>> = {
  "defense/boundary/boundary.ts": [
    "94f4db7879a34252f9386cab130f0e1e0a346c0ddf14468b31a3fcef691115d0",
    "9648f6a0b8706211c51972c4b831492cde2e3addab772d9ca012227e0ec20da1",
  ],
  "defense/boundary/protocol.ts": [
    "eaed80cdd5928d09b985fc51d659b5c5f16e366a1a36195cf7f816cd67a8a9bc",
    "9a1f4e6e9900522d44b9ebd4aa8a1e13f79e5962e6fb745300850f3612f876c2",
  ],
  "defense/core/hop-admission.ts": [
    "30db917c656890a10e2206913e7ab97801877752dbce981ff80afb241e5a8ffd",
    "ad5b5871776268ccf92e86ad0c50aa5cab996d2deb4ef1e14418af385d20da3f",
  ],
  "defense/origin/app-guard.ts": [
    "9b49bf61b81be42fd23b28d562904d1a5f9e43ffe9dfb8e2c51f4d5333be8916",
    "3077fe790f2336969bcb519ebd38dd4941a94a529cb2569f409e70ecb6aa3785",
  ],
  "defense/transport/private-read-pool.ts": [
    "a96a39fceb601bc4ca75cafccb9492375aeaf60dc632d158dc8d0f201fdee7ac",
    "be9eff0765331da7c06f20f597d1fa84748a484a2655fd051b7eca04685235df",
  ],
};

// The direct corpus derives each expiry from a single issue time. All verdicts and lifetime limits stay pinned.
const DIRECT_TIMING_AMENDMENT_SHA256: Readonly<Record<string, string>> = {
  "lab/defense/direct-corpus.ts": "7e304a05c7baf2ebda9b11b82fc2c2d5a77b43e378c362c3530abfe5a1fc594e",
};

function finitePin(file: string, previous: string) {
  const amendment = FINITE_AMENDMENT_SHA256[file];
  if (!amendment) return previous;
  assert.equal(previous, amendment[0], `${file} previous review changed`);
  return amendment[1];
}

test("Slice-1/2 files retain exact baseline pins outside the explicitly pinned amendments", () => {
  for (const file of Object.keys(FINITE_AMENDMENT_SHA256)) {
    assert.ok(file in BASELINE_SHA256 || file in OWNERSHIP_SHA256, `${file} amends an existing pin`);
  }
  for (const [file, expected] of Object.entries(BASELINE_SHA256)) {
    const pinned = DIRECT_TIMING_AMENDMENT_SHA256[file]
      ?? FENCED_DRAIN_AMENDMENT_SHA256[file] ?? GUARD_FACTS_AMENDMENT_SHA256[file] ?? DIGEST_AMENDMENT_SHA256[file]
      ?? PROOF_DECODING_AMENDMENT_SHA256[file] ?? L1_FORM_SCAN_AMENDMENT_SHA256[file]
      ?? CANONICAL_PAIRS_AMENDMENT_SHA256[file] ?? L1_PARSING_AMENDMENT_SHA256[file]
      ?? REPLAY_STORAGE_AMENDMENT_SHA256[file] ?? PRESSURE_AMENDMENT_SHA256[file] ?? OWNERSHIP_SHA256[file] ?? TRANSPORT_AMENDMENT_SHA256[file] ?? PRIVATE_INQUIRY_AMENDMENT_SHA256[file] ?? READ_SCOPE_AMENDMENT_SHA256[file] ?? FINALITY_FENCE_AMENDMENT_SHA256[file] ?? CLOCK_SECURITY_AMENDMENT_SHA256[file] ?? expected;
    assert.equal(createHash("sha256").update(read(file)).digest("hex"), finitePin(file, pinned), `${file} changed`);
  }
  for (const [file, expected] of Object.entries(OWNERSHIP_SHA256)) {
    assert.ok(file in BASELINE_SHA256 || file.startsWith("defense/transport/"));
    assert.equal(createHash("sha256").update(read(file)).digest("hex"), finitePin(file, FENCED_DRAIN_AMENDMENT_SHA256[file] ?? expected), `${file} changed`);
  }
  for (const file of Object.keys(FENCED_DRAIN_AMENDMENT_SHA256)) assert.ok(file in FINALITY_FENCE_AMENDMENT_SHA256, `${file} amends a finality-fence pin`);
  for (const file of Object.keys(PRESSURE_AMENDMENT_SHA256)) assert.ok(file in BASELINE_SHA256);
  for (const file of Object.keys(L1_PARSING_AMENDMENT_SHA256)) assert.ok(file in BASELINE_SHA256);
  for (const file of Object.keys(CANONICAL_PAIRS_AMENDMENT_SHA256)) assert.ok(file in BASELINE_SHA256);
  for (const file of Object.keys(L1_FORM_SCAN_AMENDMENT_SHA256)) assert.ok(file in L1_PARSING_AMENDMENT_SHA256);
  for (const file of Object.keys(PROOF_DECODING_AMENDMENT_SHA256)) assert.ok(file in BASELINE_SHA256);
  for (const file of Object.keys(GUARD_FACTS_AMENDMENT_SHA256)) assert.ok(file in BASELINE_SHA256);
  for (const file of Object.keys(DIGEST_AMENDMENT_SHA256)) assert.ok(file in PROOF_DECODING_AMENDMENT_SHA256 || file in CANONICAL_PAIRS_AMENDMENT_SHA256);
  for (const file of Object.keys(REPLAY_STORAGE_AMENDMENT_SHA256)) assert.ok(file in PRESSURE_AMENDMENT_SHA256);
  for (const file of Object.keys(FINALITY_FENCE_AMENDMENT_SHA256)) assert.ok(file in BASELINE_SHA256, `${file} amends a baseline pin`);
  for (const file of Object.keys(READ_SCOPE_AMENDMENT_SHA256)) assert.ok(file in BASELINE_SHA256, `${file} amends a baseline pin`);
  for (const file of Object.keys(TRANSPORT_AMENDMENT_SHA256)) assert.ok(file in PRIVATE_INQUIRY_AMENDMENT_SHA256);
  for (const file of Object.keys(PRIVATE_INQUIRY_AMENDMENT_SHA256)) assert.ok(file in READ_SCOPE_AMENDMENT_SHA256, `${file} amends a private browser pin`);
});

test("the fenced-drain amendment of the Boundary: target captured with the fence, strict drain kept for every unfenced FIN", () => {
  const main = code("defense/boundary/main.ts");
  // The target is taken synchronously right after the fence report, before any await, and only for a fenced FIN.
  assert.match(main, /const report = fence === null \? null : finality\.fence\(fence\);\n\s*const target = report === null \? null : channel\.checkpointTarget\(\);\n/);
  assert.match(main, /const drained = target === null \? await channel\.drain\(3_000\) : await channel\.drainThrough\(target, 3_000\);/);
  assert.equal([...main.matchAll(/checkpointTarget\(/g)].length, 1);
  assert.equal([...main.matchAll(/drainThrough\(/g)].length, 1);
  assert.match(main, /\.\.\.\(report !== null && target !== null && \{ finality: report, drainTarget: target \}\)/, "the target travels only beside a finality report");
  assert.match(code("defense/boundary/protocol.ts"), /finality\?: FinalityReport; drainTarget\?: DrainTarget \}/);
});

test("the evidence-finality amendment of the Boundary can only add unattributed refusals", () => {
  const boundary = code("defense/boundary/boundary.ts");
  // Exactly two admission checks, each followed only by the fenced refusal and a return.
  assert.deepEqual([...boundary.matchAll(/options\.admit\?\.\(([^)]*)\) === false\) \{ refuseFenced\(res\); return; \}/g)].map((match) => match[1]), ["refused.nonce", "outcome.nonce"]);
  assert.equal([...boundary.matchAll(/options\.admit/g)].length, 2);
  const fenced = /function refuseFenced\(res: http\.ServerResponse\): void \{([\s\S]*?)\n  \}/.exec(boundary)?.[1] ?? "";
  assert.match(fenced, /res\.writeHead\(403, \{ "content-length": 0, connection: "close", "x-ba0-outcome": "refused" \}\);/);
  assert.doesNotMatch(fenced, /emit|forward|issueBa|counters/, "a fenced refusal has no event, no forward, no proof and no counter");
  assert.match(boundary, /admit\?: \(nonce: string\) => boolean;/, "the predicate is optional: every other composition is unchanged");
  const main = code("defense/boundary/main.ts");
  assert.deepEqual([...main.matchAll(/raw\.type === "([a-z_]+)"/g)].map((match) => match[1]), ["init", "ack", "fin", "stop"]);
  assert.match(main, /emit: \(event\) => \{ finality\.observe\(event\); return ch\.emit\(event\); \}/);
  assert.match(main, /admit: \(nonce\) => finality\.admit\(nonce\)/);
  assert.match(code("defense/boundary/protocol.ts"), /\{ type: "fin"; fence\?: FenceRequest \}/);
  // The finality module is pure bookkeeping, like the rest of defense/core.
  assert.doesNotMatch(code("defense/core/finality.ts"), /from\s+["']node:|process\.|Date\.|performance\.|Math\.random|randomBytes|setTimeout|setInterval/);
});

// ---------------------------------------------------------------------------
// Runtime module graphs
// ---------------------------------------------------------------------------

/** Files reachable through NON-type imports/exports (a type-only import is erased and is not part of a runtime graph). */
function runtimeGraph(entry: string): Set<string> {
  const seen = new Set<string>();
  const visit = (file: string) => {
    if (seen.has(file)) return;
    seen.add(file);
    const text = code(file);
    for (const match of text.matchAll(/(?:^|\n)\s*(?:import|export)\s+(?!type\b)[^;]*?\bfrom\s+["']([^"']+)["']/g)) {
      const specifier = match[1];
      if (!specifier.startsWith(".")) continue;
      const resolved = rel(path.resolve(path.join(root, path.dirname(file)), specifier)) + ".ts";
      if (existsSync(path.join(root, resolved))) visit(resolved);
    }
  };
  visit(entry);
  return seen;
}

const SLICE3_ONLY = [
  "defense/core/lanes.ts", "defense/core/credit-filter.ts", "defense/core/enrollment.ts", "defense/core/l2-lifecycle.ts", "defense/core/penetration.ts",
  "defense/layers/a7-journey-lanes.ts", "defense/plane/l2-stage.ts", "defense/plane/runtime.ts", "defense/plane/main-l2.ts",
];

test("the legacy Slice-1/2 plane entry has NO L2 code in its runtime module graph: L2 is absent, not disabled", () => {
  const graph = runtimeGraph("defense/plane/main.ts");
  for (const file of SLICE3_ONLY) assert.equal(graph.has(file), false, `${file} must not be reachable from the legacy entry`);
  assert.equal(runtimeGraph("defense/boundary/main.ts").has("defense/core/lanes.ts"), false, "The Boundary does not make L2 lane decisions");
  for (const file of graph) assert.equal(file.startsWith("lab/"), false, file);
});

test("the Slice-3 production entry has L2 and NOTHING from lab/: no force-pass implementation, no fault wrapper, no collapse handler, no injected dependency", () => {
  const graph = runtimeGraph("defense/plane/main-l2.ts");
  for (const file of ["defense/plane/runtime.ts", "defense/plane/l2-stage.ts", "defense/core/lanes.ts", "defense/core/credit-filter.ts", "defense/core/enrollment.ts", "defense/layers/a7-journey-lanes.ts"]) {
    assert.equal(graph.has(file), true, `${file} is part of the normal Slice-3 composition`);
  }
  for (const file of graph) {
    assert.equal(file.startsWith("lab/"), false, `${file} must not be in a production graph`);
    assert.doesNotMatch(code(file), /collapse|force[-_ ]?pass|fixtureDigest|armId|CollapseOverride|implements\s+VerdictOverridePort|FaultableLayer/i, `${file} mentions the harness-only control`);
  }
  assert.equal(code("defense/plane/main-l2.ts").replace(/\s+/g, " ").trim(), 'import { startPlane } from "./runtime"; startPlane();', "the normal entry passes NO injected dependency");
});

test("the override port and the L2 port are interface-only: no runtime export exists in them or in the L2 protocol types", () => {
  for (const file of ["defense/core/override-port.ts", "defense/core/l2-port.ts", "defense/plane/l2-protocol.ts"]) {
    assert.doesNotMatch(code(file), /export\s+(?:const|let|var|function|class|enum|default)\b/, file);
    assert.doesNotMatch(code(file), /export\s*\{/, file);
  }
});

test("the plane runtime handles exactly init | ack | close_ingress | fin | stop: no fault, collapse or probe message exists in any production file", () => {
  const types = [...code("defense/plane/runtime.ts").matchAll(/raw\.type === "([a-z_:]+)"/g)].map((match) => match[1]);
  // close_ingress (field qualification) only stops the listener accepting; it is reachable over the IPC pipe alone and changes no decision.
  assert.deepEqual(types, ["init", "ack", "close_ingress", "fin", "stop"]);
  for (const file of ["defense/plane/runtime.ts", "defense/plane/main-l2.ts", "defense/plane/l2-protocol.ts", "defense/plane/l2-stage.ts"]) {
    assert.doesNotMatch(code(file), /["']fault["']|collapse|probe|armId/i, file);
  }
  assert.match(code("defense/plane/runtime.ts"), /process\.on\("disconnect", \(\) => process\.exit\(1\)\)/, "the harness is gone: stop, never fall back");
  assert.doesNotMatch(code("defense/plane/runtime.ts"), /process\.env|process\.argv|readFile|createServer|node:http|node:net/, "no environment, file, or listener decides anything here");
});

test("the issuers still have exactly the accepted call sites; Slice 3 adds only the shared runtime (the normal entry's issuer), never a second signing path", () => {
  const files = [...tsFiles(path.join(root, "defense")), ...tsFiles(path.join(root, "lab", "defense"))];
  const callers = (needle: RegExp) => files.filter((file) => needle.test(code(rel(file)))).map(rel).sort();
  assert.deepEqual(callers(/\bissuePb\(/), ["defense/core/hop-proof.ts", "defense/plane/main.ts", "defense/plane/runtime.ts"]);
  assert.deepEqual(callers(/\bissueBa\(/), ["defense/boundary/boundary.ts", "defense/core/hop-proof.ts"]);
  assert.deepEqual(callers(/\bsealVerifiedPb\(/), ["defense/core/hop-admission.ts", "defense/core/hop-proof.ts"]);
  assert.deepEqual(callers(/approvedRegistry\.add\(/), ["defense/core/semantic-request.ts"]);
  assert.deepEqual(callers(/\bbuildApprovedRequest\(/), ["defense/core/semantic-request.ts", "defense/plane/front.ts", "defense/plane/semantic-gate.ts"]);
});

// ---------------------------------------------------------------------------
// Where the harness-only collapse implementation may exist
// ---------------------------------------------------------------------------

test("the verdict-override implementation, the collapse messages and the arm controller exist ONLY under lab/defense/collapse and the runner", () => {
  const everything = ["defense", "src", "workers", "operator", "scripts", "deployment", "lab"].flatMap((directory) => (existsSync(path.join(root, directory)) ? tsFiles(path.join(root, directory)) : []));
  const implementers = everything.filter((file) => /implements\s+VerdictOverridePort/.test(code(rel(file)))).map(rel);
  assert.deepEqual(implementers, ["lab/defense/collapse/override.ts"], "one implementation of the override port exists, under lab/");
  const mentions = everything.filter((file) => /collapse:arm|CollapseOverride|fixtureDigestOf/.test(code(rel(file)))).map(rel).sort();
  assert.deepEqual(mentions, ["lab/defense/ba0-collapse-run.ts", "lab/defense/collapse/controller.ts", "lab/defense/collapse/override.ts", "lab/defense/collapse/plane-collapse-main.ts", "lab/defense/collapse/protocol.ts"]);
  for (const file of everything.filter((candidate) => !rel(candidate).startsWith("lab/"))) {
    assert.doesNotMatch(code(rel(file)), /lab\/defense\/collapse|from\s+["'][^"']*\/collapse\//, `${rel(file)} must not reach the harness-only entry`);
  }
});

test("the collapse entry is the Slice-3 runtime with injected seams only: it implements no signing, holds no key and cannot reach a later stage", () => {
  const entry = code("lab/defense/collapse/plane-collapse-main.ts");
  assert.match(entry, /startPlane\(\{[\s\S]*verdictOverride: override[\s\S]*wrapL1[\s\S]*wrapL2/);
  const override = code("lab/defense/collapse/override.ts");
  assert.doesNotMatch(override, /hop-proof|hop-admission|replay-guard|semantic-request|issuePb|issueBa|createPrivateKey|importPrivateKey|sign\(/, "the override can change only a layer's verdict");
  assert.match(override, /MAX_OUTSTANDING_ARMS = 16/);
  assert.match(override, /arm\.nonce !== context\.nonce \|\| arm\.remotePort !== context\.remotePort \|\| arm\.fixtureDigest !== digest/, "a match needs the nonce, the connection and the exact fixture bytes");
  assert.match(override, /context\.nonce\.length === 0 \|\| context\.remotePort === undefined\) return null/, "an uncorrelated request can never match an arm");
  const front = code("defense/plane/front.ts");
  assert.match(front, /correlated \? nonce : ""/, "an uncorrelated request reaches the port with an empty nonce");
  assert.doesNotMatch(front, /collapse|armId|fixtureDigest/i);
});

test("the package scripts are exactly the accepted ones plus the one new Slice-3 script", () => {
  const manifest = JSON.parse(read("package.json")) as { scripts: Record<string, string> };
  assert.equal(manifest.scripts["lab:ba0"], "tsx --conditions=react-server lab/defense/ba0-run.ts");
  assert.equal(manifest.scripts["lab:ba0:origin"], "tsx --conditions=react-server lab/defense/ba0-origin-run.ts");
  assert.equal(manifest.scripts["lab:ba0:collapse"], "tsx --conditions=react-server lab/defense/ba0-collapse-run.ts");
});

test("the Slice-3 defense files obey the same static rules as the rest of defense/: no fs, no child processes, no clock or randomness of their own in the mechanism", () => {
  for (const file of SLICE3_ONLY.concat(["defense/core/l2-port.ts", "defense/core/override-port.ts", "defense/plane/l2-protocol.ts"])) {
    assert.doesNotMatch(code(file), /from\s+["']node:fs(?:\/promises)?["']|node:child_process|node:cluster|node:worker_threads|node:dgram|node:dns|fail[_-]?open|failopen/i, file);
  }
  assert.doesNotMatch(code("defense/plane/l2-stage.ts"), /refund|rollback|release|reservation|watchdog/i);
});
