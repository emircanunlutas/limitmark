# P3.2R campaign readiness

Preparation is based on PR #102 at `103c0e8baeced5c9a31c3d0525e20c929b9d8b54` and successful [post-merge CI](https://github.com/emircanunlutas/limitmark/actions/runs/49093234894). This revision adds local laboratory infrastructure. OVH cloud-VM qualification remains feasible pending decisions and commissioning. Cherry bare-metal qualification remains on hold.

## Cost reconciliation

Basis is the 2026-12-13 archived World subsidiary (WS) catalog 9989 in USD, excluding tax. Reproduction re-extracted both full WS and FR catalogs, matched all 37 extracted rows per catalog and reproduced the packet's cost-model output. FR is a cross-check in EUR. Apply owner's actual subsidiary, tax treatment and voucher terms at decision time.

| Component | Instance USD/h | Local storage USD/h | Other USD/h | Subtotal USD/h |
| --- | ---: | ---: | ---: | ---: |
| Topology A SUT c3-32, 400 GB | 0.430700 | 0.068840 | | 0.499540 |
| Topology A generator c3-16, 200 GB | 0.215400 | 0.034420 | | 0.249820 |
| Topology A operations b3-8, 50 GB | 0.060500 | 0.008605 | 0.003190 IPv4 | 0.072295 |
| Topology A Gateway S | | | 0.003200 | 0.003200 |
| Topology A evidence volume, 200 GB high-speed-gen2 | | | 0.026400 | 0.026400 |
| Additional A′ generator c3-8, 100 GB | 0.107800 | 0.017210 | | 0.125010 |
| Topology B standalone generator c3-16, 200 GB | 0.215400 | 0.034420 | 0.003190 IPv4 | 0.253010 |

Local disk is USD 0.0001721/GB-hour and the evidence volume is USD 0.000132/GB-hour. A's three instance-plus-local-disk prices total USD 0.818465/h. The IPv4, Gateway S and evidence volume add USD 0.032790/h, giving **USD 0.851255/h**. The packet's script includes IPv4 under the b3-8 subtotal and reports USD 0.029600/h in extras. The earlier displayed USD 0.851/h and USD 0.8513/h are rounded versions of the same rate. Multiply by time before rounding.

| Topology | vCPU / GB RAM / instances | USD/h | 48 h | 72 h | 120 h | 168 h | Nominal USD 200 hours |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| A, SUT + generator + ops | 26 / 56 / 3 | 0.851255 | 40.86 | 61.29 | 102.15 | 143.01 | ~235 |
| A′, A plus second generator | 30 / 64 / 4 | 0.976265 | 46.86 | 70.29 | 117.15 | 164.01 | ~205 |
| B, generator for later Cherry SUT | 8 / 16 / 1 | 0.253010 | 12.14 | 18.22 | 30.36 | 42.51 | ~790 |

The listed GRA11 quota of 34 vCPU, 92.16 GB and 8 instances fits these modeled footprints. Confirm flavor capacity independently. Topology A at seven days leaves USD 36.99 below the proposed USD 180 ceiling and USD 56.99 below the nominal USD 200 credit, before tax or extras. At 216 hours A reaches USD 183.87. B's nominal 790 hours exceed a one-month voucher window, so that row is only a price ratio. B also has a separate Cherry quote of EUR 14.45 at 48 hours or EUR 21.67 at 72 hours, plus a separate, unmeasured WAN path. The model excludes tax, optional snapshots, leftover resources and any traffic charges beyond the packet assumptions.

A consumption alert is a notification. A campaign spending ceiling needs an authorized response and a residual-resource budget. Verify actual credit balance, expiry, scope and applicable rates in the account. After eligible credit runs out, the worldwide offer describes automatic charging. [OVHcloud worldwide trial terms](https://www.ovhcloud.com/en/public-cloud/free-trial/) · [OVHcloud Public Cloud FAQ](https://docs.ovhcloud.com/en/guides/public-cloud/cross-functional/faq-pci)

## Owner decisions

| ID | Decision needed |
| --- | --- |
| OD-1 | Select separate OVH cloud-VM qualification (A), an OVH generator for later Cherry qualification (B), both in sequence, or neither. Keep OVH cloud-VM, earlier shared cloud-VM and Cherry bare-metal results separate. |
| OD-2 | In the owner console, confirm balance, expiry, project and rate eligibility for the credit, billing subsidiary/currency/VAT, actual GRA11 flavor availability and regional quotas. |
| OD-3 | Retain strict O-2 alone, or also report the bounded proposal prospectively and side by side. The original O-2 stays **FAILED**; the earlier 115 fresh / 300 reuse planning limits are generator-specific. |
| OD-4 | Authorize topology, maximum duration, spend ceiling and forecast emails. The packet proposes seven days, USD 180 and alerts at USD 100 and USD 150. |
| OD-5 | Authorize ops-only public IPv4 and key-only SSH limited to the declared workstation /32. Confirm IP stability and key holder. |
| OD-6 | Authorize a scoped read-only usage token or manual billing checks. Decide whether the ceiling response may shelve instances or only stop the workload and alert. Separately authorize any instance-state permission. |
| OD-7 | Select independent custody. A separate encrypted external disk can satisfy independence from D:, the workstation and the OVH account if held separately. A new resource in a separate provider account would need its own approval and budget. Another OVH region under the same account fails account independence. |
| OD-8 | Authorize nights, maximum duration and reads/browser scope, with any finite inquiry block separately approved and reconciled. |
| OD-9 | Local tooling implementation authorized in this task. Independent Claude acceptance and any campaign deployment remain separate gates. |

Carried forward: settle generator range strategy and the GCP co-tenant decision before using that generator. Approve screening thresholds before main sampling. Hold O-3 egress and O-4 Cherry purchase for explicit authorization. Server-side gateway timing is the primary latency estimand. Forwarded client timing is transport-influenced and requires its matched reference.

## Gate checklist

- [ ] Independent Claude accepts the exact PR head and local evidence, including negative cases, metric semantics, watcher input, viewer permissions and custody recovery.
- [ ] Owner resolves OD-1 through OD-8 as applicable and verifies current stock, quota, billing terms, credit and provider permission for the contemplated private workload.
- [ ] Confirm role isolation, restricted administrative access, effective listeners, clocks, resource limits and accepted image identities after transfer. Freeze topology, phases, cutoffs and evidence classes.
- [ ] Commission each generator against the original strict O-2 criteria. Independently commission the intended environment and record observable VM limits, steal and host identity. Preserve failed preflights.
- [ ] Validate data collection, exporter overhead, independent audit joins, database export if applicable and safe stop behavior on the commissioned topology.
- [ ] Demonstrate stable daytime operation at the chosen configuration before any overnight run. Require a new ID and lease per window, verified prior export, cool-down within bounds and a clean preceding disposition. Halt the sequence on abnormal, missing or invalid evidence. Apply provider cost actions only with OD-6 authority.
- [ ] Verify every expected export at primary custody and the independently controlled encrypted secondary destination, including final Prometheus and Grafana evidence.
- [ ] Inventory residual billable resources. Obtain owner approval against that inventory before any destructive teardown and verify that residual billing has stopped after closeout.
