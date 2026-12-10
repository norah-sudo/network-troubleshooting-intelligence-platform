# S05 — Traffic-filtering validation

S05 extends the same Network Troubleshooting Intelligence Platform lab with
OpenFlow traffic-filtering diagnosis on Open vSwitch. It compares intended
access, the effective forward rule, local service health, bounded HTTP outcomes,
and fresh per-attempt flow-counter deltas. A timeout by itself is not a filtering
diagnosis.

## Recorded results and counting

**All 12 planned S05 validation runs passed: 10 live runs and 2 evidence-gate
exercises.** The eight cases and their repetition counts are below. These are
recorded lab observations, not production incidents or an accuracy estimate.

| Case | Test | Runs | Evaluation mode | Required result | Remote successes per run |
| --- | --- | ---: | --- | --- | --- |
| T01 | Allowed baseline | 1 | live | `allowed_expected` | 3/3 |
| T02 | Intended policy block | 1 | live | `expected_policy_block` | 0/3 |
| T03 | Higher-priority specific drop | 3 | live | `unintended_block` | 0/3 |
| T04 | Lower-priority drop does not win | 1 | live | `allowed_expected` | 3/3 |
| T05 | Higher-priority broad drop shadows permit | 3 | live | `unintended_block / shadowing` | 0/3 |
| T06 | Owned HTTP listener stopped | 1 | live | `service_unavailable` | 0/3 |
| T07 | Required raw record removed from a derived copy | 1 | historical | `insufficient_evidence` | No new requests |
| T08 | Evidence evaluated at a declared age beyond the TTL | 1 | controlled | `insufficient_evidence` | No new requests |
| **Total** | **8 cases** | **12** | **10 live + 1 historical + 1 controlled** | **12 passed** | |

The run-level source is [TRAFFIC_FILTERING_TEST_MATRIX.csv](TRAFFIC_FILTERING_TEST_MATRIX.csv).
It preserves case/repeat IDs, actual evaluation modes, expected and observed
results, recovery outcomes, UTC timestamps, and recorded artifact hashes.
An empty remote-success field means no new remote request group was run for
that derived evidence exercise; it does not mean zero successful requests in
an additional live experiment.

The project total is **32 scored validation runs**: the **20 original S01–S04
runs**, plus **10 live S05 runs** and **2 S05 evidence-gate exercises**. The
original [MVP_TEST_MATRIX.csv](MVP_TEST_MATRIX.csv) and
[MVP_TEST_PLAN.md](MVP_TEST_PLAN.md) retain their historical bytes and IDs.
The post-extension compatibility checks below and automated code cases are
reported separately; neither adds to 32. Zabbix drills belong to the separately
documented monitoring extension.

T03 and T05 each ran three times because they exercise unintended blocking and
priority shadowing. Each other case ran once. Every live S05 run made three
bounded remote HTTP requests plus local service controls; this is different
from the number of validation runs. Flow counters count packets, not requests.

## What the cases establish

T01 permits HR1 → HR2 TCP 8080 under the intended allow policy. T02 intentionally
blocks TCP 8081 while the local service remains healthy. T03 adds a matching
priority-300 drop above the priority-200 permit. T04 adds a priority-100 drop
below that permit and confirms that the permit still wins. T05 uses a broader
priority-300 drop that shadows the permitted flow. T06 stops only the verified,
owned 8080 listener, distinguishes service loss from a forward drop, and restores
the service while preserving 8081 and the SW2 rules.

T07 starts from a passed T01 source, removes one required raw flow record from
a derived copy, and writes a new valid SHA-256 sidecar. The expected rejection
therefore exercises missing evidence, not hash corruption. T08 evaluates the
unchanged source at its recorded collection end plus 121 seconds, beyond the
120-second freshness limit. It is explicitly labelled `controlled`; T07 is
`historical`. Neither exercise injects a live network fault or claims current
network state. Expected gate rejection is the passing outcome in both cases.

The evidence gate must pass before causal classification. A completed collection
alone does not establish a cause. Missing, stale, inconsistent, reset or failed
evidence yields `insufficient_evidence`. Relevant unsupported rule features,
equal-priority overlap, mixed outcomes or unresolved causes yield `unclassified`.
Timeouts without a current hit on the effective matching drop in every attempt
window do not establish an ACL/filtering cause.

## Bounded scope and evidence

The supported causal model is forward IPv4/TCP traffic from HR1
`192.168.10.11` to HR2 `192.168.10.12`, VLAN 10, observed at SW2 ingress
`sw2p1`, table 0, with `NORMAL` or `drop` actions. This is OpenFlow on OVS,
not a Cisco IOS ACL or an implicit-deny policy. Unlisted traffic is preserved.
Reverse-direction reasoning has synthetic code coverage; no reverse-direction
live fault was injected.

The operator runs an on-demand collector and a separate diagnosis CLI. The
original `diagnosis_report.py` still reports its 12 router/interface/OVS-port
checks. S05 capsules and diagnosis reports are separate files; they were not
added to that original report or SQLite schema.

`ntip-observer` is the read-only role. `ntip-prober` can invoke four fixed,
bounded HTTP operations through a root-owned helper, without direct Docker
socket access or general sudo. The collector verifies installed helpers against
their source and committed bytes and stops on drift. It does not reinstall
privileged files automatically.

`--isolated` records the operator's declaration that matching traffic and
concurrent rule changes are absent. It does not automatically prove isolation
or detect all background traffic. Before-flow gaps are limited to 5 seconds,
after-flow capture to 2 seconds, and local controls to 10 seconds from group
edges. Live diagnosis additionally enforces the 120-second evidence-age limit,
current OVS identity and helper verification.

## Recovery and safety checks

Fault recovery passed in **8 live runs**. Four runs required no injected-fault
recovery (T01, T02, T07, T08). The runner verified the baseline in **all 12**.
These fields describe the end of each recorded run, not a claim about the lab's
current state at a later date.

Flow-fault recovery uses the exact transaction manifest and scoped cookie/match
filters. The live fault runs preserved the setup rules and unrelated flows.
A separate real-OVS safety exercise tested partial-application rollback on a
temporary bridge with no data ports, then checked SW2 definition/counter/context
continuity. Partial-failure cleanup was not deliberately triggered on live SW2.
The owned-service exercise verified process identity before signalling and
confirmed that 8081 and SW2 stayed unchanged. Uncatchable interruptions still
require the printed manifest-specific recovery procedure and review.

## Post-extension checks of S01–S04

These are representative compatibility checks, not a rerun of every original
variation. All **7 recorded attempts** are retained: **2 passed wrapper runs
and 5 failed/stopped wrapper runs**. A combined S01/S04 run covers two domains;
one linked S02 follow-up review verifies recovery without rewriting its failure.

| Original run ID | Covers | Stored status | Observation and interpretation |
| --- | --- | --- | --- |
| `nr-s01-s04-8f50b44569d1` | S01 + S04 | failed | Preflight stopped: Syslog file absent; no scored extension run. |
| `nr-s01-s04-31aec237ceea` | S01 + S04 | failed | Preflight stopped: Syslog file absent; no scored extension run. |
| `nr-s01-s04-9bf8811e254c` | S01 + S04 | passed | Combined S01/S04 check passed; recovery was verified in its nested legacy result, not exported at the top level. |
| `nr-s02-eb40dc347f9f` | S02 | failed | Wrapper expected router-level passive syntax; FRR rendered interface-level ip ospf passive. Recovery verified. |
| `nr-s02-6895971c0f24` | S02 | failed | Fault diagnosis succeeded; wrapper rejected a return-code-0 FRR note during recovery. Linked later operator-followup recovery review; original failed result retained. |
| `nr-s03-2880a93d84c9` | S03 | failed | Preflight stopped before injection on explicit active-default configuration difference; no new fault was attempted. |
| `nr-s03-5670cfc74d22` | S03 | passed | Interface fault and related OSPF symptoms detected; recovery and preservation checks passed. |

[TRAFFIC_FILTERING_NONREGRESSION.csv](TRAFFIC_FILTERING_NONREGRESSION.csv)
retains original flags and result hashes. Empty flag cells mean the selected
top-level field was not recorded/exported, not `false` or `not_needed`.
In particular, the successful combined S01/S04 wrapper verified recovery through
its nested legacy result; the sanitized export does not carry that nested field.
Its recovery was also confirmed in the operator's recorded command output.

The S02 follow-up is `recovery-verification-59b4ec62f33a.json`, SHA-256
`703ec6b9c66a451812a2e94e97cf3c1c79b9187484811d8ce352277a19adaf40`. It links to
`nr-s02-6895971c0f24` with original result SHA-256
`5755849df775f9d57f6b6bb338dccf7ba57e416362bb1fb2bc154043d2989530` and was recorded at
`2026-12-09T14:30:22.164929+00:00`. It verifies the fault diagnosis, the narrowly reviewed
explicit-active/default-active configuration equivalence, a healthy operator-
follow-up baseline, preserved OpenFlow and unchanged historical records.
It does not modify device configuration or relabel S02 as a fully successful
automated run. The original `failed` status and historical `mutation_pending`
flag remain in the original result, with the follow-up linked separately.

The later successful S03 run verifies both interface findings, their related
OSPF symptoms, original IPv4 addressing, healthy adjacency and recovery.
The original 30 regression code tests also passed. Existing Zabbix interface,
OSPF and TCP-18080 readings were checked healthy after service startup. This
checks the existing monitoring channels; S05 results were not integrated into
Zabbix, and its TCP-18080 service is distinct from HR2:8080/8081.

## Reproducibility and provenance

The formal runs were recorded at source commit
`2a5a6a1114c48b82af56e644fccab536ddd74c02` on the `feature/traffic-filtering` branch.
The validated local runtime used Python 3.11.2, OVS 3.1.0, OpenFlow 1.3 and
Containerlab 0.82.0. The approved policy SHA-256 is
`e607644d558a4299dc1f1f9ee694c5e58196d3ec74729190e0a0c4aaab14a375`.
The verified HR image reference was:

```text
alpine@sha256:2e0b81d60597f449baa56dc25d355367869d2dca4cd57e866f1e2b52af3eb55f
```

Exact image/package checks passed for the existing HR containers (25 HR1 and
26 HR2 package versions). Repreparation after restarts was exercised.
Installing the full setup from scratch on newly created HR containers remains
unverified. Do not infer fresh-container reproducibility from existing-container
readiness checks.

| Recorded source | SHA-256 at validation |
| --- | --- |
| `prepare_traffic_filtering_http.py` | `c7f72ca47cdd8329c9c5f4077a21dbd61134496c5eefdafcd5871039da7115be` |
| `prepare_traffic_filtering_tools.py` | `eca5a5a66acc0dc07e7ef06dd0a8e0117f26b075009b4e25116a97305cd5d0c3` |
| `traffic_filtering_collector.py` | `48225c1ff308f86c9c51630a7992c2d1d7b9b48baf033deb91ce538f6af63f4f` |
| `traffic_filtering_diagnosis.py` | `8caf65077de16ec93011e920459ae9bb0b2d5706ba1aeeace50e7be62b339def` |
| `traffic_filtering_faults.py` | `34e789eae8427533b615bbee298f3360713cf5df9aa1bcf60a22c8a9ceaba6eb` |
| `traffic_filtering_rules.py` | `fadc45253a67eab6c6c94cf8d57a4bae1cfa2aba3b4c9ad12632fc28c713158a` |
| `traffic_filtering_service_fault.py` | `b709378c1b4dc7853b238884c2b68596512ac37f0b579a50f0fbafc1b3635a32` |
| `traffic_filtering_validation.py` | `c38d553ee27d3a21f6a8678f46adb2b1cd32bdf2434b268c622832b8d34d06fa` |

The sanitized review archive SHA-256 was
`a30621d466899aebf2c4f74429bbb75c071a355872603af98c4fac46d74c62ce`.
Its exporter checked parent manifests and recovery-review sidecars. The operator
separately audited referenced capsules/reports earlier: 12 of 12 planned slots,
zero hash/reference errors, no missing slots. This documentation uses that export
and the recorded audit; it does not claim that the sanitized archive contains
all raw evidence or independently revalidates each raw record.

Private full evidence stays under the operator's local state directory.
The public CSVs contain selected results, IDs and digests, without SSH material,
raw logs or machine-specific absolute paths. Hashes identify bytes and detect
changes against a recorded digest; they are not independent proof of authorship.

## Code checks and reproduction entry points

| Suite | Cases passed on the operator's machine |
| --- | ---: |
| Collector | 20 |
| Decision rules | 26 |
| Evidence gate and diagnosis CLI | 37 |
| Scoped flow-fault tooling | 30 |
| Owned service fault tooling | 22 |
| Validation runner | 21 |
| **S05 code cases** | **156** |
| Original regression suite, reported separately | 30 |

The code cases use controlled fixtures/mocks; they are not additional live lab
validation runs. One-off compatibility-wrapper reviews are not added to 156.
Run the code suites from the repository root:

```bash
python3 -B -m unittest discover -s lab/scripts -p 'test_traffic_filtering_*.py'
python3 -B -m unittest discover -s lab/tests -p 'test_*.py'
```

Use [TRAFFIC_FILTERING_SETUP.md](../TRAFFIC_FILTERING_SETUP.md) for prerequisites,
bounded collection, diagnosis modes and manifest-specific recovery. The recorded
matrix is complete; these commands document reproduction and do not require
repeating the 12 runs just to update the README or demo.
