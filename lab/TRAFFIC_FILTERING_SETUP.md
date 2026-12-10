# Traffic-filtering extension setup

This procedure prepares the HTTP fixtures and the intended OpenFlow policy in the existing Network Troubleshooting Intelligence Platform lab.

## Prerequisites and scope

- Run commands from the repository root as the lab operator, with access to the local Docker daemon and sudo for OVS operations.
- The core Containerlab lab and the restricted `ntip-observer` account/helper must already be provisioned and verified.
- HR1 uses `192.168.10.11`; HR2 uses `192.168.10.12`; both use VLAN 10. The observed forward path enters SW2 through `sw2p1`.
- The verified environment uses Open vSwitch 3.1.0 and OpenFlow 1.3. Use this Alpine image reference for HR1/HR2 when preparing a fresh deployment:

```text
alpine@sha256:2e0b81d60597f449baa56dc25d355367869d2dca4cd57e866f1e2b52af3eb55f
```

The scripts verify the image identity and the recorded x86-64 package versions. Installing missing pinned packages requires Internet access. If an exact version is unavailable or unexpected package drift is found, preparation stops for review; it does not select a replacement version.

This is traffic filtering with OpenFlow on Open vSwitch. The baseline preserves normal forwarding for other traffic; it is not a Cisco IOS ACL or an implicit-deny demonstration.

| Source | Destination | Protocol/port | Intended access |
|---|---|---|---|
| HR1 | HR2 | TCP 8080 | Allow |
| HR1 | HR2 | TCP 8081 | Deny |
| HR1 | HR2 | ICMP | Preserve |

The independent expectation is recorded in `lab/configs/traffic_filtering_policy.json`. Its approved v1 SHA-256 is calculated from the file bytes and recorded outside that file:

```text
e607644d558a4299dc1f1f9ee694c5e58196d3ec74729190e0a0c4aaab14a375
```

## Prepare or check the HTTP services

```bash
python3 lab/scripts/prepare_traffic_filtering_http.py --prepare
```

This calls the pinned tool preparation, copies the two versioned `health.txt` fixtures when needed, and starts missing services as UID:GID `65534:65534`. Both services bind to HR2's data address. Existing processes are adopted only after checking their UID/GID, arguments, start time, and ownership of the listening socket. Preparation is serialized by a per-operator lock.

Successful preparation records each service identity in `/run/ntip-http/8080.identity.json` and `/run/ntip-http/8081.identity.json` inside HR2. These records support later checks before stopping an owned service.

To inspect the existing services and send one bounded local readiness request per service:

```bash
python3 lab/scripts/prepare_traffic_filtering_http.py --check
```

Both local requests must return HTTP 200 and the expected marker. Policy enforcement affects the forward traffic from HR1, so the intentionally blocked service must remain healthy locally.

## Install the baseline on a fresh flow table

**The working lab already has this baseline. Do not rerun this installation block there.** The block below is for rebuilding the baseline from the original, sole `priority=0 actions=NORMAL` rule. It stops if any other flow is present. Review any existing extension or fault rules before deciding how to proceed.

Run with no experiment active. The two setup cookies are `0x4e54495001000001` and `0x4e54495001000002`. The original NORMAL rule is retained. Fault injections must use a separate cookie namespace and must preserve these setup rules during recovery.

```bash
sudo -v && (
set -eu
umask 077

tf_stop() {
    printf 'STOP: %s\n' "$1" >&2
    exit 1
}

printf '%s  %s\n' \
    e607644d558a4299dc1f1f9ee694c5e58196d3ec74729190e0a0c4aaab14a375 \
    lab/configs/traffic_filtering_policy.json | sha256sum --check --status \
    || tf_stop "Policy differs from approved v1."

cmp -s lab/scripts/ntip_observe.sh /usr/local/libexec/ntip-observe \
    || tf_stop "Installed observer differs from source."

tf_controller=$(sudo -n ovs-vsctl --timeout=5 get Bridge sw2 controller)
[ "$tf_controller" = "[]" ] || tf_stop "A controller is configured; review required."

tf_bridge=$(sudo -n ovs-vsctl --timeout=5 port-to-br sw2p1)
[ "$tf_bridge" = "sw2" ] || tf_stop "Ingress port is not on SW2."

tf_ingress=$(sudo -n ovs-vsctl --timeout=5 get Interface sw2p1 ofport)
case "$tf_ingress" in
    ''|*[!0-9]*) tf_stop "Invalid ingress port." ;;
esac
[ "$tf_ingress" -gt 0 ] && [ "$tf_ingress" -lt 65280 ] \
    || tf_stop "Ingress port is outside the lab profile."

tf_current=$(sudo -n ovs-ofctl --timeout=5 --read-only --no-stats \
    -O OpenFlow13 dump-flows sw2)
tf_entries=$(printf '%s\n' "$tf_current" | sed -n '/actions=/s/^[[:space:]]*//p')
[ "$tf_entries" = "priority=0 actions=NORMAL" ] \
    || tf_stop "Expected only the original NORMAL rule; review existing flows."

tf_parent="$HOME/.local/state/ntip/baselines"
mkdir -p -m 0700 "$tf_parent"
tf_dir=$(mktemp -d "$tf_parent/baseline.XXXXXX")

sudo -n ovs-ofctl --timeout=5 --read-only -O OpenFlow13 dump-flows sw2 \
    > "$tf_dir/sw2-before.flows"
sudo -n ovs-ofctl --timeout=5 --read-only -O OpenFlow13 show sw2 \
    > "$tf_dir/sw2-before.ports"
sudo -n ovs-vsctl --timeout=5 --format=json \
    --columns=name,controller,fail_mode,protocols list Bridge sw2 \
    > "$tf_dir/sw2-before.bridge.json"
sudo -n ovs-vsctl --timeout=5 --format=json \
    --columns=name,vlan_mode,tag,trunks list Port sw2p1 sw2p2 sw2p3 sw2p4 \
    > "$tf_dir/sw2-before.vlans.json"
cp lab/configs/traffic_filtering_policy.json "$tf_dir/policy.json"
sha256sum "$tf_dir/policy.json" > "$tf_dir/policy.sha256"

tf_match="table=0,priority=200,in_port=$tf_ingress,dl_vlan=10,tcp,nw_src=192.168.10.11,nw_dst=192.168.10.12"
printf '%s\n' \
    "cookie=0x4e54495001000001,$tf_match,tp_dst=8080,actions=NORMAL" \
    "cookie=0x4e54495001000002,$tf_match,tp_dst=8081,actions=drop" \
    > "$tf_dir/baseline.flows"
printf '%s\n' \
    "cookie=0x4e54495001000001/0xffffffffffffffff,$tf_match,tp_dst=8080" \
    "cookie=0x4e54495001000002/0xffffffffffffffff,$tf_match,tp_dst=8081" \
    > "$tf_dir/baseline-delete.filters"
printf 'BASELINE_SNAPSHOT=%s\n' "$tf_dir"

tf_complete=0
tf_finish() {
    tf_status=$?
    trap - EXIT HUP INT TERM
    if [ "$tf_complete" -eq 0 ]; then
        if sudo -n ovs-ofctl --timeout=5 -O OpenFlow13 --strict \
            del-flows sw2 - < "$tf_dir/baseline-delete.filters"; then
            printf 'Setup failed; scoped cleanup completed. Review current flows.\n' >&2
        else
            printf 'STOP: cleanup failed; manual review required.\n' >&2
            tf_status=1
        fi
    fi
    exit "$tf_status"
}
trap tf_finish EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

sudo -n ovs-ofctl --timeout=5 -O OpenFlow13 \
    add-flows sw2 "$tf_dir/baseline.flows"
sudo -n -H -u ntip-observer -- /usr/bin/sudo -n \
    /usr/local/libexec/ntip-observe sw2-flows \
    > "$tf_dir/sw2-after-baseline.flows"
cat "$tf_dir/sw2-after-baseline.flows"
tf_complete=1
)
```

The expected table contains exactly the two owned priority-200 rules and the unchanged priority-0 NORMAL rule. Requiring the original NORMAL rule to be the only existing flow protects against both cookie collisions and replacement of an existing flow with the same table, priority, and match. Keep the printed snapshot path for recovery.

For an interrupted or failed installation, first inspect current flows and the `baseline-delete.filters` file from that exact installation. If scoped cleanup is required, set `tf_dir` to its printed snapshot directory, then use:

```bash
sudo ovs-ofctl --timeout=5 -O OpenFlow13 --strict \
    del-flows sw2 - < "$tf_dir/baseline-delete.filters"
```

Those filters remove the two setup rules; they are for failed setup recovery, not routine fault cleanup. An uncatchable interruption such as SIGKILL needs this manual review. Never use an unfiltered `del-flows`, a full `replace-flows`, or an OVS restart as automatic recovery.

## Verify readiness

Read the current flow definitions through the restricted observer:

```bash
sudo -H -u ntip-observer -- /usr/bin/sudo -n \
    /usr/local/libexec/ntip-observe sw2-flows
```

Then check the locally healthy services, the allowed and intentionally denied remote paths, and ICMP:

```bash
python3 lab/scripts/prepare_traffic_filtering_http.py --check && (
set +e
for tf_port in 8080 8081; do
    printf '\nHR1 to HR2 — port %s\n' "$tf_port"
    docker exec --user 65534:65534 clab-ospftest-hr1 \
        /usr/bin/curl -q --noproxy '*' --interface 192.168.10.11 \
        --retry 0 --connect-timeout 1 --max-time 3 \
        --fail --silent --show-error --write-out '\nHTTP %{http_code}\n' \
        "http://192.168.10.12:$tf_port/health.txt"
    printf 'Exit code: %s\n' "$?"
done

docker exec clab-ospftest-hr1 ping -I eth1 -c 3 -W 2 192.168.10.12
)
```

| Check | Expected readiness result |
|---|---|
| HR2 local 8080 | HTTP 200 and `NTIP-HTTP-8080` |
| HR2 local 8081 | HTTP 200 and `NTIP-HTTP-8081` |
| HR1 to HR2 8080 | HTTP 200, expected marker, exit 0 |
| HR1 to HR2 8081 | Connection timeout, curl exit 28; HTTP 000 denotes no HTTP response |
| HR1 to HR2 ICMP | Three replies, zero loss |

The readiness loop continues after the expected curl failure on 8081 and prints its exit code. These are setup checks, separate from the recorded validation matrix. A timeout or an old nonzero flow counter alone does not establish a filtering diagnosis; validation requires fresh policy, service, effective-rule, and per-attempt counter-delta evidence.

## Bounded HTTP evidence collection

The collector records evidence; classification is a separate step. Tool and HTTP
preparation have been verified on the existing HR containers. Installing the
entire setup from scratch on newly created HR containers has not been exercised.

### Provision the restricted active prober

The existing `ntip-observer` installation is a prerequisite. From the repository
root, provision the separate active role and its four exact operations:

```sh
(
set -eu
if ! id ntip-prober >/dev/null 2>&1; then
    sudo useradd --system --user-group --no-create-home \
        --home-dir /nonexistent --shell /usr/sbin/nologin ntip-prober
fi
sudo install -o root -g root -m 0755 \
    lab/scripts/ntip_probe.sh /usr/local/libexec/ntip-probe
sudo /usr/sbin/visudo -cf lab/configs/ntip-prober.sudoers
sudo install -o root -g root -m 0440 \
    lab/configs/ntip-prober.sudoers /etc/sudoers.d/ntip-prober
sudo /usr/sbin/visudo -c
)
```

The account receives no Docker-group membership or general sudo permission.
Approved operations are `hr1-8080`, `hr1-8081`, `hr2-8080`, and `hr2-8081`.
Each helper invocation performs one fixed GET to HR2 `/health.txt`, as UID/GID
65534:65534 inside the container, with connect/total limits of 1/3 seconds.

### Check and collect

Run the coordinator as the lab operator after `sudo -v`, rather than as root.
The helper files must match both their installed copies and their committed
sources. Policy bytes must match the approved and committed version. Drift stops
collection for review; the collector never reinstalls privileged files.

```sh
python3 -m unittest discover -s lab/scripts -p test_traffic_filtering_collector.py
sudo -v && python3 lab/scripts/traffic_filtering_collector.py --check
```

`--check` reads the evidence channels and writes a check capsule without HTTP
requests. During collection, the operator keeps the lab free of other matching
traffic and concurrent rule changes. `--isolated` records this declaration; it
does not prove isolation automatically.

```sh
sudo -v && python3 lab/scripts/traffic_filtering_collector.py --collect --port 8080 --isolated
sudo -v && python3 lab/scripts/traffic_filtering_collector.py --collect --port 8081 --isolated
```

Each collection makes three remote requests, plus local service/listener checks
before and after the group. It captures flow definitions, counters, OVS process
identity, UTC/monotonic timestamps, channel errors, and per-attempt counter deltas.
Optional counter polls do not repeat HTTP requests. The one-second pause between
measurement windows is additional to evidence-collection overhead.

Capsules and external SHA-256 files are saved outside Git under
`~/.local/state/ntip/traffic-filtering/runs/`. Each run has a unique directory;
failed or interrupted collections are retained. The per-operator lock is
`~/.local/state/ntip/traffic-filtering/operation.lock`.

Before-flow gaps must be at most 5 seconds, after-flow captures at most 2 seconds,
and local health checks within 10 seconds of the group edges. Collection checks
also detect flow-definition changes, counter resets, OVS restarts, and clock
inconsistency. Later live diagnosis must separately enforce the 120-second
evidence-age limit; an archived capsule is historical evidence.

The 20 collector code cases and the two live setup collections are separate from
formal extension validation. Both setup collections had healthy local services:
8080 returned HTTP 200 with the correct marker in all three remote attempts;
8081 timed out in all three, with its drop counter increasing in every window.
Counters measure packets, not requests. `HTTP=0`/`000` means no HTTP response.
A successful collection is not itself a causal classification or a recovery test.

## Evidence validation and diagnosis

`traffic_filtering_rules.py` implements the decision table for validated
observations. `traffic_filtering_diagnosis.py` validates the capsule before
calling that logic. The supported causal model is forward IPv4/TCP traffic at
SW2 ingress `sw2p1`, table 0, with `NORMAL` or `drop` actions. Unsupported relevant
features, equal-priority overlap, mixed outcomes, or unresolved causes produce
`unclassified` rather than an unsupported filtering accusation.

The gate verifies the external capsule hash, approved policy content/hash and
collector version, required raw records and their fixed commands, timestamps,
local health, port/VLAN context, OVS identity, flow definitions and counter
continuity. HTTP outcomes, listener state, fingerprints and deltas are recomputed
from raw output and compared with the saved summaries. Missing, stale, failed,
reset or inconsistent evidence produces `insufficient_evidence` before causal
classification.

### Automated code checks

From the repository root:

```sh
python3 -m unittest discover -s lab/scripts -p test_traffic_filtering_rules.py
python3 -m unittest discover -s lab/scripts -p test_traffic_filtering_diagnosis.py
```

The rule suite contains 26 code cases; the evidence-gate/CLI suite contains 37.
Both suites passed on the lab operator's machine. They use synthetic observations
and capsules without calling Docker, OVS, sudo or the network. Two archived
setup capsules were also evaluated in explicit historical mode, producing
`allowed_expected` for 8080 and `expected_policy_block` for 8081. These checks
are separate from the formal live validation matrix.

### Evaluation modes and saved reports

Set the source path to an actual capsule; replace `<run-id>` below:

```sh
tf_capsule="$HOME/.local/state/ntip/traffic-filtering/runs/<run-id>/capsule.json"
python3 lab/scripts/traffic_filtering_diagnosis.py "$tf_capsule"
```

Default `live` mode uses the current clock and requires evidence no older than
120 seconds, with matching current local OVS identity and installed-helper
verification. Run it as the lab operator. It does not generate HTTP requests or
change network configuration. The recorded matrix now includes 10 live runs
and 2 explicitly labelled evidence-gate exercises; see the results linked below.

For a deliberate review at the recorded end of collection:

```sh
python3 lab/scripts/traffic_filtering_diagnosis.py "$tf_capsule" --at-collection-end
```

This prints `MODE: historical`; it neither changes source timestamps nor claims
that the archived evidence is current. `--evaluation-time` accepts a declared
ISO timestamp for controlled evidence-age exercises and labels them `controlled`.
A supplied clock cannot be labelled `live`.

Each invocation writes a new private report under
`~/.local/state/ntip/traffic-filtering/diagnoses/`, recording the source hash,
code hashes, evaluation mode/time, gate outcome, decision and evidence references.
Reports do not overwrite earlier decisions. Exit status is 0 for a completed
decision (including `unclassified`), 2 for insufficient evidence, and 1 if the
report cannot be saved. Diagnosis does not repair faults; injection and scoped
recovery are separate operator actions.

## Scoped fault tooling and recorded validation

The completed S05 matrix is documented in
[docs/TRAFFIC_FILTERING_VALIDATION.md](docs/TRAFFIC_FILTERING_VALIDATION.md),
with 12 run-level rows in
[docs/TRAFFIC_FILTERING_TEST_MATRIX.csv](docs/TRAFFIC_FILTERING_TEST_MATRIX.csv).
It contains 10 live runs and 2 derived evidence exercises; the original 20-run
matrix and ID registry remain unchanged. The runner plan is T01×1, T02×1,
T03×3, T04×1, T05×3, T06×1, T07×1 and T08×1.

`traffic_filtering_faults.py` records scoped flow transactions and exact-cookie
recovery. `traffic_filtering_service_fault.py` controls only a verified owned
HTTP service. `traffic_filtering_validation.py` coordinates one case/repeat at
a time, records its diagnosis and recovery, and prints a manifest-specific
recovery command when a fault is registered. It checks committed source pins,
policy, installed helpers and live baseline before starting. These tools are
operator-run lab actions, not automatic production remediation.

For a deliberate reproduction on a prepared isolated lab, a single baseline case
has this form (the recorded matrix is already complete):

```bash
sudo -v && python3 lab/scripts/traffic_filtering_validation.py --case T01 --isolated
```

Use only the recovery command and manifest printed for the interrupted operation.
Flow and owned-service recovery have different tools. Do not remove all flows,
replace the full table, restart OVS, or rerun baseline installation as a recovery
shortcut. A baseline reinstall is unnecessary while the verified baseline exists.

The flow-tool safety exercise tested real partial-application rollback on a
temporary bridge without data ports, with SW2 continuity checks. It did not
deliberately trigger partial failure on live SW2. All 8 faulted formal runs
verified recovery, and all 12 verified the baseline. The service exercise
verified restoration of 8080 while preserving 8081 and the SW2 rules.

The six extension code suites contain 156 cases; the original regression suite
contains 30. Both groups passed and remain separate from the 32 scored project
validation runs. Representative post-extension checks of S01–S04, including
failed wrappers and the linked S02 recovery review, are recorded in the validation
document and [nonregression CSV](docs/TRAFFIC_FILTERING_NONREGRESSION.csv).

## Technical references

- [Open vSwitch ovs-ofctl manual](https://www.openvswitch.org/support/dist-docs/ovs-ofctl.8.html)
- [Linux process start-time fields](https://man7.org/linux/man-pages/man5/proc_pid_stat.5.html)
- [Linux process file descriptors and socket inodes](https://man7.org/linux/man-pages/man5/proc_pid_fd.5.html)
