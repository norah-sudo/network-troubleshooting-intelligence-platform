# eBGP practice lab

A standalone two-router FRRouting lab within the Network Troubleshooting
Intelligence Platform repository. It demonstrates basic eBGP operation
and distinguishes a stopped session from a missing advertised prefix.

## Topology

| Router | AS | eth1 | Advertised loopback |
| --- | --- | --- | --- |
| R1 | 65001 | 10.0.56.1/30 | 172.20.1.1/32 |
| R2 | 65002 | 10.0.56.2/30 | 172.20.2.2/32 |

The routers connect directly through eth1. Each peer has explicit inbound
and outbound prefix lists permitting only the expected loopback prefix.
Other prefixes are implicitly denied by these lists.

The lab uses the existing image:
quay.io/frrouting/frr:containerlab-10.7.1

## Run

Prerequisites: Docker, Containerlab with FRR kind support, and the image above.

From the repository root, deploy a fresh instance:

```bash
sudo containerlab deploy -t lab/bgp/bgp.clab.yml
```

The topology enables bgpd and assigns link and loopback addresses.
Source FRR configurations contain the healthy BGP configuration.

Inspect the peers and routes:

```bash
docker exec clab-ntip-bgp-r1 vtysh -c "show bgp ipv4 unicast summary"
docker exec clab-ntip-bgp-r2 vtysh -c "show bgp ipv4 unicast summary"
docker exec clab-ntip-bgp-r1 vtysh -c "show bgp ipv4 unicast"
docker exec clab-ntip-bgp-r2 vtysh -c "show bgp ipv4 unicast"
docker exec clab-ntip-bgp-r1 vtysh -c "show ip route bgp"
docker exec clab-ntip-bgp-r2 vtysh -c "show ip route bgp"
```

Check loopback connectivity using explicit source addresses:

```bash
docker exec clab-ntip-bgp-r1 ping -c 3 -I 172.20.1.1 172.20.2.2
docker exec clab-ntip-bgp-r2 ping -c 3 -I 172.20.2.2 172.20.1.1
```

Containerlab may reuse generated configuration for an existing instance.
The initial session applied the source configurations through vtysh.
A subsequent destroy with --cleanup and fresh deployment verified the
completed source configurations without manual BGP reconfiguration.
Both peers exchanged one prefix, installed the remote route, and passed
three loopback pings in each direction. See 06-fresh-deploy.txt.

## Recorded validation

Evidence directory: [20261215T234145Z](evidence/20261215T234145Z/).

| Check | Recorded result | Evidence |
| --- | --- | --- |
| Baseline | Established peering; one prefix exchanged per peer; initial loopback pings passed in both directions | 01-baseline.txt records BGP tables |
| Session shutdown | R1 Idle(Admin); remote BGP route absent; direct-link ping passed; remote loopback unreachable | 02-session-down.txt |
| Session recovery | One prefix exchanged per peer; BGP routes restored; both loopback pings passed | 03-session-recovery.txt |
| Prefix withdrawal | Session remained established; R1 received zero prefixes; R2 loopback remained configured; direct-link ping passed; remote loopback unreachable | 04-prefix-withdrawn.txt |
| Prefix recovery | Routes restored; received AS_PATH 65002 on R1 and 65001 on R2; both loopback pings passed | 05-prefix-recovery.txt |
| Fresh deployment | Healthy peering, installed routes and both loopback pings passed without manual BGP configuration | 06-fresh-deploy.txt |

The initial connectivity checks were reviewed in the interactive session.
The baseline file is a BGP-table capture, not a complete connectivity log.
Evidence timestamps are UTC; the session occurred on 16 December 2026
in Riyadh (UTC+3).

## Reproduce the controlled faults

Run only within this isolated lab. Restore each change before the next test.

Session shutdown on R1:

```bash
docker exec clab-ntip-bgp-r1 vtysh \
  -c "configure terminal" \
  -c "router bgp 65001" \
  -c "neighbor 10.0.56.2 shutdown"
```

Restore with `no neighbor 10.0.56.2 shutdown` in the same context.

Withdraw R2's loopback advertisement:

```bash
docker exec clab-ntip-bgp-r2 vtysh \
  -c "configure terminal" \
  -c "router bgp 65002" \
  -c "address-family ipv4 unicast" \
  -c "no network 172.20.2.2/32"
```

Restore with `network 172.20.2.2/32` in the same address-family context.
Allow convergence and verify routes and connectivity after restoration.
These fault commands change running state; do not save a fault state.

## Scope and limits

- Two controlled fault cases, each followed by verified recovery.
- Independent of the platform's 32 validation runs and Zabbix drills.
- No BGP collector, automated diagnosis or Zabbix monitoring was added.
- No redundant paths, iBGP, transit routing or best-path competition tested.
- Observed recovery does not establish measured convergence latency.
- Management addresses are dynamic and separate from the tested link.
- Generated Containerlab runtime files and keys are excluded from Git.

## Remove this lab

```bash
sudo containerlab destroy -t lab/bgp/bgp.clab.yml
```

This removes the BGP runtime; source configurations and evidence remain.
