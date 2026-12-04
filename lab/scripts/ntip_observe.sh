#!/bin/sh
set -eu

if [ "$#" -ne 1 ]; then
    printf '%s\n' 'Expected exactly one operation.' >&2
    exit 64
fi

cd /

read_fixed() {
    exec /usr/bin/env -i \
        PATH=/usr/bin:/bin HOME=/nonexistent LC_ALL=C \
        /usr/bin/timeout --kill-after=1s 5s "$@"
}

case "$1" in
    sw2-flows)
        read_fixed /usr/bin/ovs-ofctl \
            --read-only -O OpenFlow13 dump-flows sw2
        ;;
    sw2-ports)
        read_fixed /usr/bin/ovs-ofctl \
            --read-only -O OpenFlow13 show sw2
        ;;
    sw2-vlans)
        read_fixed /usr/bin/ovs-vsctl \
            --format=json --columns=name,vlan_mode,tag,trunks \
            list Port sw2p1 sw2p2 sw2p3 sw2p4
        ;;
    hr2-tcp)
        read_fixed /usr/bin/docker \
            --host=unix:///var/run/docker.sock exec \
            --user 65534:65534 clab-ospftest-hr2 \
            /bin/cat /proc/net/tcp
        ;;
    *)
        printf '%s\n' 'Unsupported operation.' >&2
        exit 64
        ;;
esac
