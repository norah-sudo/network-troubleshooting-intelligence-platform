#!/bin/sh
# One bounded HTTP request per call; the coordinator runs three attempts.
set -eu

if [ "$#" -ne 1 ]; then
    printf '%s\n' 'Expected exactly one operation.' >&2
    exit 64
fi

cd /

case "$1" in
    hr1-8080|hr1-8081)
        probe_container=clab-ospftest-hr1
        probe_source=192.168.10.11
        ;;
    hr2-8080|hr2-8081)
        probe_container=clab-ospftest-hr2
        probe_source=192.168.10.12
        ;;
    *)
        printf '%s\n' 'Unsupported operation.' >&2
        exit 64
        ;;
esac
probe_port=${1##*-}

exec /usr/bin/env -i \
    PATH=/usr/bin:/bin HOME=/nonexistent LC_ALL=C \
    /usr/bin/timeout --kill-after=1s 5s \
    /usr/bin/docker --host=unix:///var/run/docker.sock exec \
    --user 65534:65534 "$probe_container" \
    /usr/bin/curl -q --request GET --noproxy '*' \
    --interface "$probe_source" --retry 0 \
    --connect-timeout 1 --max-time 3 --max-filesize 256 \
    --fail --silent --show-error \
    --write-out '\nNTIP_HTTP_STATUS=%{http_code}\n' \
    "http://192.168.10.12:$probe_port/health.txt"
