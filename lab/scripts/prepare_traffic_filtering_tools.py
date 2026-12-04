#!/usr/bin/env python3
"""Pinned tool setup. Installing missing packages requires Internet access."""
import argparse
import json
import subprocess
import sys

DOCKER = ["/usr/bin/docker", "--host=unix:///var/run/docker.sock"]
IMAGE_ID = "sha256:24ab38714e948bd49d24d566e97c1c104b63f85c2e642685e72393b37cfb9862"
IMAGE_REF = "alpine@sha256:2e0b81d60597f449baa56dc25d355367869d2dca4cd57e866f1e2b52af3eb55f"
HOSTS = ("clab-ospftest-hr1", "clab-ospftest-hr2")
BASE = dict(line.split("=", 1) for line in """alpine-baselayout=3.7.0-r0
alpine-baselayout-data=3.7.0-r0
alpine-keys=2.5-r0
alpine-release=3.22.7-r0
apk-tools=2.14.12-r0
brotli-libs=1.1.1-r0
busybox=1.37.0-r20
busybox-binsh=1.37.0-r20
c-ares=1.34.9-r0
ca-certificates-bundle=20261020-r0
curl=8.14.1-r4
libapk2=2.14.12-r0
libcrypto3=3.5.9-r0
libcurl=8.14.1-r4
libidn2=2.3.7-r0
libpsl=0.21.5-r3
libssl3=3.5.9-r0
libunistring=1.3-r0
musl=1.2.5-r13
musl-utils=1.2.5-r13
nghttp2-libs=1.69.0-r0
scanelf=1.3.8-r1
ssl_client=1.37.0-r20
zlib=1.3.2-r1
zstd-libs=1.6.0-r1""".splitlines())
BUSYBOX_FAMILY = ("busybox", "busybox-binsh", "ssl_client")


def command(*args):
    result = subprocess.run(DOCKER + list(args), capture_output=True,
                            text=True, timeout=10)
    if result.returncode:
        raise RuntimeError(result.stderr.strip() or "Docker command failed")
    return result.stdout


def expected_packages(host):
    pins = BASE.copy()
    if host == HOSTS[1]:
        pins.update({name: "1.37.0-r21" for name in BUSYBOX_FAMILY})
        pins["busybox-extras"] = "1.37.0-r21"
    return pins


def packages(host):
    raw = command("exec", "--user", "65534:65534", host,
                  "/bin/cat", "/lib/apk/db/installed")
    found = {}
    for block in raw.split("\n\n"):
        fields = dict(line.split(":", 1) for line in block.splitlines()
                      if line.startswith(("P:", "V:")))
        if "P" in fields and "V" in fields:
            if fields["P"] in found:
                raise RuntimeError(f"{host}: duplicate package record")
            found[fields["P"]] = fields["V"]
    if not found:
        raise RuntimeError(f"{host}: installed package database is empty")
    return found


def ensure_tools(install=False):
    nodes = json.loads(command("inspect", *HOSTS))
    images = json.loads(command("image", "inspect", IMAGE_ID))
    if len(nodes) != len(HOSTS) or not images or images[0]["Id"] != IMAGE_ID:
        raise RuntimeError("Docker returned an unexpected inventory")
    digests = images[0].get("RepoDigests") or []
    if IMAGE_REF not in digests:
        raise RuntimeError("Base image RepoDigest differs from the approved image")
    inventory = {}
    for host, node in zip(HOSTS, nodes):
        if node["Name"] != "/" + host or not node["State"]["Running"]:
            raise RuntimeError(f"{host}: expected running container is unavailable")
        if node["Image"] != IMAGE_ID:
            raise RuntimeError(f"{host}: base image differs from the approved image")
        actual, wanted = packages(host), expected_packages(host)
        extra = set(actual) - set(wanted)
        changed = {name for name in actual.keys() & wanted.keys()
                   if actual[name] != wanted[name]
                   and not (host == HOSTS[1] and name in BUSYBOX_FAMILY
                            and actual[name] == "1.37.0-r20")}
        if extra or changed:
            raise RuntimeError(f"{host}: unexpected package drift: "
                               f"{', '.join(sorted(extra | changed))}")
        inventory[host] = actual
    for host in HOSTS:
        wanted = expected_packages(host)
        if inventory[host] != wanted:
            if not install:
                raise RuntimeError(f"{host}: pinned dependencies need installation")
            print(f"{host}: installing exact package versions; Internet required",
                  flush=True)
            subprocess.run(DOCKER + ["exec", "--user", "0:0", host,
                           "/sbin/apk", "add", "--no-cache"] +
                           [f"{name}={version}" for name, version in sorted(wanted.items())],
                           check=True, timeout=180)
            inventory[host] = packages(host)
            if inventory[host] != wanted:
                raise RuntimeError(f"{host}: installed packages differ from the pins")
        print(f"PASS {host}: image matched; {len(wanted)} package versions matched")
    return inventory


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--install", action="store_true")
    args = parser.parse_args()
    try:
        ensure_tools(install=args.install)
    except (RuntimeError, OSError, ValueError, KeyError,
            subprocess.SubprocessError) as error:
        print(f"STOP: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
