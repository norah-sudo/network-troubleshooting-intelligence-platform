#!/usr/bin/env python3
"""Check or prepare the two owned HTTP services. Checks send local HTTP requests."""
import argparse
import fcntl
import json
import os
from pathlib import Path
import subprocess
import sys
import time

from prepare_traffic_filtering_tools import DOCKER, HOSTS, ensure_tools

HR2 = HOSTS[1]
PORTS = (8080, 8081)
DATA_IP = "192.168.10.12"
IP_HEX = bytes(map(int, DATA_IP.split(".")))[::-1].hex().upper()
LAB = Path(__file__).resolve().parents[1]
RUNTIME = "/run/ntip-http"
WEBROOT = "/srv/ntip-http"
LOCK_FILE = Path.home() / ".local" / "state" / "ntip" / "http-setup.lock"


def execute(*args, user="65534:65534", input=None, check=True):
    cmd = DOCKER + ["exec"] + (["-i"] if input is not None else [])
    result = subprocess.run(cmd + ["--user", user, HR2] + list(args),
                            input=input, capture_output=True, text=True, timeout=7)
    if check and result.returncode:
        raise RuntimeError(result.stderr.strip() or "Container operation failed")
    return result


def optional_file(path):
    script = ('[ ! -L "$1" ] || exit 65; '
              'if [ -e "$1" ]; then [ -f "$1" ] || exit 65; '
              '/bin/cat "$1"; else exit 44; fi')
    result = execute("/bin/sh", "-c", script, "ntip-read", path, check=False)
    if result.returncode == 44:
        return None
    if result.returncode:
        raise RuntimeError(f"Cannot safely read {path}: {result.stderr.strip()}")
    return result.stdout


def container_identity():
    result = subprocess.run(DOCKER + ["inspect", HR2], capture_output=True,
                            text=True, check=True, timeout=7)
    node = json.loads(result.stdout)[0]
    if not node["State"]["Running"]:
        raise RuntimeError("HR2 is not running")
    return {"container_id": node["Id"],
            "container_started_at": node["State"]["StartedAt"]}


def listeners(port):
    result = []
    for path in ("/proc/net/tcp", "/proc/net/tcp6"):
        table = optional_file(path)
        if table is None:
            if path.endswith("tcp6"):
                continue
            raise RuntimeError("IPv4 listener evidence is unavailable")
        for row in table.splitlines()[1:]:
            fields = row.split()
            if not fields:
                continue
            if len(fields) < 4:
                raise RuntimeError("Malformed TCP listener evidence")
            if fields[3] != "0A":
                continue
            if len(fields) < 10:
                raise RuntimeError("Incomplete listening socket evidence")
            address, number = fields[1].split(":")
            if int(number, 16) == port:
                result.append((path, address, int(fields[7]), fields[9]))
    return result


def process_stat(raw, pid):
    if raw is None:
        return None
    if int(raw.split("(", 1)[0].strip()) != pid:
        raise RuntimeError("Process ID changed during inspection")
    fields = raw.rsplit(")", 1)[1].split()
    return fields[0], int(fields[19])


def service_identity(port, container):
    raw_pid = optional_file(f"{RUNTIME}/{port}.pid")
    if raw_pid is None:
        if listeners(port):
            raise RuntimeError(f"Port {port} is occupied without an owned PID file")
        return None
    value = raw_pid.strip()
    if not value.isascii() or not value.isdecimal() or not 1 < int(value) < 2**31:
        raise RuntimeError(f"Invalid PID file for port {port}")
    pid = int(value)
    first = process_stat(optional_file(f"/proc/{pid}/stat"), pid)
    if first is None or first[0] in ("Z", "X"):
        if listeners(port):
            raise RuntimeError(f"Port {port} is occupied while its PID record is stale")
        return None
    status = optional_file(f"/proc/{pid}/status")
    cmdline = optional_file(f"/proc/{pid}/cmdline")
    if status is None or cmdline is None:
        raise RuntimeError("Service process disappeared during inspection")
    ids = {row.split(":", 1)[0]: list(map(int, row.split()[1:]))
           for row in status.splitlines() if row.startswith(("Uid:", "Gid:"))}
    if ids != {"Uid": [65534] * 4, "Gid": [65534] * 4}:
        raise RuntimeError(f"Port {port}: PID belongs to another user/group")
    argv = cmdline.rstrip("\0").split("\0")
    expected = ["/bin/busybox-extras", "httpd", "-f", "-c", "/dev/null",
                "-p", f"{DATA_IP}:{port}", "-h", f"{WEBROOT}/{port}"]
    if argv != expected:
        raise RuntimeError(f"Port {port}: unexpected process arguments: {argv!r}")
    rows = listeners(port)
    if len(rows) != 1 or rows[0][:3] != ("/proc/net/tcp", IP_HEX, 65534):
        raise RuntimeError(f"Port {port}: expected data-IP listener is not unique")
    fds = execute("/bin/sh", "-c",
                  'for f in /proc/"$1"/fd/*; do '
                  '/bin/busybox readlink "$f" 2>/dev/null || :; done',
                  "ntip-fds", str(pid)).stdout.splitlines()
    if f"socket:[{rows[0][3]}]" not in fds:
        raise RuntimeError(f"Port {port}: PID does not own the listening socket")
    last = process_stat(optional_file(f"/proc/{pid}/stat"), pid)
    if last is None or last[0] in ("Z", "X") or first[1] != last[1]:
        raise RuntimeError("Service process changed during inspection")
    if optional_file(f"{RUNTIME}/{port}.pid") != raw_pid:
        raise RuntimeError("PID file changed during inspection")
    return dict(container, port=port, pid=pid, start_ticks=last[1],
                uid=65534, gid=65534, argv=argv)


def check_health(port):
    result = execute("/usr/bin/curl", "-q", "--noproxy", "*", "--retry", "0",
                     "--connect-timeout", "1", "--max-time", "3",
                     "--max-filesize", "256", "--fail", "--silent", "--show-error",
                     "--write-out", "\n%{http_code}",
                     f"http://{DATA_IP}:{port}/health.txt")
    if result.stdout != f"NTIP-HTTP-{port}\n\n200":
        raise RuntimeError(f"Port {port}: unexpected HTTP status or health marker")


def prepare_directories():
    execute("/bin/sh", "-c", f'''
set -eu
mkdir -p {WEBROOT}/8080 {WEBROOT}/8081 {RUNTIME}
chown 0:0 {WEBROOT} {WEBROOT}/8080 {WEBROOT}/8081
chmod 0755 {WEBROOT} {WEBROOT}/8080 {WEBROOT}/8081
chown 65534:65534 {RUNTIME}
chmod 0700 {RUNTIME}
''', user="0:0")


def start_service(port):
    if service_identity(port, container_identity()) is not None:
        raise RuntimeError(f"Port {port}: service appeared before startup")
    stale = optional_file(f"{RUNTIME}/{port}.pid")
    if stale is not None:
        # service_identity already verified that the process is dead and port free.
        execute("/bin/rm", f"{RUNTIME}/{port}.pid")
    script = f'''
set -euC
umask 077
printf '%s\\n' "$$" > {RUNTIME}/{port}.pid
exec /bin/busybox-extras httpd -f -c /dev/null \\
    -p {DATA_IP}:{port} -h {WEBROOT}/{port} \\
    >> {RUNTIME}/{port}.log 2>&1
'''
    subprocess.run(DOCKER + ["exec", "-d", "--user", "65534:65534", HR2,
                            "/bin/sh", "-c", script], check=True, timeout=7)
    for attempt in range(1, 4):
        try:
            check_health(port)
            return
        except RuntimeError:
            if attempt == 3:
                raise
            print(f"Port {port}: startup readiness attempt {attempt}/3 failed",
                  flush=True)
            time.sleep(1)


def _verify_http(prepare=False):
    fixtures = {port: LAB / "fixtures" / "traffic_filtering" / str(port) / "health.txt"
                for port in PORTS}
    for port, path in fixtures.items():
        if path.read_bytes() != f"NTIP-HTTP-{port}\n".encode():
            raise RuntimeError(f"Unexpected source fixture for port {port}")
    ensure_tools(install=prepare)
    container = container_identity()
    execute("/bin/sh", "-c", f'''
set -eu
for d in {WEBROOT} {WEBROOT}/8080 {WEBROOT}/8081 {RUNTIME}; do
    [ ! -L "$d" ] || exit 65
    if [ -e "$d" ]; then [ -d "$d" ] || exit 65; fi
done
''')
    before = {port: service_identity(port, container) for port in PORTS}
    contents = {port: optional_file(f"{WEBROOT}/{port}/health.txt") for port in PORTS}
    if prepare:
        prepare_directories()
        for port in PORTS:
            if contents[port] != f"NTIP-HTTP-{port}\n":
                subprocess.run(DOCKER + ["cp", str(fixtures[port]),
                               f"{HR2}:{WEBROOT}/{port}/health.txt"],
                               check=True, timeout=7)
                execute("/bin/chmod", "0644", f"{WEBROOT}/{port}/health.txt",
                        user="0:0")
    for port in PORTS:
        if not prepare and (before[port] is None or contents[port] != f"NTIP-HTTP-{port}\n"):
            raise RuntimeError(f"Port {port}: service or content needs preparation")
        if prepare and before[port] is None:
            print(f"Starting owned HTTP service on port {port}", flush=True)
            start_service(port)
        check_health(port)
    after = {port: service_identity(port, container) for port in PORTS}
    if container_identity() != container or any(v is None for v in after.values()):
        raise RuntimeError("Container or service changed during verification")
    for port in PORTS:
        if before[port] is not None and after[port] != before[port]:
            raise RuntimeError(f"Port {port}: existing service changed unexpectedly")
    if prepare:
        for port in PORTS:
            path = f"{RUNTIME}/{port}.identity.json"
            execute("/bin/sh", "-c",
                    'set -eu; umask 077; [ ! -L "$1" ] || exit 65; '
                    '[ ! -L "$1.tmp" ] || exit 65; '
                    'if [ -e "$1" ]; then [ -f "$1" ] || exit 65; fi; '
                    'if [ -e "$1.tmp" ]; then [ -f "$1.tmp" ] || exit 65; fi; '
                    'cat > "$1.tmp"; mv -f "$1.tmp" "$1"',
                    "ntip-identity", path, input=json.dumps(after[port]) + "\n")
    for port in PORTS:
        print(f"PASS HR2:{port}: PID {after[port]['pid']} verified; "
              "HTTP 200 and marker matched")
    print("PREPARE complete: service identities recorded" if prepare else
          "CHECK complete: existing HTTP services verified")
    return after


def verify_http(prepare=False):
    if not prepare:
        return _verify_http(prepare=False)
    LOCK_FILE.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(LOCK_FILE, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError("Another HTTP preparation operation is running") from None
        return _verify_http(prepare=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--prepare", action="store_true")
    args = parser.parse_args()
    try:
        verify_http(prepare=args.prepare)
    except (RuntimeError, OSError, ValueError, KeyError, IndexError,
            subprocess.SubprocessError) as error:
        print(f"STOP: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
