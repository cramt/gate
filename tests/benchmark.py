"""Fixed-work HTTP/2 benchmark. Runs inside a disposable NixOS guest."""

import json
import statistics
import subprocess
import time
from pathlib import Path

CGROUP = Path("/sys/fs/cgroup/system.slice/gate.service")
PID = (CGROUP / "cgroup.procs").read_text().strip()
STATUS = Path("/proc") / PID / "status"
ROUNDS = 3


def cpu_us():
    fields = dict(
        line.split() for line in (CGROUP / "cpu.stat").read_text().splitlines()
    )
    return int(fields["usage_usec"])


def rss_mib():
    for line in STATUS.read_text().splitlines():
        if line.startswith("VmRSS:"):
            return round(int(line.split()[1]) / 1024, 2)
    raise RuntimeError("Gate RSS unavailable")


def batch(url, count, status, size):
    log = Path("/tmp/h2load.tsv")
    log.unlink(missing_ok=True)
    command = [
        "h2load",
        "--alpn-list=h2",
        f"--log-file={log}",
        "-c",
        "8",
        "-m",
        "4",
        "-t",
        "2",
        "-n",
        str(count),
        url,
    ]
    before = cpu_us()
    start = time.monotonic()
    output = subprocess.check_output(command, text=True, timeout=45)
    elapsed = time.monotonic() - start
    cpu = cpu_us() - before
    # h2load can exit successfully with failed streams or unexpected statuses.
    assert "Application protocol: h2" in output, output
    assert f"{count} succeeded, 0 failed, 0 errored, 0 timeout" in output, output
    assert f"({count * size}) data" in output, output
    durations = []
    for row in log.read_text().splitlines():
        _, code, duration = row.split()[:3]
        assert int(code) == status, (url, code)
        durations.append(int(duration))
    assert len(durations) == count, output
    durations.sort()
    return {
        "req_s": round(count / elapsed),
        "p50_ms": statistics.median(durations) / 1000,
        "p95_ms": durations[count * 95 // 100 - 1] / 1000,
        "p99_ms": durations[count * 99 // 100 - 1] / 1000,
        "gate_cpu_us_per_req": round(cpu / count, 2),
        "gate_cpu_cores": round(cpu / (elapsed * 1e6), 2),
        "rss_after_mib": rss_mib(),
    }


report = {
    "clock": Path("/sys/devices/system/clocksource/clocksource0/current_clocksource")
    .read_text()
    .strip(),
    "rss_idle_mib": rss_mib(),
}
for name, url, count, code, size in [
    ("local", "https://alternate.test:9446/", 40000, 204, 0),
    ("proxy", "https://app.test:9443/strip/bulk", 2000, 200, 131072),
]:
    batch(url, count // 10, code, size)
    runs = [batch(url, count, code, size) for _ in range(ROUNDS)]
    report[name] = {
        "requests_per_round": count,
        "median": {key: statistics.median(r[key] for r in runs) for key in runs[0]},
        "rounds": runs,
    }

time.sleep(2)
report["rss_after_idle_mib"] = rss_mib()
report["gate_cgroup_peak_mib"] = round(
    int((CGROUP / "memory.peak").read_text()) / 2**20, 2
)
assert (CGROUP / "cgroup.procs").read_text().strip() == PID, "Gate restarted"
print(json.dumps(report, indent=2))
