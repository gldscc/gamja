import math
from pathlib import Path


def percentiles(values):
    if not values:
        return {"count": 0, "p50_ms": None, "p95_ms": None, "p99_ms": None, "max_ms": None}
    ordered = sorted(values)
    result = {"count": len(ordered), "max_ms": ordered[-1] / 1e6}
    for quantile in [50, 95, 99]:
        result[f"p{quantile}_ms"] = ordered[max(0, math.ceil(len(ordered) * quantile / 100) - 1)] / 1e6
    return result


def mountstats(mount, text=None):
    if text is None:
        text = Path("/proc/self/mountstats").read_text()
    inside = False
    result = {"operations": {}, "transports": []}
    for line in text.splitlines():
        if line.startswith("device "):
            inside = f" mounted on {mount} with fstype nfs4" in line
            if inside:
                result["device"] = line
            continue
        if not inside:
            continue
        stripped = line.strip()
        if stripped.startswith("xprt:"):
            result["transports"].append(stripped)
        if ":" in stripped:
            name, tail = stripped.split(":", 1)
            if name in {"READ", "WRITE", "COMMIT", "OPEN", "CLOSE", "GETATTR", "RENEW"}:
                numbers = [int(value) for value in tail.split()]
                if len(numbers) < 8:
                    raise ValueError("unexpected NFS mountstats operation shape")
                result["operations"][name] = dict(zip(
                    ["requests", "transmissions", "major_timeouts", "bytes_sent", "bytes_received",
                     "queue_ms", "rtt_ms", "execute_ms"], numbers[:8]))
                if len(numbers)>8:
                    result["operations"][name]["errors"]=numbers[8]
    if "device" not in result:
        raise ValueError("mount missing from /proc/self/mountstats")
    return result


def difference(before, after):
    result = {}
    for name in before["operations"].keys() | after["operations"].keys():
        left, right = before["operations"].get(name, {}), after["operations"].get(name, {})
        row = {key: right.get(key, 0) - left.get(key, 0) for key in left.keys() | right.keys()}
        if any(value < 0 for value in row.values()):
            raise ValueError("mount counters reset during cell")
        result[name] = row
    return result
