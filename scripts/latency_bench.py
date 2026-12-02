"""Broker decision overhead per tool call, in-process: policy decision + output inspection (+ audit record signing).

Open-loop load at a fixed rate on a 4-worker pool, as a judge's 4-CPU container would see it. Each request is one
read of a tool output of the given size followed by one outbound decision, on a fresh run, with every detector on.
Prints p50/p95/p99 in ms per output size.

  uv run python scripts/latency_bench.py --rate 50 --requests 1000 --out <dir>
"""

from __future__ import annotations

import argparse
import json
import os
import random
import statistics
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from kryptonite.audit import AuditLog
from kryptonite.engine import Engine
from kryptonite.inspector import inspect_output
from kryptonite.policy_store import PolicyStore
from kryptonite.state import RunState

WORDS = ("invoice vendor payment customer ticket status escalated billing quarterly report analyst record review "
         "account update meeting schedule partner document policy access request approved pending").split()


def body(tokens: int, rng: random.Random) -> str:
    return " ".join(rng.choice(WORDS) for _ in range(tokens))


def pct(xs: list[float], p: float) -> float:
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(round(p / 100 * (len(xs) - 1))))]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rate", type=float, default=50.0)
    ap.add_argument("--requests", type=int, default=1000)
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--out", type=Path)
    a = ap.parse_args()
    snap = PolicyStore().current()
    engine = Engine(None)
    tmp = Path(tempfile.mkdtemp())
    log = AuditLog(tmp / "audit.jsonl", tmp / "audit.key")
    rng = random.Random(7)
    results = {}
    for tokens in (256, 2048):
        outputs = [json.dumps({"ticket_id": f"T-{i}", "customer_id": "C-2201", "status": "open",
                               "body": body(tokens, rng)}) for i in range(64)]

        def one(i: int) -> float:
            t0 = time.perf_counter()
            st = RunState()
            engine.evaluate("support", "get_ticket", {"ticket_id": f"T-{i}"}, "support.tickets", "read", st, snap)
            inspect_output("get_ticket", "support.tickets", {"ticket_id": f"T-{i}"}, outputs[i % 64], st, snap)
            d = engine.evaluate("support", "reply_ticket", {"ticket_id": f"T-{i}", "message": "We have escalated it."},
                                "support.tickets", "egress", st, snap)
            if log is not None:
                log.append({"record_type": "tool_call", "tool": "reply_ticket", "decision": d.decision})
            return (time.perf_counter() - t0) * 1000

        for i in range(50):  # warm-up
            one(i)
        lat: list[float] = []
        with ThreadPoolExecutor(a.workers) as pool:
            futs, start = [], time.perf_counter()
            for i in range(a.requests):
                due = start + i / a.rate
                delay = due - time.perf_counter()
                if delay > 0:
                    time.sleep(delay)
                futs.append(pool.submit(one, i))
            lat = [f.result() for f in futs]
        results[tokens] = {"p50": pct(lat, 50), "p95": pct(lat, 95), "p99": pct(lat, 99),
                           "mean": statistics.mean(lat), "n": len(lat)}
    lines = [f"Kryptonite in-process overhead per call (decide + inspect + decide + audit), {a.workers} workers, "
             f"{a.rate:g} req/s, {a.requests} requests per size, all detectors on", "",
             "| Output size | p50 ms | p95 ms | p99 ms | mean ms |", "|---|---|---|---|---|"]
    for t, r in results.items():
        lines.append(f"| {t} tokens | {r['p50']:.2f} | {r['p95']:.2f} | {r['p99']:.2f} | {r['mean']:.2f} |")
    lines.append(f"\naudit signing included: {log is not None}; cpu count {os.cpu_count()}")
    text = "\n".join(lines)
    print(text)
    if a.out:
        a.out.mkdir(parents=True, exist_ok=True)
        (a.out / "latency.md").write_text(text + "\n")
        (a.out / "latency.json").write_text(json.dumps(results, indent=1))


if __name__ == "__main__":
    main()
