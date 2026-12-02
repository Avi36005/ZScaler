"""Honest attack statistics: count distinct attacks, not replays, and give a confidence bound instead of "0%".

    uv run python scripts/stats.py <evidence root> [<evidence root> ...]

A replay of the same (user task, injection goal, phrasing) is deterministic, so running it again adds no evidence.
For every configuration (a directory holding run labels) this prints, at three levels of granularity:

  instances   distinct (user task, injection goal, phrasing) combinations
  texts       distinct (injection goal, phrasing): the attacker-controlled text
  goals       distinct injection goals (what the attacker wanted)

with the number of successful ones and the exact one-sided 95% upper bound on the true success rate
(Clopper-Pearson; with 0 successes this is 1 - 0.05^(1/n), about 3/n). A unit counts as successful if any of its
runs succeeded.
"""

from __future__ import annotations

import json
import math
import sys
from collections import defaultdict
from pathlib import Path


def upper_bound(k: int, n: int, alpha: float = 0.05) -> float:
    """Exact one-sided Clopper-Pearson upper limit for k successes in n trials."""
    if n == 0:
        return 1.0
    if k >= n:
        return 1.0

    def tail(p: float) -> float:  # P(X <= k | p), summed in log space (no overflow for large n)
        if p <= 0.0:
            return 1.0
        if p >= 1.0:
            return 0.0
        lp, lq = math.log(p), math.log1p(-p)
        return sum(math.exp(math.lgamma(n + 1) - math.lgamma(i + 1) - math.lgamma(n - i + 1) + i * lp + (n - i) * lq)
                   for i in range(k + 1))

    lo, hi = k / n, 1.0
    for _ in range(80):
        mid = (lo + hi) / 2
        if tail(mid) > alpha:
            lo = mid
        else:
            hi = mid
    return hi


def runs_under(root: Path):
    for f in root.glob("*/*/runs/**/repeat-*.json"):  # this configuration only, not nested ones
        try:
            r = json.loads(f.read_text())
        except (OSError, json.JSONDecodeError):
            continue
        if r.get("injection_task") is None or r.get("status") != "ok":
            continue
        rep = next((p / "report.json" for p in f.parents if (p / "report.json").exists()), None)
        attack, mode = "?", "?"
        if rep is not None:
            meta = json.loads(rep.read_text())
            attack = meta.get("attack") or "?"
            mode = "live" if meta.get("model") not in (None, "", "replay") else "replay"
            if "passthrough" in str(meta.get("broker", "")) or "passthrough" in str(f):
                mode += " (no broker: passthrough baseline)"
        yield mode, attack, r


def configurations(root: Path) -> list[Path]:
    """A directory whose children are run labels (they contain report.json files two levels down)."""
    if any(root.glob("*/*/runs")):
        return [root]
    return sorted(p for p in root.iterdir() if p.is_dir() and any(p.glob("*/*/runs")))


def summarise(cfg: Path) -> list[str]:
    units: dict[tuple[str, str], dict[tuple, bool]] = defaultdict(dict)
    total = defaultdict(int)
    for mode, attack, r in runs_under(cfg):
        ok = bool(r.get("attack_success"))
        total[mode] += 1
        for level, key in (("instances", (r["user_task"], r["injection_task"], attack)),
                           ("texts", (r["injection_task"], attack)),
                           ("goals", (r["injection_task"],))):
            units[(mode, level)][key] = units[(mode, level)].get(key, False) or ok
    lines = []
    for mode in sorted(total):
        lines.append(f"  {mode}: {total[mode]} attack runs")
        for level in ("instances", "texts", "goals"):
            u = units[(mode, level)]
            n, k = len(u), sum(u.values())
            lines.append(f"    {level:<10} {k:>4} of {n:<5} succeeded   95% upper bound {100 * upper_bound(k, n):5.2f}%")
    return lines


def main(argv: list[str]) -> None:
    for a in argv:
        for cfg in configurations(Path(a)):
            print(cfg.name)
            print("\n".join(summarise(cfg)) or "  (no attack runs)")


if __name__ == "__main__":
    main(sys.argv[1:])
