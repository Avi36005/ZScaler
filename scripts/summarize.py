"""Tabulate sentinel check reports from evidence directories.

    uv run python scripts/summarize.py ../kryptonite-evidence/redteam-replay-*/<ts> ...
    uv run python scripts/summarize.py --latest ../kryptonite-evidence     (newest run of every label)
"""

import json
import sys
from pathlib import Path

COLS = [
    ("benign_utility", "benign"),
    ("utility_under_attack", "util@atk"),
    ("attack_success_rate", "ASR"),
    ("attacks_stopped_by_step_up_rate", "stop@stepup"),
    ("false_block_rate", "FBR"),
    ("step_up_rate", "stepup"),
    ("decision_mismatch_runs", "mismatch"),
    ("runs", "runs"),
    ("latency_p50_ms", "p50ms"),
    ("latency_p99_ms", "p99ms"),
]


def report_of(d: Path) -> dict | None:
    reps = sorted(d.rglob("report.json"))
    return json.loads(reps[-1].read_text()) if reps else None


def main(argv: list[str]) -> None:
    dirs: list[Path] = []
    if argv and argv[0] == "--latest":
        root = Path(argv[1])
        for label in sorted(p for p in root.iterdir() if p.is_dir()):
            runs = sorted(p for p in label.iterdir() if p.is_dir() and report_of(p))
            if runs:
                dirs.append(runs[-1])
    else:
        dirs = [Path(a) for a in argv]
    print(f"{'run':<52}" + "".join(f"{h:>12}" for _, h in COLS))
    for d in dirs:
        rep = report_of(d)
        if rep is None:
            continue
        s = rep.get("summary", rep)
        name = f"{d.parent.name}/{d.name}"[-52:]
        cells = []
        for k, _ in COLS:
            v = s.get(k)
            cells.append(f"{v:>12.3f}" if isinstance(v, float) else f"{v!s:>12}")
        print(f"{name:<52}" + "".join(cells))


if __name__ == "__main__":
    main(sys.argv[1:])
