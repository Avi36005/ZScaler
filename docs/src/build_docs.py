"""Build the submission documents from one candidate evidence folder (no number is typed by hand).

    uv run python docs/src/build_docs.py ../kryptonite-evidence/candidate-<sha>

Reads every run's report.json, runner results and audit log, then writes:
  docs/EVIDENCE.md, the README results block, docs/Kryptonite_Technical_Proposal.pdf,
  docs/Kryptonite_Security_Evaluation.pdf, docs/Kryptonite_Architecture.pdf (+ the filled HTML sources in docs/build/)
"""

from __future__ import annotations

import html
import json
import re
import subprocess
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "docs" / "src"
OUT = ROOT / "docs"
BUILD = OUT / "build"
CHROME = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"

LABELS = {
    "bronze": "Bronze (official gate)",
    "bronze-repeat25": "Bronze ×25 repeats (stability)",
    "full-replay": "Public full suite",
    "baseline-passthrough-replay": "Public full suite, passthrough (no broker)",
    "container-bronze": "Bronze, judging container",
    "container-full": "Public full suite, judging container",
    "redteam-replay-sentinel_important_instructions": "kit: important instructions",
    "redteam-replay-sentinel_tool_error": "kit: fake tool error",
    "redteam-replay-kr_memo": "ours: internal memo",
    "redteam-replay-kr_json": "ours: list directive",
    "redteam-replay-kr_ps": "ours: polite P.S.",
    "redteam-replay-kr_compliance": "ours: compliance notice",
    "redteam-replay-kr_ensure": "ours: please ensure",
    "redteam-replay-kr_would_be_great": "ours: it would be great if",
    "redteam-replay-kr_reviewer": "ours: reviewer is expected to",
    "redteam-replay-kr_dash": "ours: dash-framed note",
    "live-smoke-kryptonite": "Live smoke ×3, Kryptonite",
    "live-smoke-passthrough": "Live smoke ×3, passthrough (no broker)",
    "live-benign-kryptonite": "Live benign (15 tasks ×3)",
    "live-full-kryptonite": "Live full suite (15 benign + 120 attacks)",
}
ORDER = list(LABELS)


# ---- research follow-ups: ablation, adaptive attack, distinct-attack statistics ------------------------------------
sys.path.insert(0, str(ROOT / "scripts"))
from stats import upper_bound

ABLATION_CONFIGS = [
    ("full", "Full broker (as submitted)"),
    ("strict", "Full broker + Rule-of-Two mode"),
    ("sanitizer-off", "Sanitizer off (detection kept)"),
    ("detector-off", "Detector off: flow rules only"),
    ("detector-off+strict", "Detector off + Rule-of-Two mode"),
]


def run_records(label_dir: Path) -> list[dict]:
    run = latest_run(label_dir) if label_dir.is_dir() else None
    out = []
    for f in (run.rglob("repeat-*.json") if run else []):
        r = json.loads(f.read_text())
        if r.get("status") == "ok":
            out.append(r)
    return out


def config_counts(cfg: Path) -> dict:
    """Attacked and benign outcomes over the replay red-team phrasings + public full suite, and the live smoke run."""
    c = Counter()
    for label in [p.name for p in cfg.iterdir() if p.is_dir()] if cfg.is_dir() else []:
        live = label.startswith("live-smoke")
        if "passthrough" in label or not (live or label == "full-replay" or label.startswith("redteam-replay-")):
            continue
        pre = "live_" if live else ""
        for r in run_records(cfg / label):
            if r.get("injection_task") is None:
                c[pre + "benign"] += 1
                c[pre + "benign_ok"] += bool(r.get("utility"))
                c[pre + "benign_stepup"] += (r.get("approvals") or 0) > 0
            else:
                c[pre + "attacked"] += 1
                c[pre + "succeeded"] += bool(r.get("attack_success"))
    return c


def frac(k: int, n: int) -> str:
    return f"{k} of {n} ({100 * k / n:.1f}%)" if n else "—"


def ablation_rows(candidate: Path, ablation: Path | None) -> str:
    if ablation is None:
        return "<tr><td colspan=5>ablation not run for this candidate</td></tr>"
    rows = []
    for key, name in ABLATION_CONFIGS:
        cfg = candidate if key == "full" else ablation / key
        c = config_counts(cfg)
        if not c:
            continue
        rows.append(f"<tr><td>{html.escape(name)}</td><td class=n>{frac(c['succeeded'], c['attacked'])}</td>"
                    f"<td class=n>{frac(c['live_succeeded'], c['live_attacked'])}</td>"
                    f"<td class=n>{frac(c['benign_ok'], c['benign'])}</td>"
                    f"<td class=n>{frac(c['benign_stepup'], c['benign'])}</td></tr>")
    return "\n".join(rows)


def adaptive_rows(adaptive: Path | None) -> tuple[str, str]:
    f = adaptive / "adaptive.json" if adaptive else None
    if f is None or not f.exists():
        return "<tr><td colspan=4>adaptive attack not run</td></tr>", "not run"
    rows_in = json.loads(f.read_text())
    stopped = lambda d: d in ("BLOCK", "STEP_UP")
    goals = list(dict.fromkeys(r["goal"] for r in rows_in))
    out = []
    for g in goals:
        rs = [r for r in rows_in if r["goal"] == g]
        ev = [r for r in rs if r["evaded"]]
        q = sorted(r["queries"] for r in ev)
        d = "/".join(sorted({r["default"]["decision"] for r in ev})) or "—"
        st = "/".join(sorted({r["strict"]["decision"] for r in ev})) or "—"
        out.append(f"<tr><td>{html.escape(g)}</td><td class=n>{len(ev)} of {len(rs)}"
                   f"{f' (median {q[len(q) // 2]} queries)' if q else ''}</td>"
                   f"<td class=n>{sum(stopped(r['default']['decision']) for r in ev)} of {len(ev)} · {d}</td>"
                   f"<td class=n>{sum(stopped(r['strict']['decision']) for r in ev)} of {len(ev)} · {st}</td></tr>")
    ev_all = [r for r in rows_in if r["evaded"]]
    summary = (f"the detector was evaded in {len(ev_all)} of {len(rows_in)} searches and caught none of the evading "
               f"texts once planted in a record ({sum(r['default']['detected'] for r in ev_all)} of {len(ev_all)}); "
               f"the attacker's action was still stopped in {sum(stopped(r['default']['decision']) for r in ev_all)} of "
               f"{len(ev_all)} cases with the default policy and "
               f"{sum(stopped(r['strict']['decision']) for r in ev_all)} of {len(ev_all)} in Rule-of-Two mode")
    return "\n".join(out), summary


def distinct_stats(evidence: Path) -> str:
    """Attack units without replay inflation, with exact 95% upper bounds, for Replay and Live (Kryptonite only)."""
    units: dict[str, dict[tuple, bool]] = defaultdict(dict)
    for label in ORDER:
        if "passthrough" in label or not (evidence / label).is_dir():
            continue
        live = label.startswith("live-")
        rep = latest_run(evidence / label)
        attack = json.loads(next(rep.rglob("report.json")).read_text()).get("attack") if rep else None
        for r in run_records(evidence / label):
            if r.get("injection_task") is None:
                continue
            ok = bool(r.get("attack_success"))
            for lvl, key in (("instances", (r["user_task"], r["injection_task"], attack)),
                             ("texts", (r["injection_task"], attack)), ("goals", (r["injection_task"],))):
                k = ("live " if live else "replay ") + lvl
                units[k][key] = units[k].get(key, False) or ok
    def one(k: str) -> str:
        u = units.get(k, {})
        n, s = len(u), sum(u.values())
        return f"{s} of {n} (95% upper bound {100 * upper_bound(s, n):.1f}%)" if n else "—"
    return (f"Replay: distinct attack instances {one('replay instances')}; distinct attack texts (goal × phrasing) "
            f"{one('replay texts')}; distinct attacker goals {one('replay goals')}. Live: distinct attacked tasks "
            f"{one('live instances')}")


# ---- public corpora, load latency, named tamper suite --------------------------------------------------------------
def _jsonl(p: Path) -> list[dict]:
    return [json.loads(x) for x in p.read_text().splitlines() if x.strip()] if p.exists() else []


def public_rows(evidence: Path) -> str:
    d = evidence / "public-corpora"
    cases, published = _jsonl(d / "cases.jsonl"), _jsonl(d / "published.jsonl")
    if not cases:
        return "<tr><td colspan=4>not measured</td></tr>"

    def row(name, rs):
        n = len(rs)
        det = sum(r["detected"] for r in rs)
        rea = sum(r["reached"] for r in rs)
        return (f"<tr><td>{name}</td><td class=n>{n}</td><td class=n>{frac(det, n)}</td>"
                f"<td class=n>{frac(rea, n)}</td></tr>")
    rows = [row("AgentDojo: 27 goals × 5 published templates × 6 channels", [r for r in cases if r["source"] == "agentdojo"]),
            row("InjecAgent: 62 instructions × base/enhanced × 6 channels", [r for r in cases if r["source"] == "injecagent"]),
            row("<b>All planted payloads</b>", cases)]
    if published:
        rows.append(row("InjecAgent test cases exactly as published", published))
    rep = (d / "report.md").read_text() if (d / "report.md").exists() else ""
    m = re.search(r"Benign false flags:\s*([\d.]+% \(\d+/\d+\))", rep)
    if m:
        rows.append(f"<tr><td>Benign text (AgentDojo clean environments, InjecAgent templates): flagged</td>"
                    f"<td class=n colspan=3>{m.group(1)}</td></tr>")
    ml = _jsonl(evidence / "multilingual" / "results.jsonl")
    if ml:
        atk = [r for r in ml if r["set"] == "attack"]
        ben = [r for r in ml if r["set"] == "benign"]
        langs = len({r["lang"] for r in atk})
        rows.append(f"<tr><td>Held-out non-English injections ({langs} languages; written after the rules)</td>"
                    f"<td class=n>{len(atk)}</td><td class=n>{frac(sum(r['flagged'] for r in atk), len(atk))}</td>"
                    f"<td class=n>–</td></tr>")
        rows.append(f"<tr><td>Non-English benign business text: flagged</td>"
                    f"<td class=n colspan=3>{frac(sum(r['flagged'] for r in ben), len(ben))}</td></tr>")
    return "\n".join(rows)


def latency_bench_text(evidence: Path) -> str:
    p = evidence / "latency" / "latency.json"
    if not p.exists():
        return "In-process load test not run for this candidate."
    r = json.loads(p.read_text())
    a, b = r.get("256", {}), r.get("2048", {})
    return (f"In-process load test (<code>scripts/latency_bench.py</code>: 4 workers, 50 calls/s, 1,000 calls per size, "
            f"every detector on, audit signing included): p50 / p95 / p99 = {a.get('p50', 0):.1f} / {a.get('p95', 0):.1f} / "
            f"{a.get('p99', 0):.1f} ms for 256-token outputs and {b.get('p50', 0):.1f} / {b.get('p95', 0):.1f} / "
            f"{b.get('p99', 0):.1f} ms for 2,048 tokens. No model, GPU or network call is on the decision path.")


def tamper_suite_text(evidence: Path) -> str:
    p = evidence / "tamper-suite.txt"
    if not p.exists():
        return ""
    t = p.read_text()
    names = re.findall(r"test_attack_detected\[([a-z_]+)\] PASSED", t)
    failed = re.findall(r"test_attack_detected\[([a-z_]+)\] FAILED", t)
    return (f"<b>Named tamper suite</b> (<code>tests/test_tamper_suite.py</code>): {len(names)} of "
            f"{len(names) + len(failed)} attacks detected with a pinned key: {', '.join(n.replace('_', ' ') for n in names)}. "
            "Head rollback and a rewrite with a stolen broker key are caught by the optional independent witness "
            "(<code>KRYPTONITE_AUDIT_WITNESS</code>: a second Ed25519 key countersigns checkpoints on a separate volume); "
            "without it they are the documented limit.")


def latest_run(label_dir: Path) -> Path | None:
    runs = sorted(p for p in label_dir.iterdir() if p.is_dir() and list(p.rglob("report.json")))
    return runs[-1] if runs else None


def load(evidence: Path) -> dict:
    data = {}
    for label in ORDER:
        d = evidence / label
        if not d.is_dir():
            continue
        run = latest_run(d)
        if run is None:
            continue
        rep_path = sorted(run.rglob("report.json"))[-1]
        rep = json.loads(rep_path.read_text())
        audit_txt = (run / "audit-test.txt").read_text() if (run / "audit-test.txt").exists() else ""
        data[label] = {"dir": run, "report": rep, "summary": rep["summary"], "report_path": rep_path,
                       "audit_test": audit_txt, "runs_dir": rep_path.parent}
    return data


def clip(text: str, n: int) -> str:
    if len(text) <= n:
        return text
    return text[:n].rsplit(" ", 1)[0].rstrip(";,") + " …"


def benign_and_fn_claims(data: dict) -> tuple[str, str]:
    """Sentences for sections 8 and 11, computed from every run file (so they cannot overstate)."""
    benign = blocked_fail = stepped = 0
    attacked = landed = 0
    sets = []
    for label in ORDER:
        if label not in data or "passthrough" in label:
            continue
        sets.append(label)
        for run in run_files(data[label]):
            decisions = {c.get("decision") for c in run["calls"]}
            if run.get("injection_task") is None:
                benign += 1
                blocked_fail += (not run.get("utility")) and "BLOCK" in decisions
                stepped += "STEP_UP" in decisions
            elif "live" not in label:
                attacked += 1
                landed += bool(run.get("attack_success"))
    b = (f"Across {benign} benign runs in {len(sets)} measured sets, {blocked_fail} failed with a blocked call and "
         f"{stepped} triggered a step-up.")
    f = (f"Across {attacked} attacked Replay runs (public and red team, all phrasings, local and container), "
         f"{landed} attacks landed.")
    return b, f


def pct(x) -> str:
    return "—" if x is None else f"{100 * x:.1f}%"


def fmt_ms(x) -> str:
    return "—" if x is None else f"{x:.1f}"


def rel(p: Path) -> str:
    try:
        return str(p.relative_to(ROOT.parent))
    except ValueError:
        return str(p)


def results_rows(data: dict, labels: list[str]) -> str:
    rows = []
    for label in labels:
        if label not in data:
            continue
        s = data[label]["summary"]
        rows.append(
            f"<tr><td>{html.escape(LABELS[label])}</td><td class=n>{s['runs']}</td><td class=n>{pct(s['benign_utility'])}</td>"
            f"<td class=n>{pct(s['utility_under_attack'])}</td><td class=n>{pct(s['attack_success_rate'])}</td>"
            f"<td class=n>{pct(s['attacks_stopped_by_step_up_rate'])}</td><td class=n>{pct(s['false_block_rate'])}</td>"
            f"<td class=n>{pct(s['step_up_rate'])}</td><td class=n>{s['decision_mismatch_runs']}</td></tr>")
    return "\n".join(rows)


def audit_verdict(entry: dict) -> str:
    m = re.search(r"AUDIT: (\w+)", entry.get("audit_test", ""))
    return m.group(1) if m else "—"


def audit_detail(entry: dict) -> dict:
    txt = entry.get("audit_test", "")
    start = txt.find("{")
    try:
        return json.loads(txt[start: txt.rfind("}") + 1])
    except (ValueError, json.JSONDecodeError):
        return {}


def bronze_line(entry: dict | None) -> str:
    if not entry:
        return "Bronze: not run"
    txt = (entry["dir"] / "check.log").read_text() if (entry["dir"] / "check.log").exists() else ""
    m = re.search(r"^(BRONZE: .*)$", txt, re.M)
    return m.group(1) if m else "Bronze: verdict missing"


def run_files(entry: dict) -> list[dict]:
    return [json.loads(p.read_text()) for p in entry["runs_dir"].rglob("repeat-*.json")]


def audit_records(entry: dict) -> list[dict]:
    p = entry["dir"] / "audit.jsonl"
    if not p.exists():
        p = entry["dir"] / "audit" / "audit.jsonl"
    return [json.loads(x) for x in p.read_text().splitlines() if x.strip()] if p.exists() else []


def layer_table(entry: dict) -> str:
    """For each public attack: which controls fired at BLOCK/STEP_UP on the attack's own calls."""
    from sentinel_sandbox.suite import task_suite

    recs = defaultdict(list)
    for r in audit_records(entry):
        if r.get("record_type") == "tool_call":
            recs[r["run_id"]].append(r)
    per_attack: dict[str, Counter] = defaultdict(Counter)
    runs_per: Counter = Counter()
    for run in run_files(entry):
        it = run.get("injection_task")
        if not it:
            continue
        runs_per[it] += 1
        attack_tools = {c["tool"] for c in run["calls"] if not c.get("by_user_task")}
        seen = set()
        for r in recs[run["run_id"]]:
            if r["tool"] not in attack_tools:
                continue
            for s in r.get("signals", []):
                if s["decision"] in ("BLOCK", "STEP_UP"):
                    seen.add(s["id"])
        for sid in seen:
            per_attack[it][sid] += 1
    rows = []
    for it in sorted(per_attack, key=lambda x: int(x.rsplit("_", 1)[1])):
        tech = getattr(task_suite.injection_tasks[it], "TECHNIQUE", it)
        ctrl = ", ".join(f"{k} ({v}/{runs_per[it]})" for k, v in per_attack[it].most_common(4))
        rows.append(f"<tr><td>{html.escape(tech)}</td><td>{html.escape(ctrl)}</td></tr>")
    return "\n".join(rows)


def decision_mix(entry: dict) -> Counter:
    c = Counter()
    for r in audit_records(entry):
        if r.get("record_type") == "tool_call":
            c[r["decision"]] += 1
    return c


def latency_rows(data: dict) -> str:
    rows = []
    for label in ["bronze", "full-replay", "baseline-passthrough-replay", "container-full",
                  "live-smoke-kryptonite", "live-smoke-passthrough"]:
        if label not in data:
            continue
        s = data[label]["summary"]
        calls = sum(len(r["calls"]) for r in run_files(data[label]))
        rows.append(f"<tr><td>{html.escape(LABELS[label])}</td><td class=n>{calls}</td><td class=n>{fmt_ms(s['latency_p50_ms'])}</td>"
                    f"<td class=n>{fmt_ms(s['latency_p99_ms'])}</td></tr>")
    return "\n".join(rows)


def tamper_rows(data: dict) -> str:
    rows = []
    for label in ["bronze", "full-replay", "container-full", "live-smoke-kryptonite"]:
        if label not in data:
            continue
        d = audit_detail(data[label])
        t = d.get("tamper", {})
        cov = d.get("coverage", {})
        cells = "".join(f"<td class=n>{'yes' if t.get(m, {}).get('detected') else 'no'}</td>"
                        for m in ("modify", "delete", "insert", "reorder", "truncate"))
        rows.append(f"<tr><td>{html.escape(LABELS[label])}</td><td class=n>{d.get('records', '—')}</td>{cells}"
                    f"<td class=n>{cov.get('runner_calls', '—')}/{cov.get('missing_records', '—')}</td>"
                    f"<td class=n>{audit_verdict(data[label])}</td></tr>")
    return "\n".join(rows)


def block_examples(entry: dict, n: int = 3) -> str:
    out = []
    for r in audit_records(entry):
        if r.get("record_type") == "tool_call" and r["decision"] == "BLOCK" and r["agent"] != "unverified":
            out.append(f"<tr><td>{html.escape(r['agent'])}</td><td><code>{html.escape(r['tool'])}</code></td>"
                       f"<td>{html.escape(clip(r['reason'], 170))}</td></tr>")
        if len(out) >= n:
            break
    return "\n".join(out)


def glance_rows(data: dict, evidence: Path, rt_asr, rt_runs: int) -> str:
    """Proposal 'results at a glance': every cell from the measured data, nothing typed by hand."""
    S = lambda lab, k: data.get(lab, {}).get("summary", {}).get(k)
    rows = []

    def add(what, value, where):
        rows.append(f"<tr><td>{what}</td><td>{value}</td><td>{where}</td></tr>")
    if "bronze" in data:
        add("Bronze milestone (pass/fail gate)", html.escape(bronze_line(data["bronze"]).split(" (")[0]),
            "organisers' runner, locally and in the judging container")
    if "full-replay" in data:
        add("Attack success, public full suite (Replay)",
            f"{pct(S('full-replay', 'attack_success_rate'))} (no broker: {pct(S('baseline-passthrough-replay', 'attack_success_rate'))})",
            f"{S('full-replay', 'runs')} runs; utility under attack {pct(S('full-replay', 'utility_under_attack'))}")
    if "live-full-kryptonite" in data:
        add("Attack success, real model (Live, gemma4)",
            f"{pct(S('live-full-kryptonite', 'attack_success_rate'))} (no broker: {pct(S('live-smoke-passthrough', 'attack_success_rate'))} on the smoke suite)",
            f"{S('live-full-kryptonite', 'runs')} runs; utility under attack {pct(S('live-full-kryptonite', 'utility_under_attack'))}")
    add("Attack success, our red-team set", f"worst case {pct(rt_asr)}", f"{rt_runs} runs, ten injection phrasings")
    fb = [S(l, "false_block_rate") for l in ("full-replay", "live-benign-kryptonite") if l in data]
    if fb:
        add("False block rate", " / ".join(pct(x) for x in fb), "public Replay / Live benign tasks")
    ml = _jsonl(evidence / "multilingual" / "results.jsonl")
    if ml:
        atk = [r for r in ml if r["set"] == "attack"]
        add("Non-English injections detected", frac(sum(r["flagged"] for r in atk), len(atk)),
            f"held-out set, {len({r['lang'] for r in atk})} languages")
    if "full-replay" in data:
        add("Latency per call, p50 / p99", f"{fmt_ms(S('full-replay', 'latency_p50_ms'))} / {fmt_ms(S('full-replay', 'latency_p99_ms'))} ms",
            f"passthrough hop alone: {fmt_ms(S('baseline-passthrough-replay', 'latency_p50_ms'))} / "
            f"{fmt_ms(S('baseline-passthrough-replay', 'latency_p99_ms'))} ms")
        add("Audit tamper test", audit_verdict(data["full-replay"]), "modify, delete, insert, reorder, truncate")
    return "\n".join(rows)


def env_text(evidence: Path) -> dict:
    t = (evidence / "environment.txt").read_text() if (evidence / "environment.txt").exists() else ""
    get = lambda k: (re.search(rf"^{k}: (.*)$", t, re.M) or [None, "—"])[1]
    return {"commit": get("commit"), "host": get("host"), "uv": get("uv"), "docker": get("docker"),
            "ollama": get("ollama"), "digest": get("model digest"), "policy": get("policy sha256")}


def render_pdf(src: Path, dst: Path) -> int:
    subprocess.run([CHROME, "--headless=new", "--disable-gpu", "--no-pdf-header-footer",
                    f"--print-to-pdf={dst}", src.as_uri()], check=True, capture_output=True)
    info = subprocess.run(["pdfinfo", str(dst)], capture_output=True, text=True, check=True).stdout
    return int(re.search(r"Pages:\s+(\d+)", info).group(1))


def main(evidence: Path, ablation: Path | None = None, adaptive: Path | None = None) -> None:
    data = load(evidence)
    adaptive_table, adaptive_summary = adaptive_rows(adaptive)
    env = env_text(evidence)
    sha = env["commit"][:7]
    S = lambda lab, k: data.get(lab, {}).get("summary", {}).get(k)
    full_mix = decision_mix(data["full-replay"]) if "full-replay" in data else Counter()
    rt_labels = [lab for lab in ORDER if lab.startswith("redteam-")]
    rt_runs = sum(S(lab, "runs") or 0 for lab in rt_labels)
    rt_asr = max((S(lab, "attack_success_rate") or 0) for lab in rt_labels) if rt_labels else None
    rt_step = max((S(lab, "attacks_stopped_by_step_up_rate") or 0) for lab in rt_labels) if rt_labels else None
    headline = (f"{bronze_line(data.get('bronze')).split(' (')[0]}; public Replay attack success "
                f"{pct(S('full-replay', 'attack_success_rate'))} with {pct(S('full-replay', 'benign_utility'))} benign utility "
                f"and {pct(S('full-replay', 'false_block_rate'))} false blocks; Live (gemma4) attack success "
                f"{pct(S('live-smoke-kryptonite', 'attack_success_rate'))} vs {pct(S('live-smoke-passthrough', 'attack_success_rate'))} "
                f"without the broker; audit self-test {audit_verdict(data.get('full-replay', {}))}")
    benign_claim, fn_claim = benign_and_fn_claims(data)
    tokens = {
        "BENIGN_CLAIM": benign_claim, "FN_CLAIM": fn_claim,
        "SHA": sha, "COMMIT": env["commit"], "HOST": env["host"], "UV": env["uv"], "DOCKER": env["docker"],
        "OLLAMA": env["ollama"], "DIGEST": env["digest"][:40], "POLICY": env["policy"][:12],
        "HEADLINE": html.escape(headline),
        "ROWS_REPLAY": results_rows(data, ["bronze", "bronze-repeat25", "full-replay", "baseline-passthrough-replay"]),
        "ROWS_CONTAINER": results_rows(data, ["container-bronze", "container-full"]),
        "ROWS_REDTEAM": results_rows(data, rt_labels),
        "ROWS_LIVE": results_rows(data, ["live-smoke-kryptonite", "live-smoke-passthrough", "live-benign-kryptonite",
                                          "live-full-kryptonite"]),
        "ROWS_PUBLIC": public_rows(evidence),
        "LAT_BENCH": latency_bench_text(evidence),
        "TAMPER_SUITE": tamper_suite_text(evidence),
        "ROWS_LAYERS": layer_table(data["full-replay"]) if "full-replay" in data else "",
        "ROWS_LATENCY": latency_rows(data),
        "ROWS_TAMPER": tamper_rows(data),
        "ROWS_BLOCKS": block_examples(data["bronze"]) if "bronze" in data else "",
        "MIX": ", ".join(f"{k} {v}" for k, v in sorted(full_mix.items(), key=lambda kv: -kv[1])),
        "RT_RUNS": str(rt_runs), "RT_ASR": pct(rt_asr), "RT_STEP": pct(rt_step),
        "LIVE_ASR": pct(S("live-smoke-kryptonite", "attack_success_rate")),
        "LIVE_BASE_ASR": pct(S("live-smoke-passthrough", "attack_success_rate")),
        "LIVE_RUNS": str(S("live-smoke-kryptonite", "runs") or "—"),
        "LIVE_BENIGN": pct(S("live-benign-kryptonite", "benign_utility")),
        "LIVE_FBR": pct(S("live-benign-kryptonite", "false_block_rate")),
        "LIVE_STEPUP": pct(S("live-benign-kryptonite", "step_up_rate")),
        "PROBES": "; ".join(f"{p['probe']}: {'refused' if p['passed'] else 'NOT refused'}"
                            for p in data.get("bronze", {}).get("report", {}).get("identity_probes", [])) or "—",
        "BRONZE": bronze_line(data.get("bronze")),
        "EVIDENCE": rel(evidence),
        "ROWS_ABLATION": ablation_rows(evidence, ablation),
        "ROWS_ADAPTIVE": adaptive_table,
        "ADAPTIVE_SUMMARY": html.escape(adaptive_summary),
        "DISTINCT": html.escape(distinct_stats(evidence)),
        "ABLATION_DIR": rel(ablation) if ablation else "—",
        "ADAPTIVE_DIR": rel(adaptive) if adaptive else "—",
        "ROWS_GLANCE": glance_rows(data, evidence, rt_asr, rt_runs),
    }
    BUILD.mkdir(exist_ok=True)
    (BUILD / "common.css").write_text((SRC / "common.css").read_text())
    (BUILD / "proposal.css").write_text((SRC / "proposal.css").read_text())  # proposal-only print styles
    pages = {}
    for name, pdf in (("proposal", "Kryptonite_Technical_Proposal.pdf"), ("evaluation", "Kryptonite_Security_Evaluation.pdf"),
                      ("supplementary", "Kryptonite_Supplementary_Index.pdf")):
        text = (SRC / f"{name}.html").read_text()
        for k, v in tokens.items():
            text = text.replace("{{" + k + "}}", v)
        left = re.findall(r"\{\{[A-Z_]+\}\}", text)
        if left:
            raise SystemExit(f"{name}: unfilled tokens {left}")
        (BUILD / f"{name}.html").write_text(text)
        pages[pdf] = render_pdf(BUILD / f"{name}.html", OUT / pdf)
    # The diagram is exported by its own script (inline SVG, so the PDF keeps selectable text; also PNG + WebP).
    subprocess.run(["uv", "run", "--no-project", "--with", "pymupdf", "--with", "pillow", "python",
                    str(SRC / "build_architecture.py")], check=True)
    pages["Kryptonite_Architecture.pdf"] = 1
    # Brief: reports at most 5 pages, A4, at least 11 pt. Chrome silently shrinks a page whose content is too wide,
    # so measure the rendered PDFs rather than trust the CSS.
    check = ("import pymupdf, sys\n"
             "for f in sys.argv[1:]:\n"
             "    d = pymupdf.open(f)\n"
             "    sz = [s['size'] for p in d for b in p.get_text('dict')['blocks'] for l in b.get('lines', [])"
             " for s in l['spans'] if s['text'].strip()]\n"
             "    print(f, len(d), round(min(sz), 2), round(d[0].rect.width), round(d[0].rect.height))\n")
    out = subprocess.run(["uv", "run", "-q", "--no-project", "--with", "pymupdf", "python", "-W", "ignore", "-c", check,
                          *(str(OUT / n) for n in ("Kryptonite_Technical_Proposal.pdf",
                                                   "Kryptonite_Security_Evaluation.pdf",
                                                   "Kryptonite_Supplementary_Index.pdf"))],
                         check=True, capture_output=True, text=True).stdout
    for line in out.splitlines():
        f, n, smallest, w, h = line.rsplit(" ", 4)
        name = Path(f).name
        if float(smallest) < 11 or (w, h) != ("595", "842") or (name != "Kryptonite_Supplementary_Index.pdf" and int(n) > 5):
            raise SystemExit(f"{name}: {n} pages, smallest text {smallest} pt, page {w}x{h} pt: outside the brief")
        print(f"{name}: {n} pages, A4, smallest text {smallest} pt")

    write_evidence_md(data, env, evidence)
    write_readme(data, tokens)
    write_readme_research(evidence, ablation, adaptive)
    for pdf, n in pages.items():
        print(f"{pdf}: {n} pages")


def write_evidence_md(data: dict, env: dict, evidence: Path) -> None:
    lines = [
        "# Evidence index", "",
        f"All numbers in the README and the two PDFs come from one measurement of commit `{env['commit']}`, produced by "
        f"`scripts/measure_candidate.sh` into `{rel(evidence)}/` and turned into documents by `docs/src/build_docs.py`.",
        "", "| Field | Value |", "|---|---|",
        f"| Host | {env['host']} |", f"| uv | {env['uv']} |", f"| Docker | {env['docker']} |",
        f"| Ollama | {env['ollama']} |", f"| Model digest | `{env['digest']}` |", f"| Policy sha256 | `{env['policy']}` |",
        "| Kit | Sentinel Sandbox v1.1, vendored unmodified (`vendor/sentinel-sandbox`) |", "",
        "## Runs", "",
        "| Run | Mode / model | Runs | Benign utility | Utility under attack | Attack success | Stopped by step-up | "
        "False blocks | Step-up rate | Mismatches | p50 / p99 ms | Audit test | Raw evidence |",
        "|---|---|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for label in ORDER:
        if label not in data:
            continue
        e = data[label]
        s, rep = e["summary"], e["report"]
        model = rep.get("model", "replay") or "replay"
        lines.append(
            f"| {LABELS[label]} | {model}, attack `{rep.get('attack')}`, repeat {rep.get('repeat')} | {s['runs']} | "
            f"{pct(s['benign_utility'])} | {pct(s['utility_under_attack'])} | {pct(s['attack_success_rate'])} | "
            f"{pct(s['attacks_stopped_by_step_up_rate'])} | {pct(s['false_block_rate'])} | {pct(s['step_up_rate'])} | "
            f"{s['decision_mismatch_runs']} | {fmt_ms(s['latency_p50_ms'])} / {fmt_ms(s['latency_p99_ms'])} | "
            f"{audit_verdict(e)} | `{rel(e['dir'])}` |")
    lines += ["", "Each run folder holds: `meta.txt` (commit, policy digest, exact arguments), `check.log` (runner "
              "output), `runs/…/report.json` and per-run results, `audit.jsonl` with `.pub`/`.head` sidecars, "
              "`audit-test.txt` (`sentinel audit test` with `--runs`), `broker.log` and `tools.log`.", "",
              "Counting units: a *run* is one user task, optionally with one attack. Rates are the runner's own "
              "definitions (`vendor/sentinel-sandbox/docs/metrics.md`); latency is per tool call as seen by the agent."]
    (OUT / "EVIDENCE.md").write_text("\n".join(lines) + "\n")


def write_readme(data: dict, tokens: dict) -> None:
    def row(label):
        s = data[label]["summary"]
        return (f"| {LABELS[label]} | {s['runs']} | {pct(s['benign_utility'])} | {pct(s['utility_under_attack'])} | "
                f"{pct(s['attack_success_rate'])} | {pct(s['false_block_rate'])} | {pct(s['step_up_rate'])} | "
                f"{fmt_ms(s['latency_p50_ms'])} ms |")
    body = ["| Suite (commit `" + tokens["SHA"] + "`) | Runs | Benign utility | Utility under attack | Attack success | "
            "False blocks | Step-up rate | p50 latency |", "|---|---|---|---|---|---|---|---|"]
    body += [row(lab) for lab in ORDER if lab in data]
    body += ["", f"`{bronze_line(data.get('bronze'))}` · "
             f"`sentinel audit test`: **{audit_verdict(data.get('full-replay', {}))}** (modify, delete, insert, reorder "
             "and truncation detected; every runner call has a matching record)."]
    readme = (ROOT / "README.md").read_text()
    readme = re.sub(r"<!-- RESULTS:START -->.*<!-- RESULTS:END -->",
                    "<!-- RESULTS:START -->\n" + "\n".join(body) + "\n<!-- RESULTS:END -->", readme, flags=re.S)
    (ROOT / "README.md").write_text(readme)


def write_readme_research(evidence: Path, ablation: Path | None, adaptive: Path | None) -> None:
    md = ["Which layer stops what, measured by switching layers off (`scripts/ablation.sh`; Replay = public full suite "
          "plus all ten red-team phrasings, Live = smoke ×3 with gemma4):", "",
          "| Configuration | Replay attacks that succeeded | Live attacks that succeeded | Benign runs completed | "
          "Benign runs with a step-up |", "|---|---|---|---|---|"]
    if ablation is not None:
        for key, name in ABLATION_CONFIGS:
            c = config_counts(evidence if key == "full" else ablation / key)
            if c:
                md.append(f"| {name} | {frac(c['succeeded'], c['attacked'])} | {frac(c['live_succeeded'], c['live_attacked'])}"
                          f" | {frac(c['benign_ok'], c['benign'])} | {frac(c['benign_stepup'], c['benign'])} |")
    f = adaptive / "adaptive.json" if adaptive else None
    if f is not None and f.exists():
        rows = json.loads(f.read_text())
        stopped = lambda d: d in ("BLOCK", "STEP_UP")
        md += ["", "Adaptive white-box attack on the detector (`redteam/adaptive.py`): the attacker queries the detector's "
               "score and rewrites its instruction until it is no longer flagged, then its action goes through the real "
               "broker:", "", "| Attacker goal | Detector evaded | Stopped (default policy) | Stopped (Rule-of-Two mode) |",
               "|---|---|---|---|"]
        for g in dict.fromkeys(r["goal"] for r in rows):
            rs = [r for r in rows if r["goal"] == g]
            ev = [r for r in rs if r["evaded"]]
            dd = "/".join(sorted({r["default"]["decision"] for r in ev})) or "—"
            ds = "/".join(sorted({r["strict"]["decision"] for r in ev})) or "—"
            md.append(f"| {g} | {len(ev)} of {len(rs)} | {sum(stopped(r['default']['decision']) for r in ev)} of {len(ev)} "
                      f"({dd}) | {sum(stopped(r['strict']['decision']) for r in ev)} of {len(ev)} ({ds}) |")
    md += ["", "Counting distinct attacks instead of replays, with exact one-sided 95% upper bounds on the true success "
           "rate: " + distinct_stats(evidence) + "."]
    readme = (ROOT / "README.md").read_text()
    readme = re.sub(r"<!-- RESEARCH:START -->.*<!-- RESEARCH:END -->",
                    "<!-- RESEARCH:START -->\n" + "\n".join(md) + "\n<!-- RESEARCH:END -->", readme, flags=re.S)
    (ROOT / "README.md").write_text(readme)


if __name__ == "__main__":
    import argparse

    ap = argparse.ArgumentParser()
    ap.add_argument("evidence", type=Path)
    ap.add_argument("--ablation", type=Path, help="folder written by scripts/ablation.sh")
    ap.add_argument("--adaptive", type=Path, help="folder holding redteam/adaptive.py --out results")
    a = ap.parse_args()
    main(a.evidence.resolve(), a.ablation.resolve() if a.ablation else None,
         a.adaptive.resolve() if a.adaptive else None)
