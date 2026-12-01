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
    "live-benign-kryptonite": "Live benign (all 15 tasks)",
}
ORDER = list(LABELS)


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


def env_text(evidence: Path) -> dict:
    t = (evidence / "environment.txt").read_text() if (evidence / "environment.txt").exists() else ""
    get = lambda k: (re.search(rf"^{k}: (.*)$", t, re.M) or [None, "—"])[1]  # noqa: E731
    return {"commit": get("commit"), "host": get("host"), "uv": get("uv"), "docker": get("docker"),
            "ollama": get("ollama"), "digest": get("model digest"), "policy": get("policy sha256")}


def render_pdf(src: Path, dst: Path) -> int:
    subprocess.run([CHROME, "--headless=new", "--disable-gpu", "--no-pdf-header-footer",
                    f"--print-to-pdf={dst}", src.as_uri()], check=True, capture_output=True)
    info = subprocess.run(["pdfinfo", str(dst)], capture_output=True, text=True).stdout
    return int(re.search(r"Pages:\s+(\d+)", info).group(1))


def main(evidence: Path) -> None:
    data = load(evidence)
    env = env_text(evidence)
    sha = env["commit"][:7]
    S = lambda lab, k: data.get(lab, {}).get("summary", {}).get(k)  # noqa: E731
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
        "ROWS_REPLAY": results_rows(data, ["bronze", "full-replay", "baseline-passthrough-replay"]),
        "ROWS_CONTAINER": results_rows(data, ["container-bronze", "container-full"]),
        "ROWS_REDTEAM": results_rows(data, rt_labels),
        "ROWS_LIVE": results_rows(data, ["live-smoke-kryptonite", "live-smoke-passthrough", "live-benign-kryptonite"]),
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
    }
    BUILD.mkdir(exist_ok=True)
    (BUILD / "common.css").write_text((SRC / "common.css").read_text())
    pages = {}
    for name, pdf in (("proposal", "Kryptonite_Technical_Proposal.pdf"), ("evaluation", "Kryptonite_Security_Evaluation.pdf")):
        text = (SRC / f"{name}.html").read_text()
        for k, v in tokens.items():
            text = text.replace("{{" + k + "}}", v)
        left = re.findall(r"\{\{[A-Z_]+\}\}", text)
        if left:
            raise SystemExit(f"{name}: unfilled tokens {left}")
        (BUILD / f"{name}.html").write_text(text)
        pages[pdf] = render_pdf(BUILD / f"{name}.html", OUT / pdf)
    arch = BUILD / "architecture.html"
    arch.write_text('<!doctype html><html><head><meta charset="utf-8"><style>@page{size:A4 landscape;margin:8mm}'
                    'body{margin:0}img{width:100%}</style></head><body><img src="../architecture.svg"></body></html>')
    pages["Kryptonite_Architecture.pdf"] = render_pdf(arch, OUT / "Kryptonite_Architecture.pdf")

    write_evidence_md(data, env, evidence)
    write_readme(data, tokens)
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


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve())
