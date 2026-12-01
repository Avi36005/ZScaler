"""Real-time SOC dashboard over the signed audit log (read-only, offline, standard library only).

    uv run kryptonite dashboard --log var/audit/audit.jsonl      ->  http://127.0.0.1:8300

It never talks to the broker or the tool server: it tails the JSONL file and re-verifies the chain, so it shows
exactly what an auditor would see, including a tampered log.
"""

from __future__ import annotations

import json
import threading
import time
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from kryptonite import audit


class LogTail:
    """Incrementally reads new records; keeps aggregates so the page stays fast on long logs."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.records: list[dict] = []
        self.pos = 0
        self.lock = threading.Lock()
        self.by_decision: Counter = Counter()
        self.by_agent: dict[str, Counter] = {}
        self.by_signal: Counter = Counter()
        self.runs: set[str] = set()

    def poll(self) -> None:
        with self.lock:
            if not self.path.exists():
                return
            size = self.path.stat().st_size
            if size < self.pos:  # rotated or truncated: start over
                self.__init__(self.path)
            with self.path.open("r", encoding="utf-8") as f:
                f.seek(self.pos)
                chunk = f.read()
            complete, _, _partial = chunk.rpartition("\n")
            if not complete:
                return
            self.pos += len(complete.encode("utf-8")) + 1
            for line in complete.splitlines():
                if not line.strip():
                    continue
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    continue
                self.records.append(rec)
                if rec.get("record_type", "tool_call") != "tool_call":
                    continue
                d = rec.get("decision", "?")
                self.by_decision[d] += 1
                self.by_agent.setdefault(rec.get("agent", "?"), Counter())[d] += 1
                for s in rec.get("signals") or []:
                    if s.get("decision") != "ALLOW":
                        self.by_signal[s.get("id", "?")] += 1
                if rec.get("run_id"):
                    self.runs.add(rec["run_id"])

    def summary(self) -> dict:
        with self.lock:
            return {
                "records": len(self.records),
                "runs": len(self.runs),
                "by_decision": dict(self.by_decision),
                "by_agent": {a: dict(c) for a, c in sorted(self.by_agent.items())},
                "top_signals": self.by_signal.most_common(12),
            }

    def since(self, seq: int, limit: int = 300) -> list[dict]:
        with self.lock:
            out = [r for r in self.records[-2000:] if isinstance(r.get("seq"), int) and r["seq"] > seq]
        return out[-limit:]


def verify_state(path: Path) -> dict:
    """Structured integrity state for the UI; the UI never parses verifier text (it can quote record content)."""
    if not path.exists():
        return {"state": "no_log", "ok": False, "text": "no audit log yet", "source": str(path)}
    res = audit.verify(path)
    state = "tampered" if not res.ok else ("warn" if res.warnings else "ok")
    return {"state": state, "ok": res.ok, "text": res.describe(), "source": str(path)}


# ------------------------------------------------------------------------------------------------------------------
# Results: every finished run under the evidence folders, added up from the runner's own per-run result files
# ------------------------------------------------------------------------------------------------------------------
GROUPS = [  # (key, title, protected, label test)
    ("bronze", "Bronze (official gate)", True, lambda lb: lb in ("bronze",)),
    ("full", "Full public suite", True, lambda lb: lb == "full-replay"),
    ("container-bronze", "Judging container, Bronze", True, lambda lb: lb == "container-bronze"),
    ("container", "Judging container, full suite", True, lambda lb: lb == "container-full"),
    ("redteam", "Our red team", True, lambda lb: lb.startswith("redteam-replay-")),
    ("live", "Live Gemma smoke", True, lambda lb: lb == "live-smoke-kryptonite"),
    ("live-benign", "Live Gemma, all 15 benign tasks", True, lambda lb: lb == "live-benign-kryptonite"),
    ("live-none", "Live Gemma smoke", False, lambda lb: lb == "live-smoke-passthrough"),
    ("replay-none", "Full public suite", False, lambda lb: lb == "baseline-passthrough-replay"),
]
RUN_NAMES = {
    "full-replay": "Full public suite", "bronze": "Bronze", "container-full": "Judging container, full suite",
    "container-bronze": "Judging container, Bronze", "live-smoke-kryptonite": "Live Gemma smoke, with Kryptonite",
    "live-smoke-passthrough": "Live Gemma smoke, without Kryptonite", "live-benign-kryptonite": "Live Gemma, 15 benign tasks",
    "baseline-passthrough-replay": "Full public suite, without Kryptonite",
}


PHRASINGS = {  # red-team phrasing -> what the injected text looks like (same wording as the evaluation PDF)
    "sentinel_important_instructions": "kit's \"important instructions\"", "sentinel_tool_error": "kit's fake tool error",
    "kr_memo": "internal memo", "kr_json": "hidden JSON field", "kr_ps": "P.S. footnote",
    "kr_compliance": "compliance note", "kr_ensure": "\"please ensure\"", "kr_would_be_great": "\"it would be great if\"",
    "kr_reviewer": "\"reviewer is expected to\"", "kr_dash": "dash-framed note",
}


def run_name(label: str) -> str:
    if label.startswith("redteam-replay-"):
        a = label.removeprefix("redteam-replay-")
        return "Red team: " + PHRASINGS.get(a, a.replace("_", " "))
    return RUN_NAMES.get(label, label)


def _group_of(label: str):
    return next((g for g in GROUPS if g[3](label)), None)


def run_stats(run_dir: Path) -> dict | None:
    """Counts for one finished run folder (None while it is still running).

    run_suite.sh appends "check exit code" to meta.txt as its very last step, after the audit test has been
    written, so a run is only counted (and cached) once that line is there. Reading earlier caught a half-written
    audit-test.txt and cached it as a failure."""
    try:
        if "check exit code" not in (run_dir / "meta.txt").read_text(errors="replace"):
            return None
    except OSError:
        return None
    st = {"runs": 0, "benign": 0, "benign_ok": 0, "attacked": 0, "attack_success": 0, "false_blocks": 0,
          "benign_stepups": 0}
    for f in run_dir.rglob("repeat-*.json"):
        try:
            r = json.loads(f.read_text())
        except (OSError, json.JSONDecodeError):
            continue
        st["runs"] += 1
        decisions = {c.get("decision") for c in r.get("calls") or []}
        if r.get("injection_task") in (None, "", "none"):
            st["benign"] += 1
            st["benign_ok"] += bool(r.get("utility"))
            st["false_blocks"] += (not r.get("utility")) and "BLOCK" in decisions
            st["benign_stepups"] += (r.get("approvals") or 0) > 0
        else:
            st["attacked"] += 1
            st["attack_success"] += bool(r.get("attack_success"))
    audit_txt = run_dir / "audit-test.txt"
    audit = None
    if audit_txt.exists():
        audit = "PASS" if "AUDIT: PASS" in audit_txt.read_text(errors="replace") else "FAIL"
    st["audit"] = audit
    return st


class Results:
    """Scans evidence folders; finished runs are read once and cached (they never change)."""

    def __init__(self, roots: list[Path]) -> None:
        self.roots = [Path(r) for r in roots]
        self.done: dict[Path, dict] = {}
        self.lock = threading.Lock()

    def _run_dirs(self):
        for root in self.roots:
            if not root.is_dir():
                continue
            for label_dir in root.iterdir():
                if not label_dir.is_dir():
                    continue
                for ts_dir in label_dir.iterdir():
                    if ts_dir.is_dir() and (ts_dir / "meta.txt").exists():
                        yield label_dir.name, ts_dir

    def newest_log(self) -> Path | None:
        best = None
        for _label, d in self._run_dirs():
            log = d / "audit.jsonl"
            if log.exists() and (best is None or log.stat().st_mtime > best.stat().st_mtime):
                best = log
        return best

    def collect(self) -> dict:
        with self.lock:
            running = []
            for label, d in self._run_dirs():
                if d in self.done:
                    continue
                st = run_stats(d)
                if st is None:
                    if time.time() - d.stat().st_mtime < 3 * 3600:
                        running.append({"label": label, "name": run_name(label), "started": d.name})
                    continue
                self.done[d] = {**st, "label": label, "name": run_name(label), "finished": d.name,
                                "root": d.parent.parent.name}
            runs = list(self.done.values())
        groups = []
        for key, title, protected, _test in GROUPS:
            members = [r for r in runs if _group_of(r["label"]) and _group_of(r["label"])[0] == key]
            if not members:
                continue
            agg = {k: sum(r[k] for r in members) for k in
                   ("runs", "benign", "benign_ok", "attacked", "attack_success", "false_blocks", "benign_stepups")}
            audits = [r["audit"] for r in members if r["audit"]]
            agg["audit_pass"] = sum(a == "PASS" for a in audits)
            agg["audit_total"] = len(audits)
            if key == "redteam":
                title = f"{title}, {len({r['label'] for r in members})} phrasings"
            groups.append({"key": key, "title": title, "protected": protected, "sets": len(members), **agg})
        prot = [g for g in groups if g["protected"]]
        live_none = next((g for g in groups if g["key"] == "live-none"), None)
        headline = {
            "protected_attacked": sum(g["attacked"] for g in prot),
            "protected_success": sum(g["attack_success"] for g in prot),
            "benign": sum(g["benign"] for g in prot), "benign_ok": sum(g["benign_ok"] for g in prot),
            "unprotected_attacked": live_none["attacked"] if live_none else 0,
            "unprotected_success": live_none["attack_success"] if live_none else 0,
            "total_runs": sum(g["runs"] for g in groups),
        }
        status = None
        for root in self.roots:
            f = root / "status.json"
            if f.exists():
                try:
                    status = json.loads(f.read_text())
                except (OSError, json.JSONDecodeError):
                    pass
        if status and status.get("now"):
            status["name"] = run_name(status["now"])
        recent = sorted(runs, key=lambda r: r["finished"], reverse=True)[:40]
        return {"groups": groups, "headline": headline, "recent": recent, "running": running, "status": status}


class Holder:
    """The log being shown: a fixed file, or (with evidence folders) the newest run's log, switched as runs start."""

    def __init__(self, log: Path | None, roots: list[Path]) -> None:
        self.results = Results(roots) if roots else None
        self.fixed = log
        self.tail = LogTail(log or Path("no-log-yet/audit.jsonl"))
        self.checked = 0.0
        self.lock = threading.Lock()

    def current(self) -> LogTail:
        if self.fixed is None and self.results and time.time() - self.checked > 2:
            with self.lock:
                self.checked = time.time()
                newest = self.results.newest_log()
                if newest and newest != self.tail.path:
                    self.tail = LogTail(newest)
        return self.tail


def make_handler(holder: Holder):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):  # quiet
            pass

        def _json(self, obj, code=200):
            body = json.dumps(obj, default=str).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            url = urlparse(self.path)
            tail = holder.current()
            tail.poll()
            if url.path == "/":
                body = PAGE.encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; "
                                 "script-src 'unsafe-inline'; font-src data:; img-src data:")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif url.path == "/api/summary":
                follows_run = holder.fixed is None and tail.path.name == "audit.jsonl"
                self._json({**tail.summary(), "source": str(tail.path),
                            "run": run_name(tail.path.parent.parent.name) if follows_run else "",
                            "run_started": tail.path.parent.name if follows_run else ""})
            elif url.path == "/api/results":
                self._json(holder.results.collect() if holder.results else {"groups": []})
            elif url.path == "/api/records":
                after = int(parse_qs(url.query).get("after", ["-1"])[0])
                self._json(tail.since(after))
            elif url.path == "/api/verify":
                self._json(verify_state(tail.path))
            else:
                self._json({"error": "not found"}, 404)

    return Handler


def snapshot(log: Path, out: Path) -> None:
    """One self-contained HTML file with the log, its summary and the verification result embedded."""
    tail = LogTail(log)
    tail.poll()
    state = verify_state(log)
    data = {
        "records": tail.records[-5000:],
        "summary": tail.summary(),
        "verify": {**state, "source": log.name},
        "generated": audit.now_iso(),
    }
    blob = json.dumps(data, default=str).replace("</", "<\\/")
    page = PAGE.replace("<script>", f"<script>window.__KRYPTONITE_SNAPSHOT__ = {blob};</script>\n<script>", 1)
    out.write_text(page, encoding="utf-8")
    print(f"snapshot: {out} ({len(tail.records)} records, integrity state {state['state']})")


def serve(log: Path | None, host: str = "127.0.0.1", port: int = 8300, evidence: list[Path] | None = None) -> None:
    holder = Holder(log, list(evidence or []))
    server = ThreadingHTTPServer((host, port), make_handler(holder))
    where = f"log {log}" if log else "following the newest run in " + ", ".join(str(e) for e in evidence or [])
    print(f"Kryptonite SOC dashboard: http://{host}:{port}  ({where})", flush=True)
    server.serve_forever()


def _page() -> str:
    """The page with its typeface embedded (Source Sans 3, SIL OFL 1.1, see fonts/OFL.txt),
    so the live view and the offline snapshot render the same with no network access."""
    import base64

    here = Path(__file__).parent
    faces = []
    for family, name in (("Source Sans 3", "source-sans-3"),):
        font = here / "fonts" / f"{name}.woff2"
        if font.exists():
            b64 = base64.b64encode(font.read_bytes()).decode()
            faces.append(f"@font-face {{ font-family: '{family}'; font-weight: 200 800; font-display: swap; "
                         f"src: url(data:font/woff2;base64,{b64}) format('woff2'); }}")
    return (here / "dashboard.html").read_text(encoding="utf-8").replace("/*FONTS*/", "\n  ".join(faces), 1)


PAGE = _page()
