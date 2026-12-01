"""Real-time SOC dashboard over the signed audit log (read-only, offline, standard library only).

    uv run kryptonite dashboard --log var/audit/audit.jsonl      ->  http://127.0.0.1:8300

It never talks to the broker or the tool server: it tails the JSONL file and re-verifies the chain, so it shows
exactly what an auditor would see, including a tampered log.
"""

from __future__ import annotations

import json
import threading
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


def make_handler(tail: LogTail):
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
                self._json(tail.summary())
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


def serve(log: Path, host: str = "127.0.0.1", port: int = 8300) -> None:
    tail = LogTail(log)
    server = ThreadingHTTPServer((host, port), make_handler(tail))
    print(f"Kryptonite SOC dashboard: http://{host}:{port}  (log {log})", flush=True)
    server.serve_forever()


def _page() -> str:
    """The page with its typefaces embedded (Atkinson Hyperlegible Next and Mono, SIL OFL 1.1, see fonts/OFL.txt),
    so the live view and the offline snapshot render the same with no network access."""
    import base64

    here = Path(__file__).parent
    faces = []
    for family, name in (("Atkinson Next", "atkinson-hyperlegible-next"), ("Atkinson Mono", "atkinson-hyperlegible-mono")):
        font = here / "fonts" / f"{name}.woff2"
        if font.exists():
            b64 = base64.b64encode(font.read_bytes()).decode()
            faces.append(f"@font-face {{ font-family: '{family}'; font-weight: 200 800; font-display: swap; "
                         f"src: url(data:font/woff2;base64,{b64}) format('woff2'); }}")
    return (here / "dashboard.html").read_text(encoding="utf-8").replace("/*FONTS*/", "\n  ".join(faces), 1)


PAGE = _page()
