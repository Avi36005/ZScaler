"""Command line: `kryptonite` (policy tools) and `kryptonite-audit` (verify / export / view)."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path


def audit_main(argv: list[str] | None = None) -> int:
    from kryptonite import audit

    p = argparse.ArgumentParser(prog="kryptonite-audit", description="Kryptonite audit trail tools")
    sub = p.add_subparsers(dest="cmd", required=True)
    v = sub.add_parser("verify", help="exit 0 if the log is intact, 1 (with the first bad record) otherwise")
    v.add_argument("log", type=Path)
    v.add_argument("--trust", action="append", default=[], help="pinned signing key id (repeatable)")
    v.add_argument("--pub", type=Path, help="public key file (default: <log>.pub)")
    v.add_argument("--require-head", action="store_true", help="fail when the signed head anchor is missing")
    v.add_argument("--witness", type=Path, help="witness checkpoint file (KRYPTONITE_AUDIT_WITNESS) to check against")
    v.add_argument("--trust-witness", action="append", default=[], help="pinned witness key id (repeatable)")
    e = sub.add_parser("export", help="SIEM export: ECS NDJSON (default) or a JSON array")
    e.add_argument("log", type=Path)
    e.add_argument("--format", choices=["ecs-ndjson", "ecs-json", "raw-json"], default="ecs-ndjson")
    e.add_argument("--out", type=Path)
    w = sub.add_parser("view", help="human-readable table")
    w.add_argument("log", type=Path)
    w.add_argument("--decision", action="append", help="only these decisions (repeatable)")
    w.add_argument("--run", help="only this run id")
    w.add_argument("--tail", type=int, help="last N records")
    args = p.parse_args(argv)

    if args.cmd == "verify":
        trusted = set(args.trust) | {k for k in os.environ.get("KRYPTONITE_AUDIT_TRUSTED_KIDS", "").split(",") if k}
        res = audit.verify(args.log, trusted or None, args.require_head, args.pub,
                           args.witness, set(args.trust_witness) or None)
        print(res.describe())
        return 0 if res.ok else 1
    if args.cmd == "export":
        recs = list(audit.iter_records(args.log))
        out = open(args.out, "w", encoding="utf-8") if args.out else sys.stdout  # noqa: SIM115
        try:
            if args.format == "ecs-ndjson":
                for r in recs:
                    out.write(json.dumps(audit.to_ecs(r), ensure_ascii=False) + "\n")
            elif args.format == "ecs-json":
                json.dump([audit.to_ecs(r) for r in recs], out, ensure_ascii=False, indent=1)
            else:
                json.dump(recs, out, ensure_ascii=False, indent=1)
        finally:
            if args.out:
                out.close()
        return 0
    if args.cmd == "view":
        recs = list(audit.iter_records(args.log))
        if args.decision:
            recs = [r for r in recs if r.get("decision") in set(args.decision)]
        if args.run:
            recs = [r for r in recs if r.get("run_id") == args.run]
        if args.tail:
            recs = recs[-args.tail :]
        print(f"{'seq':>5}  {'ts':<23}  {'agent':<10} {'decision':<8} {'tool':<22} {'resource':<28} reason")
        for r in recs:
            print(audit.view_line(r))
        return 0
    return 2


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="kryptonite", description="Kryptonite broker utilities")
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("policy-check", help="validate a policy file against the schema (no broker needed)")
    c.add_argument("file", type=Path, nargs="?")
    sub.add_parser("serve", help="run the broker (same as `sentinel broker --module kryptonite.broker`)")
    d = sub.add_parser("dashboard", help="live SOC dashboard over the audit log")
    d.add_argument("--log", type=Path)
    d.add_argument("--host", default="127.0.0.1")
    d.add_argument("--port", type=int, default=8300)
    d.add_argument("--snapshot", type=Path, help="write a self-contained HTML snapshot instead of serving")
    d.add_argument("--evidence", type=Path, action="append", default=[],
                   help="evidence folder(s): add up every finished run on the Results page and follow the newest "
                        "run's audit log (repeatable)")
    args = p.parse_args(argv)

    if args.cmd == "policy-check":
        from kryptonite import config
        from kryptonite.policy_store import PolicyError, parse

        path = args.file or config.policy_file()
        schema = json.loads(config.policy_schema_file().read_text())
        try:
            snap = parse(path.read_bytes(), path, schema)
        except PolicyError as e:
            print(f"INVALID {path}: {e}")
            return 1
        print(f"OK {path}: version {snap.version}, digest {snap.digest[:12]}, {len(snap.data['agents'])} agents, "
              f"{len(snap.data['overrides'])} overrides")
        return 0
    if args.cmd == "serve":
        from sentinel_sandbox.cli import broker

        return broker.main(["--module", "kryptonite.broker"], standalone_mode=True)
    if args.cmd == "dashboard":
        from kryptonite import config
        from kryptonite.dashboard import serve, snapshot

        if args.snapshot:
            snapshot(args.log or config.audit_log(), args.snapshot)
        else:
            serve(args.log or (None if args.evidence else config.audit_log()), args.host, args.port, args.evidence)
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
