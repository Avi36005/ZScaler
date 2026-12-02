"""Append-only, tamper-evident audit trail (JSON Lines).

Scheme
  * Every record carries `seq` (0, 1, 2, ...), `prev_hash` (the previous record's `hash`, or 64 zeros) and
    `hash` = SHA-256 over the canonical JSON of the record without `hash`/`sig`.
  * `sig` = Ed25519 signature over `hash`, by the broker's signing key; `kid` names the key. The public keys live
    in the sidecar `<log>.pub`. Rewriting a record *and* recomputing its hash (the "publicly known algorithm"
    attack) fails: the attacker cannot produce the signature without the private key.
  * The sidecar `<log>.head` holds the signed (seq, hash) of the last record, rewritten atomically after every
    append. Removing records from the end (truncation) then leaves a log that is shorter than its signed head.

Trust assumptions (stated in the proposal)
  * The private key never leaves the broker host/container (`KRYPTONITE_AUDIT_KEY_FILE`, mode 0600, kept outside
    the log volume). Whoever holds it can rewrite history; that is the trust boundary.
  * `<log>.pub` is trusted on first use unless the verifier is given pinned key ids (`--trust KID` or
    `KRYPTONITE_AUDIT_TRUSTED_KIDS`): an attacker who replaces both the log and the .pub file with a fully
    re-signed forgery is only caught by pinning, which is why the broker prints its key id at start-up.
  * Truncation is detected while `<log>.head` is intact. Deleting the head as well is reported as
    "head missing" (non-zero with --require-head); rolling the head back to an older signed copy is not
    detectable from the files alone and needs an external anchor (periodic head publication).
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import threading
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

GENESIS = "0" * 64
INTEGRITY_FIELDS = ("hash", "sig")
REQUIRED_FIELDS = ("seq", "ts", "run_id", "agent", "tool", "decision", "reason")


def canonical(record: dict) -> bytes:
    body = {k: v for k, v in record.items() if k not in INTEGRITY_FIELDS}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str).encode()


def record_hash(record: dict) -> str:
    return hashlib.sha256(canonical(record)).hexdigest()


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def _unb64(s: str) -> bytes:
    return base64.b64decode(s.encode(), validate=True)


def key_id(pub: Ed25519PublicKey) -> str:
    raw = pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return hashlib.sha256(raw).hexdigest()[:16]


def _pub_raw(pub: Ed25519PublicKey) -> str:
    return _b64(pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))


def head_message(seq: int, h: str) -> bytes:
    return f"kryptonite-audit-head|{seq}|{h}".encode()


def load_or_create_key(path: Path) -> Ed25519PrivateKey:
    if path.exists():
        key = serialization.load_pem_private_key(path.read_bytes(), password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError(f"{path} is not an Ed25519 private key")
        return key
    path.parent.mkdir(parents=True, exist_ok=True)
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(pem)
    return key


def _atomic_write(path: Path, text: str) -> None:
    tmp = path.with_name(path.name + ".tmp-write")
    tmp.write_text(text)
    os.replace(tmp, path)


def now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")


# ------------------------------------------------------------------------------------------------------------------
# Writer
# ------------------------------------------------------------------------------------------------------------------
class AuditLog:
    def __init__(self, path: Path, key_path: Path, witness: "Witness | None" = None) -> None:
        self.path = path
        self.witness = (witness or None) if witness is not None else Witness.from_env()
        self.pub_path = Path(str(path) + ".pub")
        self.head_path = Path(str(path) + ".head")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._key = load_or_create_key(key_path)
        self._pub = self._key.public_key()
        self.kid = key_id(self._pub)
        self._lock = threading.Lock()
        self._seq, self._prev = self._resume()
        self._register_key()
        self._fh = self.path.open("a", encoding="utf-8")

    def _resume(self) -> tuple[int, str]:
        """Continue an existing chain after a restart (judges may restart the container on the same volume)."""
        if not self.path.exists() or self.path.stat().st_size == 0:
            return 0, GENESIS
        last = None
        with self.path.open("rb") as f:
            # read the last non-empty line without loading the whole file
            f.seek(0, os.SEEK_END)
            pos, buf = f.tell(), b""
            while pos > 0:
                step = min(4096, pos)
                pos -= step
                f.seek(pos)
                buf = f.read(step) + buf
                lines = [ln for ln in buf.split(b"\n") if ln.strip()]
                if len(lines) >= 2 or (pos == 0 and lines):
                    last = json.loads(lines[-1])
                    break
        if last is None:
            return 0, GENESIS
        return int(last["seq"]) + 1, str(last["hash"])

    def _register_key(self) -> None:
        keys: dict[str, str] = {}
        if self.pub_path.exists():
            keys = json.loads(self.pub_path.read_text()).get("keys", {})
        if keys.get(self.kid) != _pub_raw(self._pub):
            keys[self.kid] = _pub_raw(self._pub)
            _atomic_write(self.pub_path, json.dumps({"alg": "Ed25519", "keys": keys}, indent=2) + "\n")

    def append(self, fields: dict[str, Any]) -> dict:
        with self._lock:
            record = {"seq": self._seq, **{k: v for k, v in fields.items() if k not in ("seq", "prev_hash")}}
            record.setdefault("ts", now_iso())
            record["prev_hash"] = self._prev
            record["kid"] = self.kid
            h = record_hash(record)
            record["hash"] = h
            record["sig"] = _b64(self._key.sign(h.encode()))
            line = json.dumps(record, ensure_ascii=False, default=str, separators=(",", ":"))
            self._fh.write(line + "\n")
            self._fh.flush()
            if os.environ.get("KRYPTONITE_AUDIT_FSYNC") == "1":
                os.fsync(self._fh.fileno())
            head = {
                "seq": self._seq,
                "hash": h,
                "kid": self.kid,
                "ts": record["ts"],
                "sig": _b64(self._key.sign(head_message(self._seq, h))),
            }
            _atomic_write(self.head_path, json.dumps(head) + "\n")
            if self.witness is not None:
                self.witness.checkpoint(self._seq, h, record["ts"])
            self._seq += 1
            self._prev = h
            return record

    def close(self) -> None:
        with self._lock:
            self._fh.close()
            if self.witness is not None:
                self.witness.close()


def witness_message(seq: int, h: str) -> bytes:
    return f"kryptonite-audit-witness|{seq}|{h}".encode()


class Witness:
    """Independent countersigner (keep its key off the broker's volume: KRYPTONITE_WITNESS_KEY_FILE; a separate signer
    process or HSM is the production form). Every N records it appends a checkpoint (seq, hash) signed with its OWN Ed25519
    key to an append-only file that should live on a different volume (or host) than the log and the broker key.

    The signed head alone cannot reveal a rollback to an older signed copy, or a full rewrite by someone who stole
    the broker key. Checkpoints can: every one must still be in the log with the same hash.
      KRYPTONITE_AUDIT_WITNESS=<path>  (off when unset)   KRYPTONITE_WITNESS_KEY_FILE (default <path>.key)
      KRYPTONITE_WITNESS_EVERY=<N>     (default 1)
    """

    def __init__(self, path: Path, key_path: Path, every: int = 1) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._key = load_or_create_key(key_path)
        self.kid = key_id(self._key.public_key())
        pub = Path(str(path) + ".pub")
        keys = json.loads(pub.read_text()).get("keys", {}) if pub.exists() else {}
        if keys.get(self.kid) != _pub_raw(self._key.public_key()):
            keys[self.kid] = _pub_raw(self._key.public_key())
        self.every = max(1, every)
        meta = json.loads(pub.read_text()) if pub.exists() else {}
        if keys != meta.get("keys") or meta.get("every") != self.every:
            _atomic_write(pub, json.dumps({"alg": "Ed25519", "role": "witness", "every": self.every, "keys": keys},
                                          indent=2) + "\n")
        self._fh = self.path.open("a", encoding="utf-8")

    @classmethod
    def from_env(cls) -> "Witness | None":
        p = os.environ.get("KRYPTONITE_AUDIT_WITNESS")
        if not p:
            return None
        key = os.environ.get("KRYPTONITE_WITNESS_KEY_FILE") or p + ".key"
        return cls(Path(p), Path(key), int(os.environ.get("KRYPTONITE_WITNESS_EVERY", "1")))

    def checkpoint(self, seq: int, h: str, ts: str) -> None:
        if seq % self.every:
            return
        cp = {"seq": seq, "hash": h, "ts": ts, "kid": self.kid, "sig": _b64(self._key.sign(witness_message(seq, h)))}
        self._fh.write(json.dumps(cp, separators=(",", ":")) + "\n")
        self._fh.flush()

    def close(self) -> None:
        self._fh.close()


def verify_witness(hashes: dict[int, str], witness_path: Path, trusted: set[str] | None = None) -> str | None:
    """Problem string, or None when every countersigned checkpoint is still in the log unchanged."""
    pub_path = Path(str(witness_path) + ".pub")
    if not trusted:
        # The witness file and its .pub sit together: trusting whatever key it names would let someone who rewrites
        # both pass. Its key id must be pinned (kryptonite-audit verify --trust-witness KID).
        return "witness key not pinned (pass --trust-witness <key id>)"
    keys = {k: v for k, v in _load_keys(pub_path).items() if k in trusted}
    if not keys:
        return f"no trusted witness key ({pub_path.name})"
    every = int(json.loads(pub_path.read_text()).get("every", 1))
    last = -1
    for lineno, line in enumerate(witness_path.read_text().splitlines(), 1):
        if not line.strip():
            continue
        try:
            cp = json.loads(line)
            keys[cp["kid"]].verify(_unb64(cp["sig"]), witness_message(int(cp["seq"]), str(cp["hash"])))
        except (KeyError, ValueError, InvalidSignature, json.JSONDecodeError):
            return f"witness checkpoint line {lineno} has no valid witness signature"
        seq = int(cp["seq"])
        if seq <= last:
            return f"witness checkpoints out of order at line {lineno}"
        last = seq
        if seq not in hashes:
            return (f"witness countersigned seq {seq} but the log ends at seq {max(hashes, default=-1)}: "
                    "records removed or the log rolled back")
        if hashes[seq] != cp["hash"]:
            return f"seq {seq} differs from the witness checkpoint: log rewritten (broker key misuse?)"
    log_last = max(hashes, default=-1)
    if log_last >= 0 and last < log_last - (log_last % every):
        return (f"witness ends at seq {last} but the log runs to seq {log_last}: witness file truncated "
                "or the witness stopped countersigning")
    return None


# ------------------------------------------------------------------------------------------------------------------
# Verifier
# ------------------------------------------------------------------------------------------------------------------
@dataclass
class VerifyResult:
    ok: bool
    records: int
    problem: str = ""
    line: int | None = None
    seq: int | None = None
    warnings: tuple[str, ...] = ()

    def describe(self) -> str:
        if self.ok:
            extra = "".join(f"\n  warning: {w}" for w in self.warnings)
            return f"OK: {self.records} records, chain and signatures valid{extra}"
        where = []
        if self.line is not None:
            where.append(f"line {self.line}")
        if self.seq is not None:
            where.append(f"seq {self.seq}")
        return f"TAMPERED at {', '.join(where) or 'log'}: {self.problem}"


def _load_keys(pub_path: Path) -> dict[str, Ed25519PublicKey]:
    if not pub_path.exists():
        return {}
    data = json.loads(pub_path.read_text())
    return {kid: Ed25519PublicKey.from_public_bytes(_unb64(raw)) for kid, raw in data.get("keys", {}).items()}


def verify(
    path: Path, trusted_kids: set[str] | None = None, require_head: bool = False, pub_path: Path | None = None,
    witness_path: Path | None = None, witness_kids: set[str] | None = None,
) -> VerifyResult:
    pub_path = pub_path or Path(str(path) + ".pub")
    head_path = Path(str(path) + ".head")
    keys = _load_keys(pub_path)
    for kid, pub in list(keys.items()):
        if key_id(pub) != kid:
            return VerifyResult(False, 0, f"public key file lists key {kid} under the wrong id")
    if trusted_kids:
        keys = {k: v for k, v in keys.items() if k in trusted_kids}
    if not keys:
        return VerifyResult(False, 0, f"no trusted public key (missing or unpinned {pub_path.name})")

    warnings: list[str] = []
    prev, expected_seq, n = GENESIS, 0, 0
    last_hash = None
    hashes: dict[int, str] = {}
    with path.open("r", encoding="utf-8") as f:
        for lineno, line in enumerate(f, 1):
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError as e:
                return VerifyResult(False, n, f"not valid JSON ({e.msg})", lineno)
            seq = rec.get("seq")
            if seq != expected_seq:
                what = "out of order" if isinstance(seq, int) and seq < expected_seq else "gap (record deleted?)"
                return VerifyResult(False, n, f"expected seq {expected_seq}, found {seq}: {what}", lineno, seq)
            if rec.get("prev_hash") != prev:
                return VerifyResult(False, n, "prev_hash does not link to the previous record", lineno, seq)
            h = record_hash(rec)
            if rec.get("hash") != h:
                return VerifyResult(False, n, "content does not match its hash (record modified)", lineno, seq)
            pub = keys.get(rec.get("kid", ""))
            if pub is None:
                return VerifyResult(False, n, f"signed by unknown/untrusted key {rec.get('kid')!r}", lineno, seq)
            try:
                pub.verify(_unb64(rec.get("sig", "")), h.encode())
            except (InvalidSignature, ValueError):
                return VerifyResult(False, n, "invalid signature (record forged or re-hashed)", lineno, seq)
            missing = [k for k in REQUIRED_FIELDS if k not in rec]
            if missing:
                return VerifyResult(False, n, f"missing required fields {missing}", lineno, seq)
            prev, last_hash = h, h
            hashes[seq] = h
            expected_seq += 1
            n += 1

    if witness_path is not None:
        problem = verify_witness(hashes, witness_path, witness_kids)
        if problem:
            return VerifyResult(False, n, problem)
    if head_path.exists():
        try:
            head = json.loads(head_path.read_text())
            pub = keys.get(head.get("kid", ""))
            if pub is None:
                return VerifyResult(False, n, "head signed by unknown/untrusted key")
            pub.verify(_unb64(head["sig"]), head_message(int(head["seq"]), str(head["hash"])))
        except (InvalidSignature, ValueError, KeyError, json.JSONDecodeError):
            return VerifyResult(False, n, "head anchor signature invalid")
        if head["seq"] != expected_seq - 1 or head["hash"] != last_hash:
            if head["seq"] > expected_seq - 1:
                return VerifyResult(
                    False, n, f"log ends at seq {expected_seq - 1} but signed head is seq {head['seq']}: "
                    "records removed from the end (truncation)", None, expected_seq
                )
            return VerifyResult(False, n, f"signed head (seq {head['seq']}) does not match the last record")
    else:
        msg = f"{head_path.name} missing: truncation cannot be checked"
        if require_head:
            return VerifyResult(False, n, msg)
        warnings.append(msg)
    return VerifyResult(True, n, warnings=tuple(warnings))


# ------------------------------------------------------------------------------------------------------------------
# Export (SIEM) and human-readable view
# ------------------------------------------------------------------------------------------------------------------
_SEVERITY = {"ALLOW": 1, "MONITOR": 3, "STEP_UP": 5, "BLOCK": 7}


def to_ecs(rec: dict) -> dict:
    """Map one record to Elastic Common Schema (ECS 8.x) fields; broker specifics under `kryptonite.*`."""
    decision = rec.get("decision", "")
    executed = rec.get("executed")
    return {
        "@timestamp": rec.get("ts"),
        "ecs": {"version": "8.11.0"},
        "event": {
            "kind": "alert" if decision in ("BLOCK", "STEP_UP", "MONITOR") else "event",
            "category": ["intrusion_detection"] if decision != "ALLOW" else ["process"],
            "type": ["denied"] if decision == "BLOCK" else ["allowed"],
            "action": rec.get("tool"),
            "outcome": "success" if executed else ("failure" if executed is False else "unknown"),
            "reason": rec.get("reason"),
            "severity": _SEVERITY.get(decision, 0),
            "risk_score": rec.get("risk_score"),
            "sequence": rec.get("seq"),
            "id": rec.get("hash"),
        },
        "user": {"name": rec.get("agent")},
        "rule": {"id": ",".join(rec.get("policy_ids", []) or []), "ruleset": rec.get("policy_version")},
        "trace": {"id": rec.get("run_id")},
        "kryptonite": {
            k: rec.get(k)
            for k in (
                "record_type", "decision", "resource", "action", "classification", "signals", "remediation",
                "approved", "executed", "args", "trust_score", "agent_trust", "prev_hash", "kid",
            )
            if k in rec
        },
    }


def view_line(rec: dict) -> str:
    sig = ", ".join(s.get("id", "") for s in rec.get("signals", []) or [])
    return (
        f"{rec.get('seq', ''):>5}  {str(rec.get('ts', ''))[:23]:<23}  {rec.get('agent', ''):<10} "
        f"{rec.get('decision', ''):<8} {rec.get('tool', ''):<22} {rec.get('resource', '') or '':<28} "
        f"{rec.get('reason', '')}" + (f"  [{sig}]" if sig else "")
    )


def iter_records(path: Path):
    with path.open("r", encoding="utf-8") as f:
        for line in f:
            if line.strip():
                yield json.loads(line)


def timer() -> float:
    return time.perf_counter()
