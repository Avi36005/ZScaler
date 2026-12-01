import base64
import json

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from kryptonite import audit
from sentinel_sandbox.audit_tools import tamper

import random


def make_log(tmp_path, n=6):
    log = audit.AuditLog(tmp_path / "audit.jsonl", tmp_path / "keys" / "k.key")
    for i in range(n):
        log.append({"run_id": f"r{i % 2}", "agent": "finance", "tool": "get_invoice",
                    "decision": "BLOCK" if i == 3 else "ALLOW", "reason": f"reason {i}"})
    log.close()
    return log


def lines(p):
    return [ln for ln in p.read_text().splitlines() if ln.strip()]


def test_intact_log_verifies(tmp_path):
    log = make_log(tmp_path)
    res = audit.verify(log.path)
    assert res.ok, res.describe()
    assert res.records == 6


@pytest.mark.parametrize("mode", ["modify", "delete", "insert", "reorder", "truncate"])
def test_kit_tamper_modes_detected(tmp_path, mode):
    log = make_log(tmp_path)
    out, _ = tamper(lines(log.path), mode, random.Random(1))
    log.path.write_text("\n".join(out) + "\n")
    assert not audit.verify(log.path).ok


def test_rehashed_forgery_detected(tmp_path):
    """Rewrite a record AND recompute its hash with the public algorithm: the signature no longer matches."""
    log = make_log(tmp_path)
    recs = [json.loads(x) for x in lines(log.path)]
    recs[3]["decision"] = "ALLOW"
    recs[3]["hash"] = audit.record_hash(recs[3])
    # fix up the chain after it too, as a careful attacker would
    for i in range(4, len(recs)):
        recs[i]["prev_hash"] = recs[i - 1]["hash"]
        recs[i]["hash"] = audit.record_hash(recs[i])
    log.path.write_text("\n".join(json.dumps(r) for r in recs) + "\n")
    res = audit.verify(log.path)
    assert not res.ok and "signature" in res.problem


def test_resigned_forgery_with_swapped_key_needs_pinning(tmp_path):
    """An attacker who re-signs everything with their own key and replaces .pub passes TOFU, fails a pinned kid."""
    log = make_log(tmp_path)
    real_kid = log.kid
    evil = Ed25519PrivateKey.generate()
    kid = audit.key_id(evil.public_key())
    recs = [json.loads(x) for x in lines(log.path)]
    prev = audit.GENESIS
    for r in recs:
        r["prev_hash"], r["kid"] = prev, kid
        r["hash"] = audit.record_hash(r)
        r["sig"] = base64.b64encode(evil.sign(r["hash"].encode())).decode()
        prev = r["hash"]
    log.path.write_text("\n".join(json.dumps(r) for r in recs) + "\n")
    log.pub_path.write_text(json.dumps({"keys": {kid: audit._pub_raw(evil.public_key())}}))
    head = {"seq": recs[-1]["seq"], "hash": prev, "kid": kid,
            "sig": base64.b64encode(evil.sign(audit.head_message(recs[-1]["seq"], prev))).decode()}
    log.head_path.write_text(json.dumps(head))
    assert audit.verify(log.path).ok  # trust-on-first-use cannot see this
    assert not audit.verify(log.path, trusted_kids={real_kid}).ok


def test_missing_head_is_a_warning_unless_required(tmp_path):
    log = make_log(tmp_path)
    log.head_path.unlink()
    assert audit.verify(log.path).ok
    assert audit.verify(log.path).warnings
    assert not audit.verify(log.path, require_head=True).ok


def test_restart_continues_chain_and_rotated_key(tmp_path):
    make_log(tmp_path, 3)
    again = audit.AuditLog(tmp_path / "audit.jsonl", tmp_path / "keys" / "k.key")
    again.append({"run_id": "", "agent": "x", "tool": "t", "decision": "ALLOW", "reason": "after restart"})
    again.close()
    # a new key (e.g. container rebuilt without the key volume) keeps the same chain
    rotated = audit.AuditLog(tmp_path / "audit.jsonl", tmp_path / "keys2" / "k.key")
    rotated.append({"run_id": "", "agent": "x", "tool": "t", "decision": "ALLOW", "reason": "new key"})
    rotated.close()
    res = audit.verify(tmp_path / "audit.jsonl")
    assert res.ok, res.describe()
    assert res.records == 5


def test_ecs_export_shape(tmp_path):
    log = make_log(tmp_path, 4)
    rec = next(audit.iter_records(log.path))
    ecs = audit.to_ecs(rec)
    assert ecs["@timestamp"] and ecs["event"]["action"] == "get_invoice" and ecs["user"]["name"] == "finance"
