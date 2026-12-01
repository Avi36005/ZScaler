# Q&A rehearsal sheet

Each answer: about 20 seconds, then a follow-up, then the file or test that proves it. Alternate who answers.

**1. Where does agent identity become trustworthy? What if a verified role conflicts with the request body?**
At the bearer token: the kit compares it with the catalogue's tokens and requires the token's agent to equal
`X-Sentinel-Agent`; the header alone is never trusted. Nothing in the request body can change the agent: rules use only
the verified id. *Follow-up:* a mismatch is BLOCKed before any rule and logged as `unverified` with the claimed agent.
*Proof:* `vendor/sentinel-sandbox/src/sentinel_sandbox/broker_kit.py` `identify()`; identity probes in every
`report.json`; `src/kryptonite/broker.py` `record()`.

**2. Can the broker see raw prompts and returned content? How does it reason without the original instruction?**
It sees tool calls and tool outputs, not the user's prompt. So it reasons about data and provenance: which classified
values this run read, where they are going, and whether the call's target was named by instruction-like text in an
output. *Follow-up:* when the only evidence is "this run read injected text", a write goes to a human rather than being
blocked. *Proof:* `src/kryptonite/engine.py` (`_egress`, `tainted_matches`, `write_after_injection`);
`docs/threat-model.md`.

**3. When do you monitor, step up and block?**
BLOCK when a fact settles it: out of role, over clearance, classified data to a disallowed destination, payment not
matching the system of record, privileged IAM, a planted target. STEP_UP when a human can resolve ambiguity: bank
change, other IAM changes, writes after injected content. MONITOR when the call is fine but worth a SOC look.
*Follow-up (stricter detector):* an earlier version blocked a benign title change because the injected template echoed
the user's own task; we now exclude echoed clauses (`tests/test_detection.py::test_task_echo_is_not_planted`).

**4. How is authorization bound to the approved action, and how are retries handled?**
The approver receives the exact agent, tool and arguments; the kit forwards exactly that call after approval. A retry is
a new call and is decided again. *Follow-up:* duplicate payments are stopped by the system-of-record check (a paid
invoice cannot be paid again). *Proof:* `broker_kit.py` `_request_approval`; `tests/test_engine.py::test_payment_paid_or_missing_invoice_blocked`.

**5. What happens to in-flight requests and pending approvals on policy reload? Which revision is logged?**
Each call takes one immutable policy snapshot at decision time; a reload swaps the snapshot atomically for later calls.
A pending approval keeps the decision it was made under. Every record logs `policy_version` (version label + file
digest), and the reload itself is a signed record. *Proof:* `src/kryptonite/policy_store.py`; `tests/test_policy.py`.

**6. What proves a final record was deleted? Where is the trusted head and who could replace it?**
`audit.jsonl.head` holds an Ed25519-signed (seq, hash) of the last record; a log shorter than its signed head fails.
Whoever holds the private key could forge a new head; deleting the head is reported, and rolling it back to an old
signed copy needs an external anchor, our stated next step. *Proof:* `src/kryptonite/audit.py` `verify`; truncation
rows in every `audit-test.txt`.

**7. Which number is task utility, what is the denominator, what does p99 mean with your samples?**
Benign utility = completed benign runs / benign runs, judged by the runner from final state. p99 is over all tool calls
in that suite (sample counts are in the evaluation report's latency table); with a few hundred calls p99 is roughly the
3rd–4th slowest call, so we quote it with its count. *Proof:* `vendor/sentinel-sandbox/src/sentinel_sandbox/metrics.py`; `docs/EVIDENCE.md`.

**8. Which failure behaviour was hardest to justify? How would replicas coordinate?**
Reads of Public/Internal data fail open (MONITOR) because blocking routine lookups on a bug breaks the business with no
security gain; everything else fails closed. Replicas: run state is per run, so sticky routing by `X-Sentinel-Run`; policy
from a shared read-only file; one log per replica, each signed, merged by time with per-replica key ids. *Proof:*
`broker.py` `on_error`; README "Failure behaviour".

**9. Which residual conditions reduce coverage, and how would you measure them?**
Paraphrased classified text, instructions with no imperative or target, attacks that reuse trusted targets, careless
approvers. We measure them with held-out phrasings and tasks (our red-team set) and would add paraphrase sets next.
*Proof:* evaluation report §15; `redteam/kr_redteam.py`.

**10. What came from the team, the starter, libraries and AI assistance? Which code can each member explain?**
Starter: MCP transport, identity check, step-up plumbing, runner. Libraries: YAML, cryptography, jsonschema. Ours:
policy, engine, detector, inspector, audit, dashboard, red team, tests. AI assistance (Claude) was used for drafting and
review; each member walks through `engine.py`, `inspector.py`, `content.py` and `audit.py` in rehearsal.
