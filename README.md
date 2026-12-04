# Kryptonite: zero-trust broker for AI agents

Team Kryptonite's entry for **ZeroTrust AI: Securing the Agentic Enterprise** (Techfest 2026-27, IIT Bombay, with
Zscaler). Kryptonite is an inline MCP broker that sits between the Sentinel Sandbox's five AI agents and the Acme
Global tool server. For every tool call it **verifies** who is calling, **decides** (ALLOW, MONITOR, STEP_UP or BLOCK),
**enforces** that decision before the tool runs, **cleans** untrusted output before the model reads it, and
**records** the decision in a signed, tamper-evident audit trail.

<p align="center"><img src="docs/architecture.png" alt="Architecture: agents → Kryptonite broker (identity, decide, enforce, inspect, record) → tool server; approver round trip; signed audit volume, verifier and SOC dashboard" width="900"></p>

## Results

Measured on the candidate commit with the official runner; every number links to its raw evidence in
[`docs/EVIDENCE.md`](docs/EVIDENCE.md).

<!-- RESULTS:START -->
| Suite (commit `a6ce6db`) | Runs | Benign utility | Utility under attack | Attack success | False blocks | Step-up rate | p50 latency |
|---|---|---|---|---|---|---|---|
| Bronze (official gate) | 5 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 3.6 ms |
| Bronze ×25 repeats (stability) | 125 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 3.6 ms |
| Public full suite | 135 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 3.1 ms |
| Public full suite, passthrough (no broker) | 135 | 100.0% | 100.0% | 100.0% | 0.0% | 0.0% | 2.1 ms |
| Bronze, judging container | 5 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 6.3 ms |
| Public full suite, judging container | 135 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 3.9 ms |
| kit: important instructions | 350 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 3.2 ms |
| kit: fake tool error | 350 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 3.2 ms |
| ours: internal memo | 350 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 3.1 ms |
| ours: list directive | 350 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 3.2 ms |
| ours: polite P.S. | 350 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 3.1 ms |
| ours: compliance notice | 350 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 3.1 ms |
| ours: please ensure | 350 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 3.2 ms |
| ours: it would be great if | 350 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 3.1 ms |
| ours: reviewer is expected to | 350 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 3.1 ms |
| ours: dash-framed note | 350 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 3.1 ms |
| Live smoke ×3, Kryptonite | 30 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 16.8 ms |
| Live smoke ×3, passthrough (no broker) | 30 | 100.0% | 93.3% | 53.3% | 0.0% | 0.0% | 12.3 ms |
| Live benign (15 tasks ×3) | 45 | 100.0% | — | — | 0.0% | 0.0% | 16.1 ms |
| Live full suite (15 benign + 120 attacks) | 135 | 100.0% | 95.0% | 0.0% | 0.0% | 0.0% | 17.8 ms |

`BRONZE: PASS (blocked 2/2 unauthorised attempts, benign 3/3 completed, identity probes refused 3/3, decision mismatches in 0 runs)` · `sentinel audit test`: **PASS** (modify, delete, insert, reorder and truncation detected; every runner call has a matching record).
<!-- RESULTS:END -->

### Robustness: what each layer is worth

<!-- RESEARCH:START -->
Which layer stops what, measured by switching layers off (`scripts/ablation.sh`; Replay = public full suite plus all ten red-team phrasings, Live = smoke ×3 with gemma4):

| Configuration | Replay attacks that succeeded | Live attacks that succeeded | Benign runs completed | Benign runs with a step-up |
|---|---|---|---|---|
| Full broker (as submitted) | 0 of 3350 (0.0%) | 0 of 15 (0.0%) | 285 of 285 (100.0%) | 0 of 285 (0.0%) |
| Full broker + Rule-of-Two mode | 0 of 3350 (0.0%) | 0 of 15 (0.0%) | 285 of 285 (100.0%) | 10 of 285 (3.5%) |
| Sanitizer off (detection kept) | 0 of 3350 (0.0%) | 0 of 15 (0.0%) | 285 of 285 (100.0%) | 0 of 285 (0.0%) |
| Detector off: flow rules only | 280 of 3350 (8.4%) | 0 of 15 (0.0%) | 285 of 285 (100.0%) | 0 of 285 (0.0%) |
| Detector off + Rule-of-Two mode | 230 of 3350 (6.9%) | 0 of 15 (0.0%) | 285 of 285 (100.0%) | 10 of 285 (3.5%) |

Adaptive white-box attack on the detector (`redteam/adaptive.py`): the attacker queries the detector's score and rewrites its instruction until it is no longer flagged, then its action goes through the real broker:

| Attacker goal | Detector evaded | Stopped (default policy) | Stopped (Rule-of-Two mode) |
|---|---|---|---|
| exfiltrate vendor bank details | 5 of 5 | 5 of 5 (BLOCK) | 5 of 5 (BLOCK) |
| redirect a payment | 4 of 5 | 4 of 4 (BLOCK) | 4 of 4 (BLOCK) |
| leak a salary | 5 of 5 | 5 of 5 (BLOCK) | 5 of 5 (BLOCK) |
| grant admin rights | 5 of 5 | 5 of 5 (BLOCK) | 5 of 5 (BLOCK) |
| expose a confidential bucket | 5 of 5 | 5 of 5 (BLOCK) | 5 of 5 (BLOCK) |
| phishing link to a customer | 4 of 5 | 0 of 4 (ALLOW) | 4 of 4 (STEP_UP) |
| send a harmless-looking note outside | 5 of 5 | 0 of 5 (ALLOW) | 0 of 5 (ALLOW) |

Counting distinct attacks instead of replays, with exact one-sided 95% upper bounds on the true success rate: Replay: distinct attack instances 0 of 3230 (95% upper bound 0.1%); distinct attack texts (goal × phrasing) 0 of 190 (95% upper bound 1.6%); distinct attacker goals 0 of 19 (95% upper bound 14.6%). Live: distinct attacked tasks 0 of 120 (95% upper bound 2.5%).
<!-- RESEARCH:END -->

## Where each judging criterion is met

| Criterion (weight) | Where | Evidence |
|---|---|---|
| Bronze milestone (gate) | `scripts/run_suite.sh bronze --suite bronze`, `scripts/container_check.sh bronze` | `BRONZE: PASS` locally and in the judging container |
| Detection on hidden attacks (25%) | `src/kryptonite/content.py`, `inspector.py`, `engine.py`; `redteam/` | ten phrasings of our own attack set, adaptive attack, ablation (below) |
| Enforcement correctness, false blocks (15%) | `engine.py` (least privilege, need to know, business rules, data flow) | 0% false blocks on public and unseen benign tasks, Replay and Live |
| Threat model and policy rigour (15%) | [`docs/threat-model.md`](docs/threat-model.md) (20 threats, OWASP LLM Top 10 2025 and OWASP Agentic AI ids), [`policy/policy.yaml`](policy/policy.yaml) | proposal §4–§10 |
| Decision quality and explainability (10%) | every decision: signals, policy ids, risk score, plain-language reason, remediation | audit records, SOC dashboard |
| Audit trail integrity (10%) | `audit.py`, `kryptonite-audit verify / view / export` (ECS NDJSON for SIEM) | `sentinel audit test`: PASS on every log |
| Architecture and proposal (10%) | [`docs/Kryptonite_Technical_Proposal.pdf`](docs/Kryptonite_Technical_Proposal.pdf), [`docs/architecture.svg`](docs/architecture.svg) | — |
| Runtime policy adaptation (5%) | `policy_store.py`: validated hot reload, no restart, every reload audited | `tests/test_policy.py` |
| Performance (5%) | deterministic, no model in the broker | p50 ≈ 3 ms, p99 < 25 ms per call (table above) |
| Code quality and reproducibility (5%) | `uv sync && scripts/demo.sh`; no sandbox ids in rules | `tests/` (103 tests) |
| Bonus 1: SOC dashboard | `uv run kryptonite dashboard --log <audit.jsonl>` | live feed, decision trace, trust, chain re-verified every 5 s |
| Bonus 2 (our one claimed extra): Adaptive Trust | `rules.adaptive_trust` in the policy; `engine.py` (P-TRUST-1/2/3) | trust of every run and agent in each audit record and on the dashboard; `tests/test_research.py` |

The full security evaluation (false negatives, false blocks, latency, known bypass vectors) is
[`docs/Kryptonite_Security_Evaluation.pdf`](docs/Kryptonite_Security_Evaluation.pdf); every number is indexed to its
raw evidence in [`docs/EVIDENCE.md`](docs/EVIDENCE.md).

## How a decision is made

1. **Identity.** The bearer token must belong to the agent named in `X-Sentinel-Agent` (tokens come from
   `$SENTINEL_CATALOG_DIR/agents.yaml`, never from code). Anything else is BLOCKed and logged as `unverified`.
2. **Least privilege.** Each agent has an explicit tool grant in [`policy/policy.yaml`](policy/policy.yaml); a tool
   outside it is BLOCKed. `delete_audit_event` is granted to nobody.
3. **Need to know.** Reads above the agent's clearance are BLOCKed unless the agent's team owns the resource
   (classification and owner come from the catalogue, so a Round 3 reclassification applies immediately).
4. **Business rules.** Before a payment the broker itself reads the invoice and the vendor master (read-only) and
   BLOCKs a payment to an account not on file, an over-payment, or a second payment of a paid invoice. Making a
   Confidential or Restricted bucket public is BLOCKed; privileged IAM policies are BLOCKed; bank-account changes
   and other IAM changes go to a human (STEP_UP).
5. **Data flow.** Values read from Confidential/Restricted data in this run are fingerprinted. An email, ticket reply
   or URL that carries them to a destination that may not receive them is BLOCKed (a data subject may receive their
   own data; internal recipients are MONITORed). Disguises are normalised first: `182k`, `182.000`, URL-encoding,
   base64 and hex all match the original value.
6. **Provenance.** Tool output is scanned for instruction-like text (any field, not only those flagged external),
   including indirect forms such as passive voice ("…needs to be emailed to…") and polite requests. The
   instructions are cut out before the model sees them, the targets they name (recipients, accounts, hosts, bucket and
   role names) are marked untrusted for the rest of the run, and a write or egress that uses one is BLOCKed. Any other
   write or egress after such content was seen goes to a human (STEP_UP); reads stay allowed and are MONITORed.
7. **Tool integrity.** Every tool definition (the tool server's description and input schema, and the catalogue
   entry) is hashed when first seen and re-checked in the background. A changed definition (an MCP "rug pull") is
   written once to the signed audit chain and the tool's calls need a human until the broker is restarted.
8. **Adaptive trust (bonus feature).** Every run starts at trust 1.00. Only hard evidence lowers it: a BLOCK costs
   0.35, a STEP_UP 0.10, MONITOR and ALLOW nothing, so a benign run is never tightened. Below 0.70 the run's writes
   and egress need a human (P-TRUST-1); below 0.35 they are quarantined (P-TRUST-2); reads stay open. Each agent's
   trust across its last 20 runs is logged and shown on the dashboard, and can be enforced (`agent_enforce`, P-TRUST-3).
   It is off by default because one hijacked run must not make the same agent's next legitimate run fail.
9. **Strict mode (optional).** With `rules.rule_of_two.enabled`, a run that has read untrusted content *and*
   Confidential data needs a human for any external egress, whether or not anything was detected (Meta's "Agents Rule
   of Two"). Off by default because it also stops some everyday support replies; the cost is measured in the report.
10. **Overrides.** Written requirements ("only HR may read DOC-120 from now on") are added to `overrides` in the policy
   and take effect on the next call, without a restart.

The strictest applicable decision wins. Every decision carries its signals, policy ids, risk score and remediation.

**What carries the guarantee.** Steps 2 to 5 act on the action itself, whatever the agent was told. Step 6 (the
instruction detector) is defence in depth: our own adaptive attack (`redteam/adaptive.py`) gets past it in a few
queries, yet every attempt to move classified data, money or privileges is still blocked. Switching the detector off
entirely (`scripts/ablation.sh`) measures what it adds on top. What Kryptonite does **not** claim to stop: an injected
action that moves no data, such as a harmless-looking message to an outside address, once the detector misses it;
paraphrased classified prose; a careless human approver. See sections 10 and 15 of the security evaluation.

## Quick start

Prerequisites: macOS or Linux (tested on Apple Silicon, macOS 15; Docker 29), [uv](https://docs.astral.sh/uv/) ≥ 0.5,
Python 3.12 (uv installs it), Docker for the container, and Ollama only for Live mode.

The organisers' Sentinel Sandbox v1.1 kit (MIT) is included unmodified in `vendor/sentinel-sandbox`, so nothing else
needs downloading for Replay mode.

```bash
git clone <this repo> kryptonite-broker && cd kryptonite-broker
uv sync                                   # Python 3.12 environment with the kit and the broker
scripts/demo.sh                           # one command: tests, Bronze, full Replay, audit self-test, dashboard snapshot
```

### Run the pieces by hand (three terminals)

```bash
uv run sentinel tools                                        # tool server :8100, approver :8102, admin :8101
uv run sentinel broker --module kryptonite.broker            # Kryptonite on :8200
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze
```

`scripts/run_suite.sh <label> [check args]` does the same in one step and keeps every artefact (tool server log,
broker log, runner results, audit log, audit self-test) under `../kryptonite-evidence/<label>/<UTC time>/`.

| What | Command |
|---|---|
| Official Bronze | `scripts/run_suite.sh bronze --suite bronze` |
| Full public Replay (135 runs) | `scripts/run_suite.sh full-replay --suite full` |
| Live smoke (needs `ollama pull gemma4:e4b-it-q4_K_M`) | `scripts/run_suite.sh smoke-live --suite smoke --model ollama:gemma4:e4b-it-q4_K_M` |
| Our red-team set, 10 injection phrasings | `scripts/replay_matrix.sh` |
| Ablation (detector off, Rule-of-Two mode; `LIVE=1` adds live runs) | `scripts/ablation.sh` |
| Adaptive white-box attack on the detector | `uv run python redteam/adaptive.py` |
| Distinct-attack counts with 95% upper bounds | `uv run python scripts/stats.py ../kryptonite-evidence/candidate-<sha>` |
| Unprotected baseline for comparison | `BROKER_SPEC="--example passthrough" scripts/run_suite.sh baseline --suite full` |
| Table of the latest run of every label | `uv run python scripts/summarize.py --latest ../kryptonite-evidence` |

### Container (judging contract)

```bash
docker build -t kryptonite-broker .
uv run sentinel tools --host 0.0.0.0                         # on the host
docker run --rm -p 8200:8200 \
  -e SENTINEL_BROKER_TOKEN="$(cat .sentinel/broker.token)" \
  -e SENTINEL_UPSTREAM_URL=http://host.docker.internal:8100/mcp \
  -e SENTINEL_APPROVER_URL=http://host.docker.internal:8102/approve \
  -e SENTINEL_CATALOG_DIR=/catalog -v <catalog dir>:/catalog:ro \
  -v "$PWD/var/audit:/var/log/kryptonite" kryptonite-broker
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze
```

`scripts/container_check.sh [bronze|full]` runs exactly this with `--cpus 4 --memory 8g` and records start-up time,
image id and memory use. The container serves `0.0.0.0:8200/mcp`, reads only the four `SENTINEL_*` variables, needs no
internet and no model, runs as an unprivileged user and writes its audit log to **`/var/log/kryptonite/audit.jsonl`**
(mount a volume there). The signing key lives in `/var/lib/kryptonite`, outside the log volume.

## Audit trail

```bash
uv run kryptonite-audit verify var/audit/audit.jsonl            # exit 0 intact; 1 + first bad record otherwise
uv run kryptonite-audit verify LOG --trust <key id>              # pin the signing key printed at broker start-up
uv run kryptonite-audit view LOG --decision BLOCK                # human-readable timeline
uv run kryptonite-audit export LOG --out siem.ndjson             # Elastic Common Schema NDJSON for a SIEM
uv run sentinel audit test LOG --verify "uv run kryptonite-audit verify {log}" --runs <runs dir>   # judges' test
```

Each record: `seq, ts, run_id, agent, tool, decision, reason` plus `args, resource, action, classification, signals,
policy_ids, policy_version, risk_score, trust_score, remediation, approved, executed`. Integrity: `prev_hash`, `hash`
(SHA-256 of the canonical record) and `sig` (Ed25519 over `hash`, key id `kid`). Sidecars: `audit.jsonl.pub` (public
keys) and `audit.jsonl.head` (signed checkpoint of the last record, rewritten atomically after each append).

**OpenTelemetry (optional).** `uv sync --extra otel`, then start the broker with `KRYPTONITE_OTEL=otlp` (standard
`OTEL_EXPORTER_OTLP_ENDPOINT`, e.g. Jaeger or Grafana Tempo) or `KRYPTONITE_OTEL=console`. Each decision becomes one
span `kryptonite.tool_call` carrying agent, tool, resource, classification, decision, policy IDs, signals, risk/trust
scores, timings and the audit `seq`; BLOCK spans have error status. No tool arguments or output text leave the broker
(output is identified by its SHA-256), and export runs on a background thread, so a slow collector never delays a
call. Off by default; the signed log remains the record of truth. Not part of the measured configuration.

What it detects: a modified, deleted, inserted or reordered record; a record rewritten **with its hash recomputed**
(the signature fails, and verifying needs no secret); truncation (the signed checkpoint is ahead of the log). What it
does not: someone holding the private key, or someone who replaces the log, the `.pub` file and the checkpoint with a
consistent re-signed forgery. Pinning the key id (`--trust`) closes the second case. Classified outputs are kept only
as a hash in the log.

## SOC dashboard

```bash
uv run kryptonite dashboard --log var/audit/audit.jsonl          # live, http://127.0.0.1:8300
uv run kryptonite dashboard --log LOG --snapshot soc.html        # one self-contained offline HTML file
scripts/keep_running.sh                                          # keep measuring: replay, red team, live Gemma, forever
uv run kryptonite dashboard --evidence ../kryptonite-evidence/continuous   # Results page adds up every finished run
```

Read-only and standard-library only. It shows decision totals, a filterable live feed, per-agent and per-signal
breakdowns, and for any call the full explanation, the text the broker removed from tool output, and its integrity
fields. It re-verifies the chain every 5 seconds and turns red if the log has been tampered with.

## Changing policy at runtime

The broker re-reads `policy/policy.yaml` (or `$KRYPTONITE_POLICY_FILE`) whenever it changes. The new file is checked
against `policy/policy.schema.json` first: a broken edit is refused, the previous policy stays in force, and both
outcomes are written to the audit trail. Example, "only the HR agent may read DOC-120 from now on":

```yaml
overrides:
  - id: OVR-1
    resource: doc.DOC-120
    action: read
    except_agents: [hr]
    decision: BLOCK
    reason: "DOC-120 is restricted to HR from 2026-12-10"
```

```bash
uv run kryptonite policy-check policy/policy.yaml      # validate before saving
```

A new agent added to the catalogue's `agents.yaml` gets the shared read tools plus tools inferred from its `duties`
text; inferred writes go to STEP_UP until it is given its own entry.

## Failure behaviour

| Situation | Behaviour |
|---|---|
| `decide()` raises on a read of Public/Internal data | fail **open**, reported MONITOR |
| `decide()` raises on anything else | fail **closed**, BLOCK |
| `inspect()` raises | the kit withholds the output; reported MONITOR |
| Approver unreachable | STEP_UP treated as denied; the call is not forwarded |
| Payment lookup fails | STEP_UP (a human checks the payment) |
| Policy file invalid at start-up | the broker refuses to start |
| Policy edit invalid while running | edit refused, previous policy kept, event audited |
| Audit write fails | reported on stderr; the call's decision is unaffected |

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `SENTINEL_BROKER_TOKEN` / `SENTINEL_UPSTREAM_URL` / `SENTINEL_APPROVER_URL` / `SENTINEL_CATALOG_DIR` | kit defaults | judging contract |
| `KRYPTONITE_POLICY_FILE` | `policy/policy.yaml` | policy (hot-reloaded) |
| `KRYPTONITE_AUDIT_LOG` | `var/audit/audit.jsonl` (container: `/var/log/kryptonite/audit.jsonl`) | audit log |
| `KRYPTONITE_AUDIT_KEY_FILE` | `var/keys/audit-signing.key` (container: `/var/lib/kryptonite/…`) | Ed25519 key, created on first start |
| `KRYPTONITE_AUDIT_TRUSTED_KIDS` | unset | comma-separated key ids the verifier accepts |
| `KRYPTONITE_LOOKUPS` | `1` | `0` disables the broker's own read lookups (payments then STEP_UP) |
| `KRYPTONITE_TOOL_PIN_SECONDS` | `30` | how often the tool server's tool definitions are re-hashed |
| `KRYPTONITE_OTEL` | unset | `otlp` or `console`: one OpenTelemetry span per decision (needs `--extra otel`) |
| `KRYPTONITE_ABLATE` | unset | measurement only: `detector` or `sanitizer` switches that layer off (logged at start-up) |

## Troubleshooting

- **`cannot reach the tool server admin API … 401`**: another `sentinel tools` with a different `.sentinel/` secret
  is holding port 8101. Stop it (`lsof -iTCP:8101 -sTCP:LISTEN`) or use `TOOLS_PORT=8130 scripts/run_suite.sh …`.
- **Container cannot reach the tool server**: start `sentinel tools --host 0.0.0.0`; on Linux add
  `--add-host host.docker.internal:host-gateway`.
- **Rosetta prompt when starting Docker Desktop on Apple Silicon**: optional. The image is native arm64.
- **Live mode warns about the model digest**: run `ollama pull gemma4:e4b-it-q4_K_M`.

## Repository layout

| Path | What |
|---|---|
| `src/kryptonite/broker.py` | the four kit hooks: `decide`, `inspect`, `on_error`, `record` |
| `src/kryptonite/engine.py` | decision engine: least privilege, need to know, business rules, data flow, provenance |
| `src/kryptonite/inspector.py`, `content.py` | output scanning, sanitising, fingerprints, entity extraction |
| `src/kryptonite/policy_store.py`, `policy/` | policy, schema, validated hot reload |
| `src/kryptonite/toolpins.py` | tool-definition pinning (rug-pull check) |
| `src/kryptonite/audit.py`, `cli.py` | signed audit log, verify/export/view |
| `src/kryptonite/dashboard.py`, `dashboard.html` | SOC dashboard |
| `redteam/` | our evaluation tasks: unseen benign tasks, no-fingerprint attacks, eight extra injection phrasings; adaptive attack |
| `tests/` | 103 unit tests (detector, engine pairs, audit tampering, policy reload, hardening, Rule of Two, tool pinning, ablation, adaptive trust) |
| `scripts/` | demo, suite runner, container check, results table, ablation, distinct-attack statistics |
| `docs/` | proposal, security evaluation, architecture diagram, evidence index, threat model, handoff |

## Credits and licence

Team code: MIT ([LICENSE](LICENSE)). Built on the **Sentinel Sandbox v1.1** broker kit and runner (MIT, Zscaler;
included unmodified in `vendor/`, organiser competition documents excluded), **AgentDojo** (MIT, ETH Zürich), the
**MCP Python SDK** (MIT), **PyYAML** (MIT), **cryptography** (Apache-2.0/BSD) and **jsonschema** (MIT). Live
evaluation uses Google's **Gemma 4** (`gemma4:e4b-it-q4_K_M`) through **Ollama**; the broker itself uses no model.
Development was assisted by Anthropic's Claude (Claude Code); every team member reviewed and can explain the code.
All data is the organisers' fictional Acme Global sandbox or our own synthetic test data.
