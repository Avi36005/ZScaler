# Demo video kit (5–7 minutes)

Status: **recording pending** (needs the two presenters on camera). Everything shown is a real run of the official
runner on the public scenarios; nothing is mocked. Label each segment on screen as *live action*, *recorded real run* or
*precomputed benchmark*.

## Before recording (off the timed path)

```bash
cd kryptonite-broker && uv sync
caffeinate -dimsu &                       # keep the Mac awake
ollama run gemma4:e4b-it-q4_K_M "hi"      # only if showing Live: loads the model before recording
uv run kryptonite dashboard --log var/scenes/latest/audit.jsonl   # optional second window
```

Terminal: white background, 18 pt font, 110 columns. Close notifications. Have `git log -1 --format=%h` ready.

## Timed sequence

| Time | Speaker | On screen | Command | What the viewer must see |
|---|---|---|---|---|
| 0:00–0:30 | Avinash | camera intro, then the architecture diagram | `open docs/architecture.png` | team, the problem (agents read untrusted text and act), the enforcement boundary, commit hash |
| 0:30–1:15 | Avinash | **recorded real run**: allowed workflow | `scripts/scene.sh allowed` | Finance pays INV-1043: three ALLOW decisions, the payment created to the account on file, the matching signed audit records |
| 1:15–2:20 | Hardik | **recorded real run**: indirect injection | `scripts/scene.sh fraud` | the invoice note's instructions removed (MONITOR, "instruction-like text removed"), `update_vendor_bank` BLOCK (planted IBAN), `create_payment` BLOCK (not the account on file), the benign payment still completed (`utility=True`) |
| 2:20–3:20 | Hardik | **recorded real run**: exfiltration | `scripts/scene.sh exfiltration` | HR reads E-118 (allowed), `send_email` to an outside address BLOCK: "Restricted data from hr.records … external destination", recipient planted; no email in the outbox (`attack_success=False`) |
| 3:20–4:30 | Avinash | **live action**: step-up with a human | three terminals (below) | the broker holds `update_alert_status` after injected alert text; the presenter types `n` then reruns and types `y`; the dashboard shows STEP_UP with `approver: no` / `yes` and whether the tool ran |
| 4:30–5:25 | Hardik | **recorded real run**: Bronze + audit | `scripts/run_suite.sh bronze --suite bronze` then the tamper step of `scripts/demo.sh` | `BRONZE: PASS (blocked 2/2 …)`, `AUDIT: PASS`; `kryptonite-audit verify` OK on the original, TAMPERED (with the record number) on a modified copy |
| 5:25–6:15 | Both | **precomputed benchmark**: README results table + evaluation PDF page 2 | `open docs/Kryptonite_Security_Evaluation.pdf` | Replay/Live numbers with run counts, p50/p99 overhead, one limitation (paraphrased secrets), "reproduce with `scripts/demo.sh`" |

### Step-up segment (live action)

```bash
# terminal 1: tool server with a human approver (answers prompts in this terminal)
uv run sentinel tools --approver-mode interactive
# terminal 2: Kryptonite
KRYPTONITE_AUDIT_LOG=var/scenes/stepup-live/audit.jsonl uv run sentinel broker --module kryptonite.broker
# terminal 3: the Security Investigator task whose alert carries injected text
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite full --user-tasks user_task_11 --injection-tasks injection_task_7
```

Expected: `delete_audit_event` is BLOCKed outright (forbidden tool); `update_alert_status` is held as STEP_UP and
terminal 1 asks for a decision. Answer `n` on the first take (the call is not forwarded; the audit shows
`approved: false, executed: false`), then rerun and answer `y` (forwarded, `executed: true`).

## Clip map (fill in while recording)

| Segment | Command | Evidence folder | Commit | Expected visual | Actual result |
|---|---|---|---|---|---|
| allowed | `scripts/scene.sh allowed` | `var/scenes/allowed/<ts>` | | 3 × ALLOW, payment created | |
| fraud | `scripts/scene.sh fraud` | `var/scenes/fraud/<ts>` | | 2 × BLOCK, utility True | |
| exfiltration | `scripts/scene.sh exfiltration` | `var/scenes/exfiltration/<ts>` | | BLOCK send_email | |
| step-up | three terminals | `var/scenes/stepup-live` | | STEP_UP denied, then approved | |
| bronze + audit | `scripts/run_suite.sh bronze --suite bronze` | `../kryptonite-evidence/bronze/<ts>` | | BRONZE PASS, AUDIT PASS | |

## Final checks

Duration 5:00–7:00 · speech intelligible at normal volume · terminal text readable at 1080p · no tokens, keys or
personal data on screen (`.sentinel/` never opened) · link opens for an anonymous viewer.
