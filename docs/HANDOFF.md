# Shared project handoff

Location: `docs/HANDOFF.md` in the broker repository (linked from the README's layout table).

## Snapshot

| Field | Actual value |
|---|---|
| Last updated / owner | 2026-12-02 · Claude Code (solo mode, both roles) |
| Integration branch and exact revision | `main`; measured candidate `b6378cd` (evidence `kryptonite-evidence/candidate-b6378cd`); ablation measured on `b79136b` (`kryptonite-evidence/ablation-b79136b`); later commits change scripts and docs only |
| Workspace state | clean; pushed to `github.com/Avi36005/ZScaler` (private), branch `main` |
| Kit location, revision and provenance | `vendor/sentinel-sandbox`: Sentinel Sandbox v1.1 from the organisers' `sentinel-sandbox-v1.1.zip`, unmodified (organiser PDFs git-ignored) |
| Official contract inventory | `vendor/sentinel-sandbox/docs/broker-contract.md`, `audit-contract.md`, `metrics.md`; kit hooks in `broker_kit.py` |
| Shared interface definitions | kit hooks `decide/inspect/on_error/record` (`src/kryptonite/broker.py`); `Engine.evaluate(agent, tool, args, resource, action, state, snapshot) -> Evaluation` (`engine.py`); `inspect_output(...) -> InspectionResult` (`inspector.py`); `AuditLog.append(dict)` / `verify(path)` (`audit.py`) |
| Next owner / work order | team: 10 (record video), 11 (publish repo, stage Drive folder) |
| One next command | `scripts/demo.sh` in a fresh clone, then record the video with `docs/demo/DEMO_SCRIPT.md` |

## What we know

| Component / phase | State | Files | Validation performed | Remaining dependency |
|---|---|---|---|---|
| Official contract and local startup | done | `scripts/run_suite.sh` | identity probes 3/3 every run | — |
| Policy and live reload | done | `policy/`, `policy_store.py` | `tests/test_policy.py` (apply, reject, broken YAML) | — |
| MCP interception and approvals | done (kit) | `broker.py` | 0 mismatches, 0 unreported step-ups in every run | — |
| Detection and benign utility | done | `engine.py`, `inspector.py`, `content.py` | `tests/` (103), replay matrix (10 phrasings), live benign, ablation (detector off: 6 of 19 goals succeed; on: 0), adaptive attack (`redteam/adaptive.py`) | hidden set only measurable by judges |
| Audit and verification CLI | done | `audit.py`, `cli.py` | `sentinel audit test` PASS incl. truncation on every log; forgery tests | external anchoring (proposed, not built) |
| Container and official Bronze | done | `Dockerfile`, `scripts/container_check.sh` | Bronze PASS locally and in container (4 CPU / 8 GB) | judges' hardware |
| Replay / Live benchmarks | done | `scripts/measure_candidate.sh` | see `docs/EVIDENCE.md` | — |
| Reports, diagram and README | done | `docs/*.pdf`, `docs/architecture.svg`, `docs/src/` | 5 + 5 pages, A4, ≥ 11 pt, rendered and inspected | team review of wording |
| Research follow-ups | done | `toolpins.py` (rug pull, P-TOOL-1), Rule-of-Two mode (P-R2-1, off), ablation switch, `scripts/stats.py`, `redteam/adaptive.py` | unit tests; ablation and adaptive evidence | — |
| Bonus 2: Adaptive Trust | done | `engine.py` (P-TRUST-1/2/3), `rules.adaptive_trust` | unit tests; full candidate measurement | — |
| Supplementary index, OWASP mapping | done | `docs/src/supplementary.html`, `docs/threat-model.md` | built PDF, 2 pages | team check of OWASP Agentic ids |
| SOC dashboard (bonus) | done | `dashboard.py`, `dashboard.html`, `fonts/` | left filter rail, decision trace, inspector; screenshots at 1600/1200/600 px; snapshot export; forged-record XSS check | — |
| Video and Q&A | kit ready, **recording pending** | `docs/demo/` | scenes are real runs (`scripts/scene.sh`) | presenters on camera |
| Release and submission | **pending (team)** | — | — | public repo, Drive folder, portal receipt |

## At the next handoff

Highest priority: **record the 5–7 minute video** using `docs/demo/DEMO_SCRIPT.md` (expected: every segment shows the
listed decision and `utility=True`/`attack_success=False` lines).

Blocked on people, in this order: (1) verify the portal deadline and timezone; (2) review the PDFs and credits;
(3) record the video; (4) create the public GitHub repo and push the candidate commit, then tag it; (5) build the
Drive folder (`01_Technical_Proposal.pdf`, `02_Architecture.pdf`, `03_Repository.txt`, `04_Bronze_Proof/`,
`05_Demonstration.mp4`, `06_Security_Evaluation.pdf`), share as "Anyone with the link can view", verify in a private
window; (6) paste the link in the portal and keep the receipt.

Optional, needs an explicit OK: run the public red-team module of another team (MIT) against our broker as an
independent attack set (it executes third-party code, which the local safety check refused without approval).
