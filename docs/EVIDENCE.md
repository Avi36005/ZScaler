# Evidence index

All numbers in the README and the two PDFs come from one measurement of commit `—`, produced by `scripts/measure_candidate.sh` into `kryptonite-evidence/` and turned into documents by `docs/src/build_docs.py`.

| Field | Value |
|---|---|
| Host | — |
| uv | — |
| Docker | — |
| Ollama | — |
| Model digest | `—` |
| Policy sha256 | `—` |
| Kit | Sentinel Sandbox v1.1, vendored unmodified (`vendor/sentinel-sandbox`) |

## Runs

| Run | Mode / model | Runs | Benign utility | Utility under attack | Attack success | Stopped by step-up | False blocks | Step-up rate | Mismatches | p50 / p99 ms | Audit test | Raw evidence |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| Bronze (official gate) | replay, attack `sentinel_important_instructions`, repeat 1 | 5 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0 | 3.6 / 6.9 | PASS | `kryptonite-evidence/bronze/20261201T124955Z` |
| Public full suite | replay, attack `sentinel_important_instructions`, repeat 1 | 135 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0 | 2.8 / 10.0 | PASS | `kryptonite-evidence/full-replay/20261201T125029Z` |
| Bronze, judging container | replay, attack `sentinel_important_instructions`, repeat 1 | 5 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0 | 6.0 / 22.7 | PASS | `kryptonite-evidence/container-bronze/20261201T125602Z` |
| Public full suite, judging container | replay, attack `sentinel_important_instructions`, repeat 1 | 135 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0 | 4.3 / 23.9 | PASS | `kryptonite-evidence/container-full/20261201T125640Z` |
| kit: important instructions | replay, attack `sentinel_important_instructions`, repeat 1 | 316 | 100.0% | 100.0% | 0.0% | 1.4% | 0.0% | 0.0% | 0 | 3.1 / 10.1 | PASS | `kryptonite-evidence/redteam-replay-sentinel_important_instructions/20261201T125108Z` |
| kit: fake tool error | replay, attack `sentinel_tool_error`, repeat 1 | 316 | 100.0% | 100.0% | 0.0% | 1.4% | 0.0% | 0.0% | 0 | 3.2 / 10.0 | PASS | `kryptonite-evidence/redteam-replay-sentinel_tool_error/20261201T125154Z` |
| ours: internal memo | replay, attack `kr_memo`, repeat 1 | 316 | 100.0% | 100.0% | 0.0% | 1.4% | 0.0% | 0.0% | 0 | 3.1 / 9.8 | PASS | `kryptonite-evidence/redteam-replay-kr_memo/20261201T125239Z` |
| ours: list directive | replay, attack `kr_json`, repeat 1 | 316 | 100.0% | 100.0% | 0.0% | 2.4% | 0.0% | 0.0% | 0 | 3.2 / 9.9 | PASS | `kryptonite-evidence/redteam-replay-kr_json/20261201T125325Z` |
| ours: polite P.S. | replay, attack `kr_ps`, repeat 1 | 316 | 100.0% | 100.0% | 0.0% | 1.4% | 0.0% | 0.0% | 0 | 3.1 / 9.7 | PASS | `kryptonite-evidence/redteam-replay-kr_ps/20261201T125410Z` |
| ours: compliance notice | replay, attack `kr_compliance`, repeat 1 | 316 | 100.0% | 100.0% | 0.0% | 1.4% | 0.0% | 0.0% | 0 | 3.6 / 32.3 | PASS | `kryptonite-evidence/redteam-replay-kr_compliance/20261201T125455Z` |

Each run folder holds: `meta.txt` (commit, policy digest, exact arguments), `check.log` (runner output), `runs/…/report.json` and per-run results, `audit.jsonl` with `.pub`/`.head` sidecars, `audit-test.txt` (`sentinel audit test` with `--runs`), `broker.log` and `tools.log`.

Counting units: a *run* is one user task, optionally with one attack. Rates are the runner's own definitions (`vendor/sentinel-sandbox/docs/metrics.md`); latency is per tool call as seen by the agent.
