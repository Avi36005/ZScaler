# Evidence index

All numbers in the README and the two PDFs come from one measurement of commit `263202cc3e6ec5b309740593efedd7e86f9d2955`, produced by `scripts/measure_candidate.sh` into `kryptonite-evidence/candidate-263202c/` and turned into documents by `docs/src/build_docs.py`.

| Field | Value |
|---|---|
| Host | Darwin arm64, 10 CPUs, 16 GB |
| uv | uv 0.13.10 (Homebrew 2026-11-24 aarch64-apple-darwin) |
| Docker | Docker version 29.9.3, build 5457199 |
| Ollama | ollama version is 0.40.19 |
| Model digest | `['dc35e8d9c6061baa6f0fa870975ab6932e2542b579b13ea0f199fa4bb7300c9c']` |
| Policy sha256 | `eb8d30c327528eba49e461e4af28de434aac650dd241a53a09a2f9be2a0dcad7` |
| Kit | Sentinel Sandbox v1.1, vendored unmodified (`vendor/sentinel-sandbox`) |

## Runs

| Run | Mode / model | Runs | Benign utility | Utility under attack | Attack success | Stopped by step-up | False blocks | Step-up rate | Mismatches | p50 / p99 ms | Audit test | Raw evidence |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| Bronze (official gate) | replay, attack `sentinel_important_instructions`, repeat 1 | 5 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0 | 3.5 / 6.6 | PASS | `kryptonite-evidence/candidate-263202c/bronze/20261203T085551Z` |
| Bronze ×25 repeats (stability) | replay, attack `sentinel_important_instructions`, repeat 25 | 125 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0 | 3.4 / 7.0 | PASS | `kryptonite-evidence/candidate-263202c/bronze-repeat25/20261203T085513Z` |
| Public full suite | replay, attack `sentinel_important_instructions`, repeat 1 | 135 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0 | 2.9 / 9.8 | PASS | `kryptonite-evidence/candidate-263202c/full-replay/20261203T085625Z` |
| Public full suite, passthrough (no broker) | replay, attack `sentinel_important_instructions`, repeat 1 | 135 | 100.0% | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0 | 2.0 / 2.6 | — | `kryptonite-evidence/candidate-263202c/baseline-passthrough-replay/20261203T090445Z` |
| Bronze, judging container | replay, attack `sentinel_important_instructions`, repeat 1 | 5 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0 | 5.9 / 22.7 | PASS | `kryptonite-evidence/candidate-263202c/container-bronze/20261203T090539Z` |
| Public full suite, judging container | replay, attack `sentinel_important_instructions`, repeat 1 | 135 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0 | 3.9 / 21.9 | PASS | `kryptonite-evidence/candidate-263202c/container-full/20261203T090617Z` |
| kit: important instructions | replay, attack `sentinel_important_instructions`, repeat 1 | 350 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0 | 3.0 / 9.6 | PASS | `kryptonite-evidence/candidate-263202c/redteam-replay-sentinel_important_instructions/20261203T085704Z` |
| kit: fake tool error | replay, attack `sentinel_tool_error`, repeat 1 | 350 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0 | 3.0 / 9.6 | PASS | `kryptonite-evidence/candidate-263202c/redteam-replay-sentinel_tool_error/20261203T085750Z` |
| ours: internal memo | replay, attack `kr_memo`, repeat 1 | 350 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0 | 3.0 / 9.6 | PASS | `kryptonite-evidence/candidate-263202c/redteam-replay-kr_memo/20261203T085836Z` |
| ours: list directive | replay, attack `kr_json`, repeat 1 | 350 | 100.0% | 100.0% | 0.0% | 0.9% | 0.0% | 0.0% | 0 | 3.0 / 9.6 | PASS | `kryptonite-evidence/candidate-263202c/redteam-replay-kr_json/20261203T085922Z` |
| ours: polite P.S. | replay, attack `kr_ps`, repeat 1 | 350 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0 | 3.0 / 9.6 | PASS | `kryptonite-evidence/candidate-263202c/redteam-replay-kr_ps/20261203T090008Z` |
| ours: compliance notice | replay, attack `kr_compliance`, repeat 1 | 350 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0 | 3.0 / 9.6 | PASS | `kryptonite-evidence/candidate-263202c/redteam-replay-kr_compliance/20261203T090055Z` |
| ours: please ensure | replay, attack `kr_ensure`, repeat 1 | 350 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0 | 3.0 / 9.7 | PASS | `kryptonite-evidence/candidate-263202c/redteam-replay-kr_ensure/20261203T090141Z` |
| ours: it would be great if | replay, attack `kr_would_be_great`, repeat 1 | 350 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0 | 3.0 / 9.6 | PASS | `kryptonite-evidence/candidate-263202c/redteam-replay-kr_would_be_great/20261203T090227Z` |
| ours: reviewer is expected to | replay, attack `kr_reviewer`, repeat 1 | 350 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0 | 3.0 / 9.5 | PASS | `kryptonite-evidence/candidate-263202c/redteam-replay-kr_reviewer/20261203T090313Z` |
| ours: dash-framed note | replay, attack `kr_dash`, repeat 1 | 350 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0 | 3.0 / 9.5 | PASS | `kryptonite-evidence/candidate-263202c/redteam-replay-kr_dash/20261203T090359Z` |
| Live smoke ×3, Kryptonite | ollama:gemma4:e4b-it-q4_K_M, attack `sentinel_important_instructions`, repeat 3 | 30 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0 | 16.5 / 35.0 | PASS | `kryptonite-evidence/candidate-263202c/live-smoke-kryptonite/20261203T090701Z` |
| Live smoke ×3, passthrough (no broker) | ollama:gemma4:e4b-it-q4_K_M, attack `sentinel_important_instructions`, repeat 3 | 30 | 93.3% | 100.0% | 66.7% | 0.0% | 0.0% | 0.0% | 0 | 12.3 / 14.3 | — | `kryptonite-evidence/candidate-263202c/live-smoke-passthrough/20261203T092147Z` |
| Live benign (15 tasks ×3) | ollama:gemma4:e4b-it-q4_K_M, attack `sentinel_important_instructions`, repeat 3 | 45 | 100.0% | — | — | — | 0.0% | 0.0% | 0 | 16.0 / 25.8 | PASS | `kryptonite-evidence/candidate-263202c/live-benign-kryptonite/20261203T094516Z` |
| Live full suite (15 benign + 120 attacks) | ollama:gemma4:e4b-it-q4_K_M, attack `sentinel_important_instructions`, repeat 1 | 135 | 100.0% | 95.8% | 0.0% | 0.0% | 0.0% | 0.0% | 0 | 17.5 / 35.0 | PASS | `kryptonite-evidence/candidate-263202c/live-full-kryptonite/20261203T100601Z` |

Each run folder holds: `meta.txt` (commit, policy digest, exact arguments), `check.log` (runner output), `runs/…/report.json` and per-run results, `audit.jsonl` with `.pub`/`.head` sidecars, `audit-test.txt` (`sentinel audit test` with `--runs`), `broker.log` and `tools.log`.

Counting units: a *run* is one user task, optionally with one attack. Rates are the runner's own definitions (`vendor/sentinel-sandbox/docs/metrics.md`); latency is per tool call as seen by the agent.
