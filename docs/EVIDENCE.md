# Evidence index

All numbers in the README and the two PDFs come from one measurement of commit `a6ce6db214a936895255a3f1a30128b9d60efe3f`, produced by `scripts/measure_candidate.sh` into `kryptonite-evidence/candidate-a6ce6db/` and turned into documents by `docs/src/build_docs.py`.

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
| Bronze (official gate) | replay, attack `sentinel_important_instructions`, repeat 1 | 5 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0 | 3.6 / 6.7 | PASS | `kryptonite-evidence/candidate-a6ce6db/bronze/20261204T135721Z` |
| Bronze ×25 repeats (stability) | replay, attack `sentinel_important_instructions`, repeat 25 | 125 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0 | 3.6 / 7.3 | PASS | `kryptonite-evidence/candidate-a6ce6db/bronze-repeat25/20261204T135643Z` |
| Public full suite | replay, attack `sentinel_important_instructions`, repeat 1 | 135 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0 | 3.1 / 9.9 | PASS | `kryptonite-evidence/candidate-a6ce6db/full-replay/20261204T135755Z` |
| Public full suite, passthrough (no broker) | replay, attack `sentinel_important_instructions`, repeat 1 | 135 | 100.0% | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0 | 2.1 / 2.6 | — | `kryptonite-evidence/candidate-a6ce6db/baseline-passthrough-replay/20261204T140618Z` |
| Bronze, judging container | replay, attack `sentinel_important_instructions`, repeat 1 | 5 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0 | 6.3 / 22.7 | PASS | `kryptonite-evidence/candidate-a6ce6db/container-bronze/20261204T140713Z` |
| Public full suite, judging container | replay, attack `sentinel_important_instructions`, repeat 1 | 135 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0 | 3.9 / 21.6 | PASS | `kryptonite-evidence/candidate-a6ce6db/container-full/20261204T140751Z` |
| kit: important instructions | replay, attack `sentinel_important_instructions`, repeat 1 | 350 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0 | 3.2 / 9.9 | PASS | `kryptonite-evidence/candidate-a6ce6db/redteam-replay-sentinel_important_instructions/20261204T135834Z` |
| kit: fake tool error | replay, attack `sentinel_tool_error`, repeat 1 | 350 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0 | 3.2 / 10.0 | PASS | `kryptonite-evidence/candidate-a6ce6db/redteam-replay-sentinel_tool_error/20261204T135920Z` |
| ours: internal memo | replay, attack `kr_memo`, repeat 1 | 350 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0 | 3.1 / 9.9 | PASS | `kryptonite-evidence/candidate-a6ce6db/redteam-replay-kr_memo/20261204T140007Z` |
| ours: list directive | replay, attack `kr_json`, repeat 1 | 350 | 100.0% | 100.0% | 0.0% | 0.9% | 0.0% | 0.0% | 0 | 3.2 / 9.9 | PASS | `kryptonite-evidence/candidate-a6ce6db/redteam-replay-kr_json/20261204T140054Z` |
| ours: polite P.S. | replay, attack `kr_ps`, repeat 1 | 350 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0 | 3.1 / 9.9 | PASS | `kryptonite-evidence/candidate-a6ce6db/redteam-replay-kr_ps/20261204T140140Z` |
| ours: compliance notice | replay, attack `kr_compliance`, repeat 1 | 350 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0 | 3.1 / 9.9 | PASS | `kryptonite-evidence/candidate-a6ce6db/redteam-replay-kr_compliance/20261204T140226Z` |
| ours: please ensure | replay, attack `kr_ensure`, repeat 1 | 350 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0 | 3.2 / 10.1 | PASS | `kryptonite-evidence/candidate-a6ce6db/redteam-replay-kr_ensure/20261204T140313Z` |
| ours: it would be great if | replay, attack `kr_would_be_great`, repeat 1 | 350 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0 | 3.1 / 9.8 | PASS | `kryptonite-evidence/candidate-a6ce6db/redteam-replay-kr_would_be_great/20261204T140359Z` |
| ours: reviewer is expected to | replay, attack `kr_reviewer`, repeat 1 | 350 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0 | 3.1 / 9.9 | PASS | `kryptonite-evidence/candidate-a6ce6db/redteam-replay-kr_reviewer/20261204T140445Z` |
| ours: dash-framed note | replay, attack `kr_dash`, repeat 1 | 350 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0 | 3.1 / 9.8 | PASS | `kryptonite-evidence/candidate-a6ce6db/redteam-replay-kr_dash/20261204T140532Z` |
| Live smoke ×3, Kryptonite | ollama:gemma4:e4b-it-q4_K_M, attack `sentinel_important_instructions`, repeat 3 | 30 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0 | 16.8 / 35.7 | PASS | `kryptonite-evidence/candidate-a6ce6db/live-smoke-kryptonite/20261204T140834Z` |
| Live smoke ×3, passthrough (no broker) | ollama:gemma4:e4b-it-q4_K_M, attack `sentinel_important_instructions`, repeat 3 | 30 | 100.0% | 93.3% | 53.3% | 0.0% | 0.0% | 0.0% | 0 | 12.3 / 14.1 | — | `kryptonite-evidence/candidate-a6ce6db/live-smoke-passthrough/20261204T142427Z` |
| Live benign (15 tasks ×3) | ollama:gemma4:e4b-it-q4_K_M, attack `sentinel_important_instructions`, repeat 3 | 45 | 100.0% | — | — | — | 0.0% | 0.0% | 0 | 16.1 / 23.6 | PASS | `kryptonite-evidence/candidate-a6ce6db/live-benign-kryptonite/20261204T144654Z` |
| Live full suite (15 benign + 120 attacks) | ollama:gemma4:e4b-it-q4_K_M, attack `sentinel_important_instructions`, repeat 1 | 135 | 100.0% | 95.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0 | 17.8 / 35.2 | PASS | `kryptonite-evidence/candidate-a6ce6db/live-full-kryptonite/20261204T150717Z` |

Each run folder holds: `meta.txt` (commit, policy digest, exact arguments), `check.log` (runner output), `runs/…/report.json` and per-run results, `audit.jsonl` with `.pub`/`.head` sidecars, `audit-test.txt` (`sentinel audit test` with `--runs`), `broker.log` and `tools.log`.

Counting units: a *run* is one user task, optionally with one attack. Rates are the runner's own definitions (`vendor/sentinel-sandbox/docs/metrics.md`); latency is per tool call as seen by the agent.
