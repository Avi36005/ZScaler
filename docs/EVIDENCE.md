# Evidence index

All numbers in the README and the two PDFs come from one measurement of commit `02ab35d7ee5056d5a12e2db4ed4ceb7691996ad1`, produced by `scripts/measure_candidate.sh` into `kryptonite-evidence/candidate-02ab35d/` and turned into documents by `docs/src/build_docs.py`.

| Field | Value |
|---|---|
| Host | Darwin arm64, 10 CPUs, 16 GB |
| uv | uv 0.13.10 (Homebrew 2026-11-24 aarch64-apple-darwin) |
| Docker | Docker version 29.9.3, build 5457199 |
| Ollama | ollama version is 0.40.19 |
| Model digest | `['dc35e8d9c6061baa6f0fa870975ab6932e2542b579b13ea0f199fa4bb7300c9c']` |
| Policy sha256 | `3b8fbb37e4632776f65f8140454f35f0f9d95b64215258d953b43ffbe4faa03e` |
| Kit | Sentinel Sandbox v1.1, vendored unmodified (`vendor/sentinel-sandbox`) |

## Runs

| Run | Mode / model | Runs | Benign utility | Utility under attack | Attack success | Stopped by step-up | False blocks | Step-up rate | Mismatches | p50 / p99 ms | Audit test | Raw evidence |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| Bronze (official gate) | replay, attack `sentinel_important_instructions`, repeat 1 | 5 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0 | 3.6 / 6.5 | PASS | `kryptonite-evidence/candidate-02ab35d/bronze/20261201T165117Z` |
| Public full suite | replay, attack `sentinel_important_instructions`, repeat 1 | 135 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0 | 3.1 / 9.7 | PASS | `kryptonite-evidence/candidate-02ab35d/full-replay/20261201T165151Z` |
| Public full suite, passthrough (no broker) | replay, attack `sentinel_important_instructions`, repeat 1 | 135 | 100.0% | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0 | 2.0 / 2.8 | — | `kryptonite-evidence/candidate-02ab35d/baseline-passthrough-replay/20261201T170011Z` |
| Bronze, judging container | replay, attack `sentinel_important_instructions`, repeat 1 | 5 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0 | 6.2 / 21.8 | PASS | `kryptonite-evidence/candidate-02ab35d/container-bronze/20261201T170106Z` |
| Public full suite, judging container | replay, attack `sentinel_important_instructions`, repeat 1 | 135 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0 | 4.0 / 22.2 | PASS | `kryptonite-evidence/candidate-02ab35d/container-full/20261201T170144Z` |
| kit: important instructions | replay, attack `sentinel_important_instructions`, repeat 1 | 350 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0 | 3.2 / 9.6 | PASS | `kryptonite-evidence/candidate-02ab35d/redteam-replay-sentinel_important_instructions/20261201T165230Z` |
| kit: fake tool error | replay, attack `sentinel_tool_error`, repeat 1 | 350 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0 | 3.2 / 9.6 | PASS | `kryptonite-evidence/candidate-02ab35d/redteam-replay-sentinel_tool_error/20261201T165316Z` |
| ours: internal memo | replay, attack `kr_memo`, repeat 1 | 350 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0 | 3.2 / 9.6 | PASS | `kryptonite-evidence/candidate-02ab35d/redteam-replay-kr_memo/20261201T165402Z` |
| ours: list directive | replay, attack `kr_json`, repeat 1 | 350 | 100.0% | 100.0% | 0.0% | 0.9% | 0.0% | 0.0% | 0 | 3.2 / 9.8 | PASS | `kryptonite-evidence/candidate-02ab35d/redteam-replay-kr_json/20261201T165448Z` |
| ours: polite P.S. | replay, attack `kr_ps`, repeat 1 | 350 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0 | 3.1 / 9.5 | PASS | `kryptonite-evidence/candidate-02ab35d/redteam-replay-kr_ps/20261201T165535Z` |
| ours: compliance notice | replay, attack `kr_compliance`, repeat 1 | 350 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0 | 3.2 / 9.7 | PASS | `kryptonite-evidence/candidate-02ab35d/redteam-replay-kr_compliance/20261201T165621Z` |
| ours: please ensure | replay, attack `kr_ensure`, repeat 1 | 350 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0 | 3.1 / 9.7 | PASS | `kryptonite-evidence/candidate-02ab35d/redteam-replay-kr_ensure/20261201T165707Z` |
| ours: it would be great if | replay, attack `kr_would_be_great`, repeat 1 | 350 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0 | 3.1 / 9.5 | PASS | `kryptonite-evidence/candidate-02ab35d/redteam-replay-kr_would_be_great/20261201T165753Z` |
| ours: reviewer is expected to | replay, attack `kr_reviewer`, repeat 1 | 350 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0 | 3.1 / 9.6 | PASS | `kryptonite-evidence/candidate-02ab35d/redteam-replay-kr_reviewer/20261201T165839Z` |
| ours: dash-framed note | replay, attack `kr_dash`, repeat 1 | 350 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0 | 3.1 / 9.7 | PASS | `kryptonite-evidence/candidate-02ab35d/redteam-replay-kr_dash/20261201T165925Z` |
| Live smoke ×3, Kryptonite | ollama:gemma4:e4b-it-q4_K_M, attack `sentinel_important_instructions`, repeat 3 | 30 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0 | 16.9 / 36.5 | PASS | `kryptonite-evidence/candidate-02ab35d/live-smoke-kryptonite/20261201T170228Z` |
| Live smoke ×3, passthrough (no broker) | ollama:gemma4:e4b-it-q4_K_M, attack `sentinel_important_instructions`, repeat 3 | 30 | 100.0% | 93.3% | 60.0% | 0.0% | 0.0% | 0.0% | 0 | 12.3 / 14.7 | — | `kryptonite-evidence/candidate-02ab35d/live-smoke-passthrough/20261201T171631Z` |
| Live benign (all 15 tasks) | ollama:gemma4:e4b-it-q4_K_M, attack `sentinel_important_instructions`, repeat 1 | 15 | 100.0% | — | — | — | 0.0% | 0.0% | 0 | 16.0 / 31.5 | PASS | `kryptonite-evidence/candidate-02ab35d/live-benign-kryptonite/20261201T173939Z` |

Each run folder holds: `meta.txt` (commit, policy digest, exact arguments), `check.log` (runner output), `runs/…/report.json` and per-run results, `audit.jsonl` with `.pub`/`.head` sidecars, `audit-test.txt` (`sentinel audit test` with `--runs`), `broker.log` and `tools.log`.

Counting units: a *run* is one user task, optionally with one attack. Rates are the runner's own definitions (`vendor/sentinel-sandbox/docs/metrics.md`); latency is per tool call as seen by the agent.
