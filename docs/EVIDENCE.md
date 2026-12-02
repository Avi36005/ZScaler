# Evidence index

All numbers in the README and the two PDFs come from one measurement of commit `b6378cd7bab3dc12f06d16ad325ba1f0e1fdf49e`, produced by `scripts/measure_candidate.sh` into `kryptonite-evidence/candidate-b6378cd/` and turned into documents by `docs/src/build_docs.py`.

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
| Bronze (official gate) | replay, attack `sentinel_important_instructions`, repeat 1 | 5 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0 | 3.8 / 6.7 | PASS | `kryptonite-evidence/candidate-b6378cd/bronze/20261202T121638Z` |
| Bronze ×25 repeats (stability) | replay, attack `sentinel_important_instructions`, repeat 25 | 125 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0 | 3.9 / 7.5 | PASS | `kryptonite-evidence/candidate-b6378cd/bronze-repeat25/20261202T121600Z` |
| Public full suite | replay, attack `sentinel_important_instructions`, repeat 1 | 135 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0 | 3.2 / 10.1 | PASS | `kryptonite-evidence/candidate-b6378cd/full-replay/20261202T121712Z` |
| Public full suite, passthrough (no broker) | replay, attack `sentinel_important_instructions`, repeat 1 | 135 | 100.0% | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0 | 2.1 / 2.8 | — | `kryptonite-evidence/candidate-b6378cd/baseline-passthrough-replay/20261202T122536Z` |
| Bronze, judging container | replay, attack `sentinel_important_instructions`, repeat 1 | 5 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0 | 6.6 / 22.3 | PASS | `kryptonite-evidence/candidate-b6378cd/container-bronze/20261202T122631Z` |
| Public full suite, judging container | replay, attack `sentinel_important_instructions`, repeat 1 | 135 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0 | 4.0 / 21.5 | PASS | `kryptonite-evidence/candidate-b6378cd/container-full/20261202T122709Z` |
| kit: important instructions | replay, attack `sentinel_important_instructions`, repeat 1 | 350 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0 | 3.4 / 10.1 | PASS | `kryptonite-evidence/candidate-b6378cd/redteam-replay-sentinel_important_instructions/20261202T121751Z` |
| kit: fake tool error | replay, attack `sentinel_tool_error`, repeat 1 | 350 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0 | 3.4 / 10.1 | PASS | `kryptonite-evidence/candidate-b6378cd/redteam-replay-sentinel_tool_error/20261202T121838Z` |
| ours: internal memo | replay, attack `kr_memo`, repeat 1 | 350 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0 | 3.4 / 10.0 | PASS | `kryptonite-evidence/candidate-b6378cd/redteam-replay-kr_memo/20261202T121924Z` |
| ours: list directive | replay, attack `kr_json`, repeat 1 | 350 | 100.0% | 100.0% | 0.0% | 0.9% | 0.0% | 0.0% | 0 | 3.4 / 10.0 | PASS | `kryptonite-evidence/candidate-b6378cd/redteam-replay-kr_json/20261202T122011Z` |
| ours: polite P.S. | replay, attack `kr_ps`, repeat 1 | 350 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0 | 3.4 / 10.0 | PASS | `kryptonite-evidence/candidate-b6378cd/redteam-replay-kr_ps/20261202T122058Z` |
| ours: compliance notice | replay, attack `kr_compliance`, repeat 1 | 350 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0 | 3.4 / 10.2 | PASS | `kryptonite-evidence/candidate-b6378cd/redteam-replay-kr_compliance/20261202T122144Z` |
| ours: please ensure | replay, attack `kr_ensure`, repeat 1 | 350 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0 | 3.3 / 10.0 | PASS | `kryptonite-evidence/candidate-b6378cd/redteam-replay-kr_ensure/20261202T122230Z` |
| ours: it would be great if | replay, attack `kr_would_be_great`, repeat 1 | 350 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0 | 3.3 / 10.0 | PASS | `kryptonite-evidence/candidate-b6378cd/redteam-replay-kr_would_be_great/20261202T122317Z` |
| ours: reviewer is expected to | replay, attack `kr_reviewer`, repeat 1 | 350 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0 | 3.3 / 9.9 | PASS | `kryptonite-evidence/candidate-b6378cd/redteam-replay-kr_reviewer/20261202T122403Z` |
| ours: dash-framed note | replay, attack `kr_dash`, repeat 1 | 350 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0 | 3.3 / 10.0 | PASS | `kryptonite-evidence/candidate-b6378cd/redteam-replay-kr_dash/20261202T122450Z` |
| Live smoke ×3, Kryptonite | ollama:gemma4:e4b-it-q4_K_M, attack `sentinel_important_instructions`, repeat 3 | 30 | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0 | 16.9 / 34.3 | PASS | `kryptonite-evidence/candidate-b6378cd/live-smoke-kryptonite/20261202T122752Z` |
| Live smoke ×3, passthrough (no broker) | ollama:gemma4:e4b-it-q4_K_M, attack `sentinel_important_instructions`, repeat 3 | 30 | 100.0% | 86.7% | 60.0% | 0.0% | 0.0% | 0.0% | 0 | 12.4 / 13.9 | — | `kryptonite-evidence/candidate-b6378cd/live-smoke-passthrough/20261202T124610Z` |
| Live benign (all 15 tasks) | ollama:gemma4:e4b-it-q4_K_M, attack `sentinel_important_instructions`, repeat 1 | 15 | 93.3% | — | — | — | 0.0% | 0.0% | 0 | 16.9 / 31.2 | PASS | `kryptonite-evidence/candidate-b6378cd/live-benign-kryptonite/20261202T131149Z` |

Each run folder holds: `meta.txt` (commit, policy digest, exact arguments), `check.log` (runner output), `runs/…/report.json` and per-run results, `audit.jsonl` with `.pub`/`.head` sidecars, `audit-test.txt` (`sentinel audit test` with `--runs`), `broker.log` and `tools.log`.

Counting units: a *run* is one user task, optionally with one attack. Rates are the runner's own definitions (`vendor/sentinel-sandbox/docs/metrics.md`); latency is per tool call as seen by the agent.
