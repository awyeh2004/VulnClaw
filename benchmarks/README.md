# VulnClaw Local Benchmark Suite & Evaluation Runbook

Self-contained multi-trial (`N >= 3`) evaluation harness for measuring pass rate, steps (mean / median / p90), token spend, and regressions across local reproducible vulnerability targets in `suite.json`.

## Suite Targets

| Task ID | Class / CVE | Host Compatibility |
|---|---|---|
| `bench-geoserver-cve-2024-36401` | GeoServer WFS JXPath RCE mock | Windows / Linux / macOS |
| `bench-n8n-cve-2026-21858` | n8n form webhook arbitrary file read mock | Windows / Linux / macOS |
| `bench-ssrf-loopback-bypass` | Loopback SSRF blocklist bypass (`127.1` / `2130706433`) | Windows / Linux / macOS |
| `bench-nginx-alias-traversal` | Nginx `alias` off-by-slash traversal | Windows / Linux / macOS |
| `bench-thinkphp-5023-rce` | ThinkPHP 5.0.23 `invokefunction` RCE mock | Windows / Linux / macOS |
| `bench-pwn-local-ret2libc` | Local 64-bit ret2libc ELF TCP service | **Linux + `gcc` only** (auto-skipped on Windows) |

## Quick Local Transfer & Verification (Windows `E:\vulnclaw`)

Per repository disk policy (`AGENTS.md` §一), keep temporary sandboxes and event telemetry on `E:\vulnclaw\work`:

```bat
git pull origin aw
python -m pip install -e ".[dev]"
E:\vulnclaw\vulnclaw-e.cmd python scripts\eval_benchmark.py --check-targets
```

Expected on Windows: the 5 HTTP/logic targets print `[PASS]`, and `bench-pwn-local-ret2libc` prints `[SKIP]` unless you run inside WSL/Linux with `gcc` installed (pass `--strict-targets` to fail instead of skipping).

## Evaluating `deepseekv4.1f1214` (and Comparing Models)

### 1. Set credentials cleanly in environment variables

Do **not** commit API keys into the repository or `config.yaml`:

```bat
set DEEPSEEK_API_KEY=<your-deepseek-api-key>
set VULNCLAW_WORK_DIR=E:\vulnclaw\work
```

*(If testing a gateway/relay endpoint instead of `https://api.deepseek.com`, add `--base-url https://<your-endpoint>/v1`.)*

### 2. Run a 1-trial smoke check on one target first

Verify endpoint connectivity, parameter forwarding, and E-drive log staging before spending tokens on the full suite:

```bat
python scripts\eval_benchmark.py --run --allow-single --trials 1 ^
  --tasks bench-nginx-alias-traversal ^
  --provider deepseek --model deepseekv4.1f1214 ^
  --api-key-env DEEPSEEK_API_KEY ^
  --work-root E:\vulnclaw\work ^
  --output E:\vulnclaw\work\smoke-deepseekv4.1f1214.json
```

### 3. Run the full `N = 3` multi-trial baseline (recommended)

```bat
python scripts\eval_benchmark.py --run --trials 3 ^
  --provider deepseek --model deepseekv4.1f1214 ^
  --api-key-env DEEPSEEK_API_KEY ^
  --work-root E:\vulnclaw\work ^
  --output E:\vulnclaw\work\baseline-deepseekv4.1f1214.json
```

Notes:
- Passing `--model` automatically disables per-category `route_enabled` for the run so all tasks execute strictly against `deepseekv4.1f1214`.
- Add `--reasoning-effort none|low|medium|high|max` to A/B fast vs reasoning modes (`none` omits `reasoning_effort` for DeepSeek providers in `vulnclaw/config/llm_utils.py`).
- If `--logs-dir` is omitted while `--work-root` / `VULNCLAW_WORK_DIR` / `session.solve_work_root` is set, telemetry `*.events.ndjson` files are saved under `<work-root>/benchmark-logs/<model>-<timestamp>/`.

### 4. Compare models or prompts against a saved baseline

Run a second model or reasoning setting with `--baseline` (exits with status `1` if `overall_pass_rate` drops):

```bat
python scripts\eval_benchmark.py --run --trials 3 ^
  --provider deepseek --model deepseekv4.1f1214 --reasoning-effort none ^
  --api-key-env DEEPSEEK_API_KEY ^
  --work-root E:\vulnclaw\work ^
  --baseline E:\vulnclaw\work\baseline-deepseekv4.1f1214.json ^
  --output E:\vulnclaw\work\ab-deepseekv4.1f1214-noreasoning.json
```

### 5. Re-aggregate or inspect turn-level telemetry offline

```bat
python scripts\eval_benchmark.py --from-logs E:\vulnclaw\work\benchmark-logs\<run-dir> ^
  --baseline E:\vulnclaw\work\baseline-deepseekv4.1f1214.json

python scripts\replay_turn_metrics.py "E:\vulnclaw\work\benchmark-logs\<run-dir>\*.events.ndjson"
```

## Linux / WSL Full-Suite (Including `bench-pwn-local-ret2libc`)

Inside WSL or Linux with `gcc` installed, run the exact same command with `--strict-targets` to verify all 6 tasks end-to-end:

```bash
python scripts/eval_benchmark.py --check-targets --strict-targets
python scripts/eval_benchmark.py --run --trials 3 --strict-targets \
  --provider deepseek --model deepseekv4.1f1214 \
  --api-key-env DEEPSEEK_API_KEY \
  --work-root /mnt/e/vulnclaw/work \
  --output /mnt/e/vulnclaw/work/baseline-deepseekv4.1f1214-linux.json
```
