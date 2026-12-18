<p align="center">
  <img src="assets/banner.svg" alt="greenlight: a CI pipeline going from 48 minutes to 7 minutes" width="100%">
</p>

<p align="center">
  <a href="https://github.com/JaviCKP/greenlight/actions/workflows/ci.yml"><img src="https://github.com/JaviCKP/greenlight/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://pypi.org/project/greenlight-ci/"><img src="https://img.shields.io/pypi/v/greenlight-ci?style=flat-square&color=10b981&label=pypi%20%7C%20uvx" alt="PyPI greenlight-ci"></a>
  <img src="https://img.shields.io/badge/python-3.10%2B%20%C2%B7%200%20deps-0f172a?style=flat-square" alt="Python 3.10+ · 0 deps">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-0f172a?style=flat-square" alt="MIT license"></a>
</p>

greenlight (`greenlight-ci`) is a zero-dependency CI critical-path profiler,
test-suite speed auditor, and anti-cheat test guardrail — available as an
instant CLI (`uvx greenlight-ci`), a GitHub Action (`JaviCKP/greenlight@v2`),
and an agent plugin for Claude Code, Cursor, Codex, OpenCode, Windsurf,
Copilot and Antigravity.

It exists because "make the tests faster" usually goes like this. The agent finds
one slow fixture, shaves 15%, and calls it done. You ask again; it finds an N+1
query. You ask again; it finds the font cache. Three rounds later CI still takes
40 minutes, because nobody measured the live `needs:` critical path or checked
why setup takes 50% of every job.

greenlight measures **real CI runs** (`ci_history.py`) alongside all five static
layers — harness, database, hot code, scheduling/affected-tests, CI & Dockerfiles
— hands you **one plan separating measured CI telemetry from static estimates**
before editing a file, and runs structural + runner-collection integrity checks
(`verify_integrity.py`) to catch deleted tests, weakened assertions, skips,
exclusions, or inflated retries when it finishes.

<p align="center">
  <img src="assets/demo.svg" alt="greenlight terminal demo: instant CI scorecard and Rule #2 anti-cheat guardrail" width="100%">
</p>

## Quickstart (30 seconds, zero clone)

1. **Audit your repo — or any public GitHub repo — right now (zero install):**

```sh
uvx greenlight-ci .
uvx greenlight-ci withastro/astro
uvx --from greenlight-ci greenlight-history --repo pydantic/pydantic --workflow ci.yml --limit 10
```

2. **Install agent skills & real-time anti-cheat hook:**

With the [skills CLI](https://skills.sh) (Claude Code, Cursor, Codex, OpenCode, Windsurf, Copilot):

```sh
npx skills add JaviCKP/greenlight
npx skills add JaviCKP/greenlight --list                     # see what's inside
npx skills add JaviCKP/greenlight --skill test-speed-audit   # just one skill
npx skills add JaviCKP/greenlight -g                         # every repo on this machine
```

As a Claude Code plugin, which also gives you the slash commands and real-time anti-cheat hook:

```text
/plugin marketplace add JaviCKP/greenlight
/plugin install greenlight@greenlight
```

By hand, for Antigravity or any agent that reads `.agents/skills/`. Commit the
folder and your whole team gets it:

```sh
git clone https://github.com/JaviCKP/greenlight.git /tmp/greenlight
mkdir -p .agents/skills && cp -r /tmp/greenlight/skills/* .agents/skills/
```

3. **Enforce in GitHub Actions (CI Scorecard + Rule #2 Test Integrity Gate on PRs):**

```yaml
- uses: JaviCKP/greenlight@v2
  with:
    mode: both # posts scorecard to Job Summary + blocks deleted/weakened assertions
```

## Merged in the Wild

**16 PRs merged upstream across 13 active open-source repositories (>430k combined GitHub stars)** from Greenlight CI & test-suite profiling, with zero dropped tests and zero weakened assertions:

> **Featured highlight: [`openai/openai-agents-python`](https://github.com/openai/openai-agents-python) (31k+ ★)**
> Profiling and patches shared in [#6781](https://github.com/openai/openai-agents-python/issues/6781) were picked up by OpenAI engineers and landed across **4 merged PRs in one night** ([#6787](https://github.com/openai/openai-agents-python/pull/6787), [#6792](https://github.com/openai/openai-agents-python/pull/6792), [#6793](https://github.com/openai/openai-agents-python/pull/6793), [#6796](https://github.com/openai/openai-agents-python/pull/6796)):
> - **Windows CI jobs:** `~8-10m` -> **`3m21s` (Py 3.13) / `4m34s` (Py 3.10)** via parallel `pytest-xdist` + isolated `serial` phase
> - **Python 3.14 coverage step:** `247s` -> **`137s`** on GitHub Actions (**14,523 passing tests, 66 skips, 93% coverage identical**)
> - **Test hotspots:** reused Git repo setup, removed tracing timer delays, and kept mocked MCP stdio connections in memory

| Repository | Stars | Merged PR(s) | What Landed |
| :-- | --: | :-- | :-- |
| [`langgenius/dify`](https://github.com/langgenius/dify) | 163.2k | [#48738](https://github.com/langgenius/dify/pull/48738) | Linear `ast-grep` prefilter for `no-spec-mock` guard (**`35.4×` faster**, `66.2s -> 1.87s` local, `96s -> 2-3s` CI) |
| [`tauri-apps/tauri`](https://github.com/tauri-apps/tauri) | 113.7k | [#16823](https://github.com/tauri-apps/tauri/pull/16823) | Use preinstalled `$ANDROID_NDK_LATEST_HOME` in `test-android.yml` (**`-2.37 GB` cache churn/PR**, `-3m36s` to `-4m23s`) |
| [`openai/openai-agents-python`](https://github.com/openai/openai-agents-python) | 31.3k | [#6787](https://github.com/openai/openai-agents-python/pull/6787) [#6792](https://github.com/openai/openai-agents-python/pull/6792) [#6793](https://github.com/openai/openai-agents-python/pull/6793) [#6796](https://github.com/openai/openai-agents-python/pull/6796) | Parallel Windows CI (`~8-10m -> 3m21s-4m34s`), parallel Py 3.14 coverage (`247s -> 137s`), faster Git/tracing/MCP tests *(via [#6781](https://github.com/openai/openai-agents-python/issues/6781))* |
| [`reflex-dev/reflex`](https://github.com/reflex-dev/reflex) | 29.1k | [#8342](https://github.com/reflex-dev/reflex/pull/8342) | Explicit pytest parametrize IDs for large payload doc test cases (**`-7m05s`/PR**) |
| [`zhouxiaoka/autoclip`](https://github.com/zhouxiaoka/autoclip) | 24.3k | [#1241](https://github.com/zhouxiaoka/autoclip/pull/1241) | Workflow concurrency, job timeouts, and dependency caching on CI |
| [`NVIDIA/auto-ontology`](https://github.com/NVIDIA/auto-ontology) | 20.3k | [#1084](https://github.com/NVIDIA/auto-ontology/pull/1084) | RAM-backed `tmpfs` for `pgvector:pg17` CI fixtures + `pnpm` caching |
| [`microsoft/playwright-python`](https://github.com/microsoft/playwright-python) | 15.2k | [#3429](https://github.com/microsoft/playwright-python/pull/3429) | Scale 12-core `macos-15-large` runner from 2 to 6 pytest workers (**`52m -> 33m`**, `-19m`/run) |
| [`GitoxideLabs/gitoxide`](https://github.com/GitoxideLabs/gitoxide) | 12.3k | [#3356](https://github.com/GitoxideLabs/gitoxide/pull/3356) | SHA-pinned `Swatinem/rust-cache` on `gix-reqwest` `unstable` and `wasm` matrix jobs |
| [`lance-format/lance`](https://github.com/lance-format/lance) | 7.5k | [#12783](https://github.com/lance-format/lance/pull/12783) | `rust-cache` on `linux-memtest` release builds + cached `uv pip install` for ML wheels |
| [`TabularisDB/tabularis`](https://github.com/TabularisDB/tabularis) | 5.8k | [#1927](https://github.com/TabularisDB/tabularis/pull/1927) | RAM-backed `tmpfs` for Postgres 16 integration service containers |
| [`t8y2/motty`](https://github.com/t8y2/motty) | 4.4k | [#3273](https://github.com/t8y2/motty/pull/3273) | Dropped redundant `-count=1` + rolling `GOCACHE` reuse across Linux and Windows |
| [`Downvid/downvid`](https://github.com/Downvid/downvid) | 2.1k | [#119](https://github.com/Downvid/downvid/pull/119) | Enabled `setup-go` (`app/go.sum`) and `pnpm` caching across Linux, macOS, and Windows |
| [`mxsm/rocketmq-rust`](https://github.com/mxsm/rocketmq-rust) | 1.6k | [#14753](https://github.com/mxsm/rocketmq-rust/pull/14753) | `Swatinem/rust-cache` on contract jobs + `tmpfs` for Postgres 17 integration tests |

## Reproducible Public Holdout Benchmark

Run `python scripts/greenlight.py <repo>` on this fixed holdout set of 10 large
public repositories (347 workflows total, **zero repo-specific exceptions** in
`audit_ci.py`, zero external dependencies, Python 3.10+ stdlib only):

| Public Holdout Repo | Workflows | Scan Time | Grade (Score) | High-Signal Findings Surfaced |
| :-- | --: | --: | :-- | :-- |
| [`withastro/astro`](https://github.com/withastro/astro) | 24 | 35ms | **B (82/100)** | 1× `missing-concurrency`, 1× `merge-group-paths-filter-guard`, 1× `missing-timeout-minutes` |
| [`facebook/react`](https://github.com/facebook/react) | 26 | 67ms | **B (81/100)** | 3× `missing-timeout-minutes`, 2× `playwright-in-non-web-job` |
| [`prisma/prisma`](https://github.com/prisma/prisma) | 18 | 48ms | **B (76/100)** | 12× `missing-timeout-minutes`, 3× `postgres-without-tmpfs`, 1× `missing-concurrency` |
| [`astral-sh/uv`](https://github.com/astral-sh/uv) | 57 | 273ms | **B (75/100)** | 1× `missing-concurrency`, 1× `missing-cancel-in-progress`, 1× `missing-paths-filter` |
| [`prometheus/prometheus`](https://github.com/prometheus/prometheus) | 15 | 26ms | **C (73/100)** | 6× `missing-timeout-minutes`, 2× `go-cache-disabled`, 1× `missing-concurrency`, 1× `missing-paths-filter` |
| [`supabase/supabase`](https://github.com/supabase/supabase) | 62 | 89ms | **C (70/100)** | 1× `playwright-in-non-web-job`, 1× `missing-concurrency`, 1× `missing-node-cache`, 1× `missing-timeout-minutes` |
| [`apache/airflow`](https://github.com/apache/airflow) | 70 | 428ms | **C (67/100)** | 2× `ci-masked-failure`, 2× `go-cache-disabled`, 1× `missing-paths-filter` (0 broken `needs:` alerts) |
| [`biomejs/biome`](https://github.com/biomejs/biome) | 28 | 70ms | **C (65/100)** | 7× `missing-timeout-minutes`, 3× `missing-concurrency`, 1× `ci-masked-failure` (0 false Rust-cache or `merge_group` alerts) |
| [`getsentry/sentry`](https://github.com/getsentry/sentry) | 39 | 85ms | **C (62/100)** | 2× `ci-masked-failure`, 2× `missing-timeout-minutes`, 1× `missing-concurrency`, 1× `missing-paths-filter` |
| [`caddyserver/caddy`](https://github.com/caddyserver/caddy) | 8 | 30ms | **C (60/100)** | 3× `missing-concurrency`, 3× `missing-timeout-minutes`, 1× `ci-masked-failure`, 1× `missing-go-cache` |

You can also run live telemetry against any public repo right now:

```sh
python scripts/ci_history.py --repo pydantic/pydantic --workflow ci.yml --limit 10
```

## Production Case Studies

Two private production codebases, anonymized. The same tests pass before and
after. Nothing skipped, nothing marked `xfail`, nothing loosened.

**Case A** — Python 3.12, DuckDB, Typst PDF rendering, Playwright, HTTP/SSE. 816 tests.

| | Before | After | What did it |
| :-- | --: | --: | :-- |
| Full suite | 9m20s–20m, flaky | **4m11s** cold, **4m15s** warm, 0 flakes | Server in-process on a thread, one Chromium per worker, DuckDB `threads=1`, longest-first ordering |
| Heavy E2E replay | 109.65s | **26.75s** | Bulk SQL preloads instead of per-row lookups. Output SHA-256 identical to baseline |
| PDF report E2E | 53.5s | **24.4s** | One `typst.Compiler` per worker instead of rescanning system fonts on every render |
| Playwright web suite, 53 tests | ~350s | **77.2s** | Worker-scoped browser, fresh `BrowserContext` per test, CPU semaphore across workers |

**Case B** — Django, PostgreSQL 17 with `FORCE ROW LEVEL SECURITY`, Redis, React and Vitest monorepo.

| | Before | After | What did it |
| :-- | --: | --: | :-- |
| CI, push to green | 40–50m | **7–11m** | Core jobs start at `t=0`, Postgres on `tmpfs` with `TEMPLATE` clones, longest-first sharding |
| Vitest, 166 files | 193s | **72s** | `happy-dom` projects, `isolate: false` only where a shuffled double run proves it safe |
| Migration linter, 43 runs | 4–6m | **3.67s** | One Python process sharing a `MigrationLoader` instead of 43 `manage.py` boots |
| Legal SQL / RLS suite | 87s | **7s** | Flush only tables that have rows; one persistent pool per role with `RESET ALL` |

In both cases the biggest win was not the first thing the agent found.

## Try it

Paste one of these into your agent. They are deliberately ambitious: told to make
tests "faster", agents stop at the first 20%. Told where the floor is, they go
looking for it.

**The full sweep.** Start here.

```text
Use greenlight's test-speed-audit and ci-turbo skills on this repo. Before you
edit anything, snapshot assertion integrity, measure live CI with ci_history.py,
and profile all five layers: harness, database and concurrency, application
hotspots, scheduling/affected-tests, and the CI critical path. Then give me one
plan ranked by minutes saved per PR before editing a file.

Aim for a 10× speedup and sub-second unit tests. Zero weakened assertions,
zero new skips/xfails/.only, zero inflated retries, and prove Rule #2 with
verify_integrity.py at the end.
```

**CI critical path with live telemetry.**

```text
Use ci-turbo. Run scripts/ci_history.py on the last 20 runs, map the real
needs: critical path (p50/p95), setup vs test phase breakdown, shard skew, and
flaky commits. Plan to get PR feedback under 5 minutes with t=0 decoupling,
affected-only PR tests, LPT sharding (<1.25×), merge_group safety, and ci-gate.
```

**Tests that break on every valid change.**

```text
Use high-signal-tests. Find the tests that fail whenever we add a legitimate
feature: hardcoded counts, mirrored registries, snapshot dumps. Classify each
as KEEP_STRICT or SAFE_TO_RELAX and say why. Rewrite only the SAFE_TO_RELAX
ones into structural invariants. Anything touching auth, RLS, ACL, schema or
fail-closed behaviour is KEEP_STRICT, no exceptions.
```

## What's in it

### Commands

Available when installed as a Claude Code plugin. Each one runs the scripts below
first, then returns one complete plan before any edit.

| Command | Does |
| :-- | :-- |
| `/greenlight:audit` | Snapshots Rule #2 integrity, runs `greenlight.py` (stack, test, CI, and optional live history in one pass) plus your stack's profiler, and returns one quantified Master Plan. |
| `/greenlight:ci` | Runs `audit_ci.py`, `detect_stack.py`, and `ci_history.py` over GitHub Actions / GitLab CI / Dockerfiles, maps the real critical path, and returns one plan ranked by minutes saved per PR. |
| `/greenlight:brittle` | Runs `audit_tests.py` and sorts brittle tests into `KEEP_STRICT` and `SAFE_TO_RELAX`. Never touches a security, RLS, ACL or schema invariant. |

### Scripts

Python standard library only. Windows, macOS and Linux. Run everything in one command, or run each check on its own.

- [`scripts/greenlight.py`](scripts/greenlight.py) runs stack detection, CI/Dockerfile audit, static test audit, and optional live CI history (`--with-history` / `--history-json`) in a single pass with a calibrated `A–F` scorecard (per-rule diminishing returns + estimated minutes saved/PR). Supports `--json` and `--strict`.
- [`scripts/ci_history.py`](scripts/ci_history.py) pulls real GitHub Actions runs, **all job attempts (`filter=all`)**, and step timings isolated to a single workflow (never mixing jobs across workflows) to compute the **real `needs:` DAG critical path (p50/p95)**, queue wait time, setup% vs test% per job, strict matrix shard max/min skew (never confusing Node/Python version matrices with shards), flaky reruns (`filter=all` + `run_attempt > 1` + same-SHA reruns), and cancelled runner-minutes wasted. Explicitly labels **measured** telemetry sinks separately from **heuristic** static estimates. Also includes `--compare before.json after.json` and `--generate-durations` to build `.ci/durations.json` straight from local or `main` JUnit XML artifacts.
- [`scripts/verify_integrity.py`](scripts/verify_integrity.py) guards Greenlight Rule #2 with **two layers**: (1) real test-runner collection (`--collect` via `pytest --collect-only`, `vitest list`, `playwright test --list`, `go test -list`, `cargo nextest list`) verifying zero baseline test IDs disappeared, and (2) structural AST/config/snapshot checks catching deleted tests/assertions, weakened comparisons (`assert x == 42` → `assert x`), snapshot baseline tampering (`.snap`/`.ambr`/`*-snapshots/` SHA-256 & inline snapshots, with `--allow-snapshot-updates` for intentional updates), early `return`s inside test functions, loosened numeric tolerances (`1e-6` → `0.5`), skips/xfails/ignores, `.only` filters, test exclusions (`-k 'not ...'`, `exclude:`, `testIgnore`), CI masking/disabling (`|| true`, `continue-on-error: true`, `allow_failure: true`, `if: false`), and inflated retries.
- [`scripts/audit_ci.py`](scripts/audit_ci.py) scans `.github/workflows/*.yml` (following local reusable workflows & composite actions, verifying `needs.<id>.outputs`/artifact dependencies before flagging `needs:`, evaluating `merge_group` `concurrency.group` uniqueness, respecting `setup-uv@v5+` auto-caching and general cache inputs), `.gitlab-ci.yml` (recursively resolving local `include:` and `extends:` templates), and `Dockerfile*` (layer ordering `COPY . .` before deps, BuildKit cache mounts, `.dockerignore`).
- [`scripts/detect_stack.py`](scripts/detect_stack.py) detects stacks, DBs, runners, GitHub Actions, GitLab CI, Dockerfiles, and prints exact **baseline**, **deep profile**, and **affected-only PR** commands (`pytest --testmon`, `vitest --changed`, `turbo --affected`, `nx affected`, `cargo nextest -E 'rdeps(...)'`).
- [`scripts/audit_tests.py`](scripts/audit_tests.py) scans test files across Python, TypeScript/JS, Go, Java and Rust for fixed sleeps, cold subprocess and per-test browser launches, `autouse` `mktemp` storms, uncached YAML loads in loops, brittle magic counts (`>= 5`), skipped tests, `@DirtiesContext`, Django flush cache traps, and Go `t.Setenv` + `t.Parallel`, plus a Vitest `isolate: false` partition map.

### Real Anti-Cheat Guardrail (Hook + Runner-Collection Verifier)

Greenlight guards Rule #2 ("zero deleted assertions, zero skips, zero cheating") on **two** layers (honestly scoped: static + collection checks catch structural shortcuts and dropped tests, and should always be paired with real test execution and review):

1. **Real-time `PostToolUse` hook ([`hooks/hooks.json`](hooks/hooks.json) + [`scripts/guardrail_hook.py`](scripts/guardrail_hook.py)):** Inspects `Edit`/`MultiEdit`/`Write` and shell (`Bash`) edits to test files (including native `node:test`), snapshot baselines (`.snap`, `.ambr`, `__snapshots__/`, `*-snapshots/`), CI workflows (`.github/workflows/*.yml`, `.gitlab-ci.yml`), and test runner configs (`playwright.config.*`, `vitest.config.*`, `jest.config.*`, `pytest.ini`, `pyproject.toml`, `nextest.toml`). Immediately flags **deleted test files/assertions**, **weakened comparisons** (`assert x == 42` → `assert x`, `.toBe()` → `.toBeTruthy()`, `assert.strictEqual()` → `assert.ok()`), **snapshot tampering** (modified/deleted `.snap`/`.ambr` baselines, rewritten `toMatchInlineSnapshot` literals, and `jest -u` / `vitest -u` / `--updateSnapshot` / `--snapshot-update` / `cargo insta accept`), **early `return`s inside tests**, **loosened tolerances** (`1e-6` → `0.5`), **deleted tests**, `@pytest.mark.xfail`/`skip`, `it.only`/`test.only`/`describe.only`/`{ only: true }`/`fit`, `describe.skip`/`test.todo`/`it.todo`/`t.skip`/`t.todo`/`{ skip: true }`/`{ todo: true }`/`test.fixme`/`xit`, `@Disabled`/`@Ignore`, `#[ignore]`, `t.Skip*`, fixed sleeps, test exclusion flags/configs (`-k 'not ...'`, `exclude:`, `testIgnore`), CI masking/disabling (`|| true`, `continue-on-error: true`, `allow_failure: true`, `if: false`), vacuous assertions (`assert True`), and inflated retry counts (`retries: 0 -> 3`, `--reruns`). Set `GREENLIGHT_GUARDRAIL_BLOCK=1` for hard blocking mode.
2. **Baseline-vs-After verifier ([`scripts/verify_integrity.py`](scripts/verify_integrity.py)):** Compares structural counts AND **actual runner-collected test IDs** (`--collect`: `pytest --collect-only`, `vitest list`, `playwright test --list`, `go test -list`, `cargo nextest list`) before vs. after (or structural diff against `--base main`) and exits `1` on any regression.

### Skills

Each `SKILL.md` is a short router (~110 lines). It loads only the playbooks that match your repo, keeping agent context lean.

| Skill | Use it for |
| :-- | :-- |
| [`test-speed-audit`](skills/test-speed-audit/SKILL.md) | Slow or flaky suites. Five-layer sweep, Rule #2 snapshot, one plan, stack fixes behind isolation and determinism checks. Ships with [20 production pitfalls](skills/test-speed-audit/references/pitfalls-and-guardrails.md). |
| [`ci-turbo`](skills/ci-turbo/SKILL.md) | Slow pipelines. Live `ci_history.py` critical-path telemetry, `t=0` decoupling, affected-only PR runs, LPT sharding, `merge_group`, timeouts, Dockerfiles. See [GitHub Actions patterns](skills/ci-turbo/references/github-actions-patterns.md), [GitLab CI patterns](skills/ci-turbo/references/gitlab-ci-patterns.md), and [runtimes & affected-test ROI](skills/ci-turbo/references/runtimes-bun-uv-runners.md). |
| [`high-signal-tests`](skills/high-signal-tests/SKILL.md) | Tests that break on refactors and catch nothing. See the [brittle vs. invariant rubric](skills/high-signal-tests/references/brittle-vs-invariant.md) and [fast-by-design patterns](skills/high-signal-tests/references/fast-by-design-patterns.md). |

### Stack playbooks

| Stack | Playbook | Covers |
| :-- | :-- | :-- |
| Python | [`python-pytest-db.md`](skills/test-speed-audit/references/stacks/python-pytest-db.md) | `pytest-xdist`, `pytest-testmon`, Django/FastAPI, Postgres `tmpfs` + `TEMPLATE`, selective flush, DuckDB `threads=1`, Typst font reuse, LPT ordering, `uv` |
| TypeScript | [`js-vitest-bun.md`](skills/test-speed-audit/references/stacks/js-vitest-bun.md) | `bun test` vs Vitest multi-project, `isolate: false`, Vitest 4 `vmThreads`, cgroup RAM sizing, `vitest --changed`, `turbo --affected`, `nx affected`, `oxlint`, `tsgo` |
| Playwright | [`playwright-e2e.md`](skills/test-speed-audit/references/stacks/playwright-e2e.md) | Worker-scoped browser, CPU semaphore, clean SSE shutdown, `storageState` / TOTP watermarks, `--shard` + `blob` merge, `--only-changed` |
| Go | [`go-test.md`](skills/test-speed-audit/references/stacks/go-test.md) | Keeping `GOCACHE` useful (drop `-count=1`), `t.Parallel()` with `t.Cleanup`, splitting `-race`, `gotestsum` sharding, `golangci-lint` v2 |
| Rust | [`rust-nextest.md`](skills/test-speed-audit/references/stacks/rust-nextest.md) | `cargo-nextest` archives, hash partitions, `rdeps()` affected PRs, `sccache` + `CARGO_INCREMENTAL=0`, `rust-lld`/`mold`, `cargo-hakari` |
| JVM | [`ci-turbo/SKILL.md`](skills/ci-turbo/SKILL.md) | Six rules for Spring Boot: kill `@DirtiesContext`, `@MockitoBean`, `TestContext` cache, slices, Testcontainers `tmpfs`, Gradle build cache |

## Rules the skills enforce

1. **Measure before editing.** Live CI critical path (`ci_history.py`), baseline wall times, and real profiles for every layer.
2. **Never delete, skip, mask, or soften an assertion.** Guarded in real time by `guardrail_hook.py` and verified against runner collection + structural diffs by `verify_integrity.py --collect`.
3. **Test-only speedups stay in tests.** `fsync=off`, `tmpfs`, fast password hashers, and `debug = 0` never reach production config.
4. **Prove isolation.** Parallel and shuffled runs pass twice in a row (`pytest -n auto`, Vitest `--sequence.shuffle.files`, `go test -race -shuffle=on`, `cargo nextest`), with zero orphan processes.
5. **Keep the escape hatches.** Tests that really check CLI stdout, a killed process, or a trigger edge case keep an explicit opt-in to the slow path.

## Layout

```text
.claude-plugin/        plugin and marketplace manifests for Claude Code
plugin.json            Antigravity manifest
pyproject.toml         zero-dependency greenlight-ci PyPI package & CLI entrypoints
action.yml             composite GitHub Action (CI scorecard + Rule #2 PR gate)
commands/              /greenlight:audit, /greenlight:ci, /greenlight:brittle
hooks/                 auto-discovered PostToolUse anti-cheat guardrail hook
scripts/               greenlight.py, ci_history.py, verify_integrity.py,
                       detect_stack.py, audit_ci.py, audit_tests.py, guardrail_hook.py
skills/
  test-speed-audit/    SKILL.md, 20 pitfalls, five stack playbooks
  ci-turbo/            SKILL.md, GitHub Actions, GitLab CI, runtimes/affected-tests
  high-signal-tests/   SKILL.md, brittle-vs-invariant rubric, fast-by-design patterns
tests/                 zero-dependency self-tests for all scripts, hook, and skills
.github/workflows/     CI for this repo, which dogfoods every auditor + Rule #2 gate
```

## Contributing

The most useful contributions are measured: a technique, the before and after,
the command that produced it, and what it can break. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE).
