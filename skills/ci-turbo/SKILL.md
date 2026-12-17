---
name: ci-turbo
description: >-
  Run a complete 5-layer CI & suite diagnostic sweep upfront using live GitHub
  Actions telemetry (`ci_history.py`) + static auditing (`audit_ci.py`), and
  accelerate GitHub Actions, GitLab CI, and Docker builds by 2x-6x via t=0
  decoupling, LPT/hash sharding, affected-only PR runs, merge-queue safety,
  and ROI-driven native toolchains/runners. Emits ONE Master Plan upfront.
---

# CI Turbo

Treat slow CI as a bug and attack the **entire critical path** — live run telemetry, workflow DAG, caching, sharding, affected-only PR runs, Dockerfiles, runners, **and** slow workloads inside jobs. Measure real CI history + all 5 layers first, and deliver **ONE complete Master Plan** before editing YAML.

**Relentless Engineering Ambition:** Push toward the **physical hardware floor** — **<2-minute PR CI**, **sub-second unit suites**, and **10×–100× hot-loop speedups**. Never settle for a 15–20% YAML tweak when a 5×–50× architectural lever exists (`t=0` decoupling, build-once artifacts, affected-only PR tests, LPT/hash sharding, DB `tmpfs`, native toolchains, L1–L4 suite fixes) — and **NEVER weaken a single assertion, security check, `main`/`merge_group` coverage gate, or isolation guarantee**.

## Non-Negotiable Rules

1. **Measure REAL CI telemetry + run static auditors across all 5 layers BEFORE editing YAML.** Always run `audit_ci.py`, `detect_stack.py`, and `ci_history.py` upfront so findings are ranked by **minutes saved per PR**.
2. **Never weaken `main` / `merge_group` coverage or mask failures.** Affected-only PR tests and path filters speed up PR feedback; `main` and `merge_group` (or GitLab merge trains) always run the full matrix. Never use `|| true`, `continue-on-error: true`, or `allow_failure: true` on tests.
3. **Never silently hang required status checks.** Pair `paths-filter` with a lightweight `if: always()` aggregator job (`ci-gate`) and point Branch Protection only to `ci-gate`.
4. **Automate shard weight refreshes.** Generate `.ci/durations.json` from `main` JUnit XMLs via `scripts/ci_history.py --generate-durations` after every >25% speedup so LPT packers stay balanced (<1.25×).
5. **Protect the focal fast path & prove Rule #2 before merging.** Keep transversal CI/harness edits out of feature PRs, set `timeout-minutes` on every test/build job, and run `scripts/verify_integrity.py verify . --base main` to prove 0 deleted assertions, 0 new skips, and 0 inflated retries.

---

## Step 1: Complete 5-Layer CI & Live Critical-Path Diagnostic Sweep

First, run Greenlight's zero-dependency stdlib auditors (`<plugin_root>` is `${CLAUDE_PLUGIN_ROOT}` in Claude Code or this plugin's directory in Antigravity/Cursor/Codex/OpenCode):

```bash
python <plugin_root>/scripts/audit_ci.py .
python <plugin_root>/scripts/detect_stack.py .
python <plugin_root>/scripts/ci_history.py . --limit 20 --save-snapshot before_ci.json
```

`ci_history.py` computes the **real `needs:` DAG critical path (p50/p95)**, queue wait time, setup% vs test% per job, real matrix shard max/min skew, flaky commits, cancelled runner-minute waste, and ranks every optimization by **minutes saved per PR**. Inspect all **5 layers** in one shot:

| Layer | What to Inspect in CI + Repo | Classic Red Flags |
| :--- | :--- | :--- |
| **1. Harness & Boot Overhead** | Setup steps, test runners, browser installs, Dockerfiles | `npm run build` or `playwright install` inside backend/core jobs; `COPY . .` before dep install in `Dockerfile`; rebuilding Rust/Go/web assets per shard instead of build-once |
| **2. DB & Concurrency** | Service containers, test DB config, worker counts | Postgres without `tmpfs`/`fsync=off`/`TEMPLATE`; DuckDB thread oversubscription; Vitest/Chromium cgroup OOMs (`availableParallelism()` or low `NODE_OPTIONS` heap caps); `-race` blocking fast PR loop |
| **3. Core Build & Test Hotspots** | Slowest steps/tests inside critical-path jobs | N+1 SQL, uncached PDF/font/YAML compilation, slow `tsc`/`eslint`, Rust DWARF linking without `mold`/`lld`/`debug = 0`/`cargo-hakari`, Go `-count=1` busting `GOCACHE` |
| **4. Scheduling & Suite Quality** | Shard max/min ratio, flaky reruns, affected-only PRs | Max/min shard ratio >1.25×; missing LPT (`durations.json`), Playwright `--shard`+`blob`, or `nextest --partition hash`; full monorepo tests on 1-file PRs instead of `pytest-testmon`/`vitest --changed`/`turbo --affected`/`nx affected`/`rdeps()` |
| **5. CI Critical Path & Infra** | `needs:` graph, concurrency, `merge_group`, timeouts, caches | Serial `needs:` blocking core tests at `t=0`; no `cancel-in-progress`/`interruptible`; missing `timeout-minutes`; missing caches/BuildKit `zstd`; no `paths-filter`+`ci-gate`; `|| true`/`continue-on-error` masking failures |

---

## Step 2: Emit ONE Complete, Quantified Master Plan Upfront

Before editing any workflow or test file, present **one prioritized Master Plan** ordered by **measured minutes saved per PR**:

```markdown
### CI + Suite Master Plan (Measured p50 Critical Path: <X>m, Billable: <Y>m/PR)

| # | Layer | Critical-Path Sink & Evidence | Exact Files | Fix | Est. Delta | Guardrail |
| :-: | :--- | :--- | :--- | :--- | :---: | :--- |
| 1 | L5 CI | Backend waits on web build | `.github/workflows/ci.yml` | Decouple core at `t=0` + `timeout-minutes` | -3m30s | Keep `fail-fast: false` on shards |
| 2 | L4 Affected | 1-file PR runs full monorepo | `.github/workflows/ci.yml` | `vitest --changed` / `pytest --testmon` / `turbo --affected` | -5m00s PR | Full suite on `main` & `merge_group` |
| 3 | L2 DB | Disk-backed PG service | `.github/workflows/ci.yml` | `tmpfs` + `fsync=off` | -2m10s | Ephemeral CI service only |
| 4 | L4 Shard | Shard 3 straggler (2.1× skew) | `.ci/durations.json` | `ci_history.py --generate-durations` + LPT | -3m40s | Auto-refresh from `main` JUnit |
| 5 | L1 Docker | `COPY . .` before deps | `Dockerfile` | Lockfile-first + `--mount=type=cache` + `.dockerignore` | -2m00s | Pin lockfile `--frozen` |

**Projected Critical Path:** <before> → **<after>** (<X>× faster) | **Handoffs:** Execute L1–L4 code fixes via `test-speed-audit` / `high-signal-tests` in the same campaign.
```

---

## Step 3: Execute the 5 CI Turbo Levers (GitHub Actions & GitLab CI)

1. **Decouple at `t=0` (Zero-Cost Critical-Path Win):** Start core tests, lint (`ruff`/`oxlint`/`golangci-lint --new-from-merge-base=main`), typecheck (`tsgo`/`mypy`), and builds in parallel at `t=0` (GitLab: `needs: []`). Build once and pass artifacts (`actions/upload-artifact@v7`, `actions/download-artifact@v8`, `cargo nextest archive`).
2. **Run Only Affected Tests on PRs + Balance Shards (<1.25×):** On PRs, run `pytest --testmon`, `vitest --changed`, `turbo run test --affected`, `nx affected -t test`, or `cargo nextest run -E 'rdeps(package(...))'` (always full matrix on `main` & `merge_group`). Refresh `.ci/durations.json` via `scripts/ci_history.py --generate-durations`, keep `fail-fast: false` on sharded matrices, and emit `$GITHUB_STEP_SUMMARY` failure digests.
3. **Cache by Content Hash, Fix Dockerfiles, Set Timeouts & Cancel Stale Runs:** Enable PR-only `concurrency` keyed on `github.event.pull_request.number || github.run_id` with `cancel-in-progress: ${{ github.event_name == 'pull_request' }}` (using `github.run_id` prevents queued `main`/`merge_group`/`workflow_dispatch` runs from evicting each other; GitLab: `default: interruptible: true`) and explicit `timeout-minutes`. Use `astral-sh/setup-uv@v10` (or `prune-cache: false` on `@v5`/`@v6` for prebuilt ML wheels), `actions/setup-node@v7`, `actions/setup-go@v7` (with rolling `GOCACHE` for `go test`), `Swatinem/rust-cache@v2` (set `cache: false` if also using `actions-rust-lang/setup-rust-toolchain`) + `sccache` (`CARGO_INCREMENTAL: 0`), lockfile-first `Dockerfile` + `--mount=type=cache` + `docker/build-push-action@v7` (`compression=zstd`).
4. **Split PR Focal vs. `main` / `merge_group` Full Matrix:** Gate heavy surfaces on PRs with `dorny/paths-filter@v4` (include `.github/workflows/**` + lockfiles, force true on `push` & `merge_group`) and enforce branch protection strictly via a single `if: always()` `ci-gate` job.
5. **Upgrade Toolchains & Runners by Measured ROI:** Swap `pip`→`uv`, `eslint`→`oxlint --type-aware`, `tsc`→`tsgo`, `cargo test`→`cargo-nextest` + `mold`/`lld`, and benchmark ARM64 (`ubuntu-24.04-arm`) or NVMe runners (Blacksmith, WarpBuild, Depot) once software bottlenecks are cleared.

> **Bonus Cheat Sheet — Java / Spring Boot CI:** Kill `@DirtiesContext`; standardize `@MockitoBean` in a shared base class; audit `org.springframework.test.context.cache=DEBUG`; prefer test slices (`@WebMvcTest`, `@DataJpaTest`); share a singleton `@ServiceConnection` Testcontainers DB on `tmpfs`; enable `gradle/actions/setup-gradle@v6` (`--build-cache --parallel`).

---

## Step 4: Load References Only as Needed

- **GitHub Actions YAML templates (`t=0`, LPT, Playwright blob, nextest archive, `paths-filter@v4`, `merge_group`, affected-only PRs, Dockerfile)** → [references/github-actions-patterns.md](references/github-actions-patterns.md)
- **GitLab CI templates (`needs: []`, `parallel:`, `cache:key:files`, `interruptible: true`, `rules:changes`, merge trains)** → [references/gitlab-ci-patterns.md](references/gitlab-ci-patterns.md)
- **Toolchain, affected-test & runner ROI matrix** → [references/runtimes-bun-uv-runners.md](references/runtimes-bun-uv-runners.md)

---

## Step 5: Mandatory Verification Gate

Before merging CI changes, verify and report all four proofs:
1. **Before → After Telemetry Proof:** Run `python <plugin_root>/scripts/ci_history.py --compare before_ci.json after_ci.json` showing push-to-green p50/p95, critical path, shard max/min (<1.25×), flake rate, and cancelled waste.
2. **Rule #2 Integrity Gate:** Run `python <plugin_root>/scripts/verify_integrity.py verify . --base main` (0 deleted tests/assertions, 0 new skips/xfails/.only, 0 `|| true`/`continue-on-error: true`, 0 inflated retries).
3. **Warm Cache & Strict Audit Proof:** Confirm `audit_ci.py . --strict` passes and cache hits occur on a code-only commit.
4. **Branch Protection & Merge Queue Safety:** Confirm docs-only PR, full-stack PR, and `merge_group` resolve `ci-gate` cleanly.

---

## Upstream PR & Verification Discipline

- **Split multi-layer speedups into atomic, single-concern PRs:** Land OS parallelization (Windows/macOS `pytest-xdist`), test-hotspot cleanups, and parallel coverage as separate PRs instead of one mega-PR so each change is trivial to review and revert.
- **Prove exact test-ID partition equality & count parity:** When pairing `pytest -n ... -m "not serial"` with a `-m serial` phase (or parallel coverage + `coverage combine`), prove `parallel_ids ∪ serial_ids == full_ids` and `parallel_ids ∩ serial_ids == ∅`, plus identical passing, skip, and coverage % counts before vs. after.
- **Benchmark 3x before vs. 3x after on small CI cache tweaks:** For Go/Node/Python setup-cache additions, compare 3 consecutive runs before vs. 3 warm runs after to confirm cache save/restore overhead does not erase the net wall-time gain.
