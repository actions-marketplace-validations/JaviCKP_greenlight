---
name: test-speed-audit
description: >-
  Run a complete 5-layer diagnostic sweep and accelerate slow or flaky test
  suites across Python (pytest/Django/FastAPI/PostgreSQL/DuckDB/SQLite),
  TypeScript/JS (Vitest 3-4/Bun/Node `node --test`/React/Next.js), Playwright E2E, Go (go test),
  and Rust (cargo-nextest) by 2x-10x without weakening assertions, security
  invariants, or isolation. Emits ONE complete Master Plan upfront before edits.
---

# Test Speed Audit

Treat slow test suites as bugs and eliminate them in **one complete pass**: capture an anti-cheat integrity snapshot and instant 5-layer telemetry first, present **ONE quantified Master Plan**, and execute cleanly with zero piecemeal "Wave 1 done, oh wait we missed N+1 SQL and PDF font reloads" loops.

**Relentless Engineering Ambition:** Push every suite toward the **physical hardware floor** — **sub-second unit suites**, **10×–100× faster hot loops**, and **<2-minute PR CI**. Never settle for an incremental 15–20% tweak when a 5×–50× architectural lever exists (eliminating subprocess boots, `tmpfs` + `TEMPLATE` DB clones, worker browser singletons, compiler/font-world reuse, affected-only PR runs, `t=0` CI decoupling) — and **NEVER weaken a single assertion, security check, or isolation guarantee**.

## Non-Negotiable Rules

1. **Snapshot integrity & audit all 5 layers BEFORE proposing or making any edit.** Capture a baseline with `scripts/verify_integrity.py snapshot` and run `scripts/greenlight.py .` across harness, DB/concurrency, core hotspots, scheduling/affected-tests, and CI critical path in one shot.
2. **Never weaken coverage, assertions, retries, or security invariants.** Keep all RLS, ACL, fail-closed, schema conformance, and canonical output hashes 100% intact. Prove it at the end with `scripts/verify_integrity.py verify`.
3. **Scope unsafe speedups strictly to test/CI.** `fsync=off`, `tmpfs`, fast password hashers, or `debug = 0` must never leak into production defaults.
4. **Prove isolation, never assume it.** Verify parallel stability (`pytest -n auto` ×2, Vitest `--sequence.shuffle.files` ×2, `go test -race -shuffle=on`, `cargo nextest`) and confirm zero orphan processes.
5. **Keep escape hatches.** Preserve explicit opt-ins (`subprocess=True`, full-flush fallback) for tests that genuinely verify CLI stdout, process death, or DB trigger/privilege edges.

---

## Step 1: Complete 5-Layer Diagnostic Sweep (Mandatory Before Any Edit)

### 1A. Snapshot Rule #2 Integrity & Run Instant Stack, Test & CI Telemetry First

Always invoke Greenlight's zero-dependency stdlib tools first (`<plugin_root>` is `${CLAUDE_PLUGIN_ROOT}` in Claude Code or this plugin's directory in Antigravity/Cursor/Codex/OpenCode):

```bash
python <plugin_root>/scripts/verify_integrity.py snapshot . --collect --output .greenlight-baseline.json
python <plugin_root>/scripts/greenlight.py .
```

`greenlight.py` runs `scripts/detect_stack.py`, `scripts/audit_tests.py`, and `scripts/audit_ci.py` in one pass with a calibrated 0–100 scorecard (add `--with-history` or run `scripts/ci_history.py .` to pull live GitHub Actions critical-path timings).

### 1B. Capture Baseline & Deep Hotspots for the Repo's Stack(s)

| Stack | Baseline Wall + Top Slowest | Deep Hotspot Profiler | Affected-Only PR Mode |
| :--- | :--- | :--- | :--- |
| **Python / pytest** | `pytest --durations=25 --durations-min=0.5` | `python -m cProfile -s cumtime -m pytest -n0 <slow_file>` | `pytest --testmon` |
| **TS / JS (Vitest / Bun)** | `vitest run --reporter=verbose` | `vitest run --cpu-prof` / inspect `vi.mock` & barrels | `vitest run --changed=origin/main` / `turbo run test --affected` / `nx affected -t test` |
| **Node (`node --test`)** | `node --test --test-reporter=spec` | `node --cpu-prof --test <slow_file>` / `--test-concurrency` | `node --test <changed_files>` + duration-balanced sharding |
| **Playwright E2E** | `playwright test --reporter=list` or `pytest -m web --durations=20` | `--trace=on` / inspect browser launches, worker slots, sleeps | `playwright test --only-changed=origin/main` |
| **Go (`go test`)** | `gotestsum --format testname -- -v ./...` or `go test -json ./...` | `go test -cpuprofile=cpu.out -memprofile=mem.out ./pkg/...` | `go test ./...` (drop `-count=1` to keep `GOCACHE`) |
| **Rust (`cargo-nextest`)** | `cargo nextest run --status-level=slow` | `cargo build --tests --timings` | `cargo nextest run -E 'rdeps(package(<crate>))'` |

### 1C. Inspect ALL 5 Layers in One Shot

Do **not** skip a layer just because an earlier layer already looks slow:

1. **Layer 1 — Test Harness & Isolation Overhead**
   Check for per-test `subprocess.Popen`/server boots, repeated CLI invocations in loops (e.g., 43× `manage.py`), `autouse` NTFS/disk temp-dir storms, per-test browser launches, or heavy session/context rebuilds (`@DirtiesContext`, redundant builds).
2. **Layer 2 — Database & Concurrency Overhead**
   Check for disk-backed Postgres lacking `tmpfs` + `TEMPLATE` clones + `fsync=off`, full-schema flushes / `ALTER TABLE` trigger loops vs. selective flush, container cgroup RAM vs. `os.availableParallelism()` OOMs (Vitest/Node), serial shared-actor E2E auth/TOTP waits, embedded DB thread oversubscription (DuckDB `threads=1`), DB lockfiles vs. OS locks, missing per-role pools, or unparallelized Go subtests (`t.Parallel()`).
3. **Layer 3 — Core App & Test-Call Hotspots**
   Profile the top slowest *call* phases: N+1 SQL or per-row grant/provenance loops, uncached YAML/JSON reads or PDF/font compilation (e.g., `typst.Compiler` font-world reuse), O(N²) string/regex loops, slow password hashers (`PBKDF2`), pure-Python `jsonschema`, slow debug-mode Rust crypto crates, or unused downstream work that can short-circuit.
4. **Layer 4 — Scheduling, Affected-Only PRs & Suite Quality**
   Check for tail stragglers (missing LPT ordering in `pytest_collection_modifyitems`, stale `durations.json`, unsharded Playwright/nextest), full-monorepo runs on single-file PRs (adopt `pytest-testmon`, `vitest --changed`, `turbo --affected`, `nx affected`, `nextest -E 'rdeps(...)'`), shard-order DB pollution, E2E selector drift, global `go test -count=1`, and brittle magic-count tests (cross-apply `high-signal-tests`).
5. **Layer 5 — CI Critical Path & Dockerfiles**
   Inspect `.github/workflows/*.yml`, `.gitlab-ci.yml`, and `Dockerfile*` (plus live `ci_history.py` timings) for serial `needs:` blocking core tests, missing `timeout-minutes` / `merge_group` / caches / `paths-filter` + `ci-gate`, or `COPY . .` before dep installs (coordinate with `ci-turbo`).

---

## Step 2: Emit ONE Complete, Quantified Master Plan Upfront

Before editing any file, present **one unified Master Plan** covering **100%** of bottlenecks discovered across Layers 1–5:

```markdown
### Master Optimization Plan (Baseline: <cold> cold / <warm> warm, <N> tests)

| # | Layer | Bottleneck & Measured Cost | Exact Files | Concrete Fix | Est. Delta | Guardrail |
| :-: | :--- | :--- | :--- | :--- | :---: | :--- |
| 1 | L1 Harness | ... | `path/to/file` | ... | -45s | Keep `subprocess=True` escape hatch |
| 2 | L2 DB/Conc | ... | `path/to/file` | ... | -60s | Test-only `tmpfs` + `RESET ALL` |
| 3 | L3 Core | ... | `path/to/file` | ... | -35s | Verify canonical SHA-256 parity |
| 4 | L4 Sched | ... | `path/to/file` | ... | -25s | `ci_history.py --generate-durations` |
| 5 | L5 CI | ... | `.github/...` | ... | -4m CI | `ci-gate` + `merge_group` safe |

**Projected Total:** <before> → **<after>** (<X>× speedup) | **Execution Order:** 1 → 2 → 3 → 4 → 5
```

Execute cleanly in dependency order (Harness/DB → Core Hotspots → Concurrency/Scheduling → CI), re-measuring after major groups.

---

## Step 3: Load ONLY the Matching Stack Playbook(s)

Keep context lean — read **only** the 1–2 stack references present in the target repository, plus the pitfalls checklist:

- **Python (`pytest`, Django, FastAPI, PostgreSQL, DuckDB, SQLite, `typst`, `uv`, `ruff`, `pytest-testmon`)** → [references/stacks/python-pytest-db.md](references/stacks/python-pytest-db.md)
- **TypeScript / JavaScript (`Vitest 3/4`, `Bun`, React, Next.js, `happy-dom`, `vmThreads`, `oxlint`, `tsgo`, Turborepo/Nx)** → [references/stacks/js-vitest-bun.md](references/stacks/js-vitest-bun.md)
- **Playwright & Browser E2E (worker singleton, semaphores, SSE shutdown, `anyio`, `--shard` + `blob`, `--only-changed`)** → [references/stacks/playwright-e2e.md](references/stacks/playwright-e2e.md)
- **Go (`go test`, `t.Parallel()`, `-race` split, `gotestsum`, PG `TEMPLATE`, `golangci-lint` v2)** → [references/stacks/go-test.md](references/stacks/go-test.md)
- **Rust (`cargo-nextest`, `--archive-file` + `--partition hash` + `rdeps()`, `sccache`, `mold`/`lld`, `cargo-hakari`)** → [references/stacks/rust-nextest.md](references/stacks/rust-nextest.md)
- **Production Pitfalls & Hard Guardrails (20 real production traps)** → [references/pitfalls-and-guardrails.md](references/pitfalls-and-guardrails.md) *(always skim before touching locks, caches, or shared pools)*

---

## Step 4: Mandatory Verification Gate

Never declare completion until all five checks pass and are reported:

1. **Rule #2 Integrity & Collection Gate:** Run `python <plugin_root>/scripts/verify_integrity.py verify . --baseline .greenlight-baseline.json --collect` (or `--base main`) and confirm **PASS** (0 dropped runner-collected tests, 0 deleted/weakened assertions, 0 early returns, 0 loosened tolerances, 0 new skips/exclusions/`if: false`/`|| true`, 0 inflated retries).
2. **Before / After Benchmark Table:** Cold + warm wall times, identical passing test count.
3. **Parallel & Order-Independence Proof:**
   - Python: `pytest -n auto` green **2×** + 0 orphan processes; shared-DB DDL tests roll back cleanly and full-flush fallbacks clear ORM caches.
   - TS/JS: `vitest run --sequence.shuffle.files` green **2× consecutively** whenever `isolate: false` is used.
   - Node (`node --test`): tune `--test-concurrency`, use duration-balanced sharding across CI matrices, and enforce `verify_integrity.py` as a CI gate.
   - Go: `gotestsum -- -race -shuffle=on ./...` green without `-count=1`.
   - Rust: `cargo nextest run` green across all workspace targets with 0 leaked subprocesses.
4. **Determinism / Fidelity Parity:** For E2E replays, PDF/report renders, or fixture generators, confirm canonical SHA-256 hashes match baseline.
5. **Refresh Duration & Shard Maps:** Regenerate `.ci/durations.json` automatically via `python <plugin_root>/scripts/ci_history.py --generate-durations` after >25% speedups.

---

## Upstream PR & Verification Discipline

- **Split into atomic, single-concern PRs:** Keep OS parallelization (e.g., Windows/macOS `pytest-xdist`), core test-hotspot fixes, and parallel coverage in separate PRs rather than one mega-PR so maintainers can review, bisect, and merge each lever independently.
- **Prove exact test-ID partition equality & count parity:** Whenever splitting parallel + serial phases (`-m "not serial"` + `-m serial`), verify `parallel_ids ∪ serial_ids == full_ids` and `parallel_ids ∩ serial_ids == ∅`, and report identical passing, skip, and coverage % counts before vs. after.
- **Benchmark 3x before vs. 3x after on small CI cache tweaks:** For Go/Node/Python setup-cache changes, measure 3 consecutive runs before vs. 3 warm runs after to confirm cache save/restore overhead does not cancel out the speedup.
