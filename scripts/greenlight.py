#!/usr/bin/env python3
"""Unified zero-dependency audit entrypoint and calibrated scorecard for Greenlight.

Runs stack detection, CI bottleneck audit (GitHub Actions, GitLab CI, Dockerfiles),
static test-suite audit, and optional live GitHub Actions telemetry (`--with-history`)
in a single pass, emitting a calibrated 0-100 scorecard with per-rule diminishing
returns, estimated minutes saved per PR, Vitest isolate partition stats, and exact
next commands.

Usage:
    python scripts/greenlight.py [path|owner/repo|https://github.com/owner/repo] [--json] [--strict] [--top N]
    python scripts/greenlight.py [path|owner/repo] --with-history [--repo owner/name] [--limit 20]
    python scripts/greenlight.py [path|owner/repo] --history-json snapshot.json
"""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import urllib.parse
from collections import defaultdict
from pathlib import Path
from typing import Any

_SCRIPTS_DIR = Path(__file__).resolve().parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

import audit_ci  # noqa: E402
import audit_tests  # noqa: E402
import ci_history  # noqa: E402
import detect_stack  # noqa: E402


# Per-rule diminishing-returns scoring weights: (first_occurrence_pts, max_rule_cap_pts, est_min_saved_per_pr)
_CI_RULE_WEIGHTS: dict[str, tuple[float, float, float]] = {
    "serial-needs-build-blocks-core": (14.0, 24.0, 3.0),
    "gitlab-serial-stage-blocks-core": (14.0, 24.0, 3.0),
    "playwright-in-non-web-job": (12.0, 20.0, 1.5),
    "ci-masked-failure": (15.0, 25.0, 0.0),
    "dockerfile-copy-before-deps": (12.0, 18.0, 2.0),
    "missing-concurrency": (10.0, 18.0, 1.5),
    "missing-cancel-in-progress": (10.0, 18.0, 1.5),
    "gitlab-missing-interruptible": (10.0, 16.0, 1.5),
    "go-test-count-1": (12.0, 20.0, 1.5),
    "cargo-incremental-with-sccache": (12.0, 20.0, 2.0),
    "missing-rust-cache": (10.0, 18.0, 2.5),
    "duplicate-rust-cache": (5.0, 10.0, 0.8),
    "asymmetric-os-xdist": (10.0, 18.0, 2.5),
    "serial-coverage-pytest": (6.0, 12.0, 1.5),
    "pip-without-uv-or-cache": (10.0, 18.0, 1.2),
    "postgres-without-tmpfs": (6.0, 12.0, 1.5),
    "unsharded-playwright": (7.0, 12.0, 3.0),
    "missing-paths-filter": (5.0, 10.0, 2.0),
    "missing-node-cache": (6.0, 12.0, 0.8),
    "missing-uv-cache": (5.0, 10.0, 0.8),
    "uv-cache-prunes-wheels": (4.0, 8.0, 1.0),
    "missing-go-cache": (6.0, 12.0, 1.0),
    "go-cache-disabled": (6.0, 12.0, 1.0),
    "gitlab-missing-cache": (6.0, 12.0, 1.0),
    "matrix-missing-fail-fast-false": (5.0, 10.0, 0.5),
    "vitest-low-heap-cap": (6.0, 12.0, 1.0),
    "merge-group-cancel-in-progress": (6.0, 10.0, 0.5),
    "merge-group-paths-filter-guard": (6.0, 10.0, 0.5),
    "dockerfile-missing-dockerignore": (5.0, 8.0, 0.6),
    "missing-timeout-minutes": (2.0, 5.0, 0.1),
    "gitlab-missing-timeout": (2.0, 5.0, 0.1),
    "missing-bun-cache": (2.0, 4.0, 0.3),
    "outdated-eol-action": (2.0, 5.0, 0.1),
    "dockerfile-missing-cache-mount": (2.0, 4.0, 0.5),
}

_SEVERITY_DEFAULTS: dict[str, tuple[float, float, float]] = {
    "high": (10.0, 20.0, 1.2),
    "medium": (5.0, 12.0, 0.6),
    "low": (2.0, 5.0, 0.2),
    "info": (1.0, 4.0, 0.0),
}

_GITHUB_OWNER_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9]|-(?=[A-Za-z0-9])){0,38}\Z")
_GITHUB_REPO_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}\Z")

_SPARSE_CHECKOUT_PATTERNS: tuple[str, ...] = (
    "/.github/**",
    "/.gitlab-ci.yml",
    "/.gitlab-ci.yaml",
    "**/*Dockerfile*",
    "**/Dockerfile*",
    "**/docker-compose*.yml",
    "**/docker-compose*.yaml",
    "**/compose*.yml",
    "**/compose*.yaml",
    "/.dockerignore",
    "**/package.json",
    "/pnpm-lock.yaml",
    "/pnpm-workspace.yaml",
    "/bun.lock*",
    "/yarn.lock",
    "/turbo.json",
    "/nx.json",
    "**/pyproject.toml",
    "/uv.lock",
    "/requirements*.txt",
    "/pytest.ini",
    "/setup.cfg",
    "/tox.ini",
    "**/Cargo.toml",
    "**/go.mod",
    "/pom.xml",
    "/build.gradle*",
    "**/vitest.config.*",
    "**/vite.config.*",
    "**/playwright.config.*",
    "**/jest.config.*",
    "**/.config/nextest.toml",
    "**/nextest.toml",
    "**/conftest.py",
    "**/*test*.py",
    "**/*.test.*",
    "**/*.spec.*",
    "**/*_test.go",
    "**/*Test.java",
    "**/*Test.kt",
    "**/*_test.rs",
    "**/tests/**",
)

_OLD_GIT_ERROR_MARKERS: tuple[str, ...] = (
    "unknown option",
    "unrecognized",
    "invalid option",
    "usage: git clone",
    "filtering not recognized",
    "does not support filtering",
    "filter-spec",
    "not a git command",
    "--filter",
    "--sparse",
    "--no-cone",
)


def parse_github_repo_spec(raw: str) -> str | None:
    """Parse a GitHub HTTPS URL or compact `owner/repo` slug into `owner/repo`."""
    text = raw.strip()
    if not text or "\\" in text:
        return None

    if text.lower().startswith(("https://", "http://")):
        parsed = urllib.parse.urlparse(text)
        if (
            parsed.scheme.lower() != "https"
            or parsed.netloc.lower() != "github.com"
            or parsed.params
            or parsed.query
            or parsed.fragment
        ):
            return None
        path = parsed.path
        if not path.startswith("/"):
            return None
        parts = path[1:].rstrip("/").split("/")
    else:
        if text[0] in {".", "/", "\\", "~"} or ":" in text:
            return None
        parts = text.split("/")

    if len(parts) != 2:
        return None
    owner, repo = parts
    if repo.endswith(".git"):
        repo = repo[:-4]
    if not owner or not repo or repo in {".", ".."}:
        return None
    if not _GITHUB_OWNER_RE.match(owner) or not _GITHUB_REPO_RE.match(repo):
        return None
    return f"{owner}/{repo}"


def _rmtree_safe(path: Path) -> None:
    """Remove a directory tree, clearing read-only attributes (e.g. Windows .git packfiles)."""
    if not path.exists() and not path.is_symlink():
        return

    def _clear_readonly_and_retry(func: Any, failed_path: str, _exc: Any) -> None:
        try:
            mode = stat.S_IWRITE if os.name == "nt" else stat.S_IRWXU
            os.chmod(failed_path, mode)
        except OSError:
            pass
        func(failed_path)

    if sys.version_info >= (3, 12):
        shutil.rmtree(path, onexc=_clear_readonly_and_retry)
    else:
        shutil.rmtree(path, onerror=_clear_readonly_and_retry)


def _single_line_git_error(proc: subprocess.CompletedProcess[str]) -> str:
    raw = (proc.stderr or proc.stdout or "").strip()
    if not raw:
        return f"git exited with status {proc.returncode}"
    lines = [" ".join(line.split()) for line in raw.splitlines() if line.strip()]
    for line in reversed(lines):
        if line.lower().startswith(("fatal:", "error:")):
            return line
    return " | ".join(lines[:2])


def _is_unsupported_sparse_or_filter_error(output: str) -> bool:
    lower = output.lower()
    return any(marker in lower for marker in _OLD_GIT_ERROR_MARKERS)


def _run_git(
    args: list[str],
    *,
    env: dict[str, str],
    timeout: int,
    repo_slug: str,
) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            args,
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError as exc:
        raise RuntimeError(
            "git executable not found on PATH; cannot clone remote repository."
        ) from exc
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(
            f"git clone timed out after {timeout}s for {repo_slug}."
        ) from exc


def clone_remote_repo(repo_slug: str, dest: Path, *, timeout: int = 45) -> None:
    """Shallow-clone a public GitHub repository into `dest` using sparse checkout when supported."""
    url = f"https://github.com/{repo_slug}.git"
    env = os.environ.copy()
    env["GIT_TERMINAL_PROMPT"] = "0"
    deadline = time.monotonic() + max(1, timeout)

    def _remaining() -> int:
        rem = math.ceil(deadline - time.monotonic())
        if rem <= 0:
            raise RuntimeError(f"git clone timed out after {timeout}s for {repo_slug}.")
        return rem

    clone_proc = _run_git(
        [
            "git",
            "clone",
            "--depth",
            "1",
            "--filter=blob:none",
            "--sparse",
            "--",
            url,
            str(dest),
        ],
        env=env,
        timeout=_remaining(),
        repo_slug=repo_slug,
    )

    need_fallback = False
    if clone_proc.returncode == 0:
        sparse_proc = _run_git(
            [
                "git",
                "-C",
                str(dest),
                "sparse-checkout",
                "set",
                "--no-cone",
                *_SPARSE_CHECKOUT_PATTERNS,
            ],
            env=env,
            timeout=_remaining(),
            repo_slug=repo_slug,
        )
        if sparse_proc.returncode == 0:
            return
        combined = f"{sparse_proc.stderr or ''}\n{sparse_proc.stdout or ''}"
        if _is_unsupported_sparse_or_filter_error(combined):
            need_fallback = True
        else:
            raise RuntimeError(
                f"failed to sparse-checkout {repo_slug}: {_single_line_git_error(sparse_proc)}"
            )
    else:
        combined = f"{clone_proc.stderr or ''}\n{clone_proc.stdout or ''}"
        if _is_unsupported_sparse_or_filter_error(combined):
            need_fallback = True
        else:
            raise RuntimeError(
                f"failed to clone {repo_slug}: {_single_line_git_error(clone_proc)}"
            )

    if need_fallback:
        _rmtree_safe(dest)
        fallback_proc = _run_git(
            ["git", "clone", "--depth", "1", "--", url, str(dest)],
            env=env,
            timeout=_remaining(),
            repo_slug=repo_slug,
        )
        if fallback_proc.returncode != 0:
            raise RuntimeError(
                f"failed to clone {repo_slug}: {_single_line_git_error(fallback_proc)}"
            )


def _diminishing_rule_penalty(base: float, cap: float, count: int) -> float:
    if count <= 0:
        return 0.0
    if count == 1:
        return min(cap, base)
    return min(cap, base + base * 0.35 * math.log2(count))


def _grade_for_score(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    return "F"


def compute_scorecard(
    ci_data: dict[str, Any],
    test_data: dict[str, Any],
    history_data: dict[str, Any] | None = None,
) -> dict[str, Any]:
    ci_counts = {"high": 0, "medium": 0, "low": 0}
    ci_by_rule_sev: dict[tuple[str, str], int] = defaultdict(int)
    for f in ci_data.get("findings", []):
        sev = f.get("severity", "low")
        rule = f.get("rule", "unknown")
        ci_counts[sev] = ci_counts.get(sev, 0) + 1
        ci_by_rule_sev[(rule, sev)] += 1

    ci_penalty = 0.0
    est_ci_minutes_saved = 0.0
    for (rule, sev), count in ci_by_rule_sev.items():
        if rule in _CI_RULE_WEIGHTS:
            base, cap, est_m = _CI_RULE_WEIGHTS[rule]
            # Respect downgraded severity (e.g., cached pip -> low)
            if sev == "low" and base > 3.0:
                base, cap, est_m = 2.0, 5.0, 0.4
        else:
            base, cap, est_m = _SEVERITY_DEFAULTS.get(sev, (2.0, 5.0, 0.2))
        ci_penalty += _diminishing_rule_penalty(base, cap, count)
        est_ci_minutes_saved += est_m * (1.0 + 0.25 * math.log2(count))

    test_counts = dict(
        test_data.get("counts_by_severity", {"high": 0, "medium": 0, "info": 0})
    )
    test_by_rule_sev: dict[tuple[str, str], int] = defaultdict(int)
    for f in test_data.get("findings", []):
        sev = f.get("severity", "info")
        rule = f.get("rule", "unknown")
        test_by_rule_sev[(rule, sev)] += 1

    test_penalty = 0.0
    for (rule, sev), count in test_by_rule_sev.items():
        if sev == "high":
            base, cap = 8.0, 20.0
        elif sev == "medium":
            base, cap = 4.0, 10.0
        else:
            base, cap = 1.0, 4.0
        test_penalty += _diminishing_rule_penalty(base, cap, count)

    # If live CI telemetry is attached, add penalty for measured shard skew & flakiness
    live_penalty = 0.0
    if history_data:
        imbalanced = [s for s in history_data.get("shard_imbalance", []) if s.get("imbalanced")]
        if imbalanced:
            live_penalty += min(12.0, 6.0 * len(imbalanced))
        flake_pct = float(history_data.get("flakiness", {}).get("flake_rate_pct", 0.0))
        if flake_pct >= 5.0:
            live_penalty += min(15.0, round(flake_pct * 0.5, 1))
        opps = history_data.get("impact_ranked_findings", [])
        if opps:
            est_ci_minutes_saved = sum(float(o.get("est_minutes_saved_per_pr", 0.0)) for o in opps[:8])

    ci_score = max(0, round(100.0 - ci_penalty - live_penalty))
    test_score = max(0, round(100.0 - test_penalty))
    score = max(0, round(100.0 - ci_penalty - test_penalty - live_penalty))
    grade = _grade_for_score(score)

    return {
        "score": score,
        "grade": grade,
        "ci_score": ci_score,
        "test_score": test_score,
        "est_minutes_saved_per_pr": round(est_ci_minutes_saved, 1),
        "vitest_browser_mode": bool(test_data.get("vitest_browser_mode")),
        "ci_findings": ci_data.get("finding_count", 0),
        "ci_counts_by_severity": ci_counts,
        "test_findings": test_data.get("finding_count", 0),
        "test_counts_by_severity": test_counts,
        "strict_fail": bool(
            ci_data.get("finding_count", 0) > 0
            or test_counts.get("high", 0) > 0
        ),
    }


def run_audit(
    target: Path,
    *,
    with_history: bool = False,
    history_json: Path | None = None,
    repo: str | None = None,
    workflow: str | None = None,
    limit: int = 20,
    display_target: str | None = None,
) -> dict[str, Any]:
    started = time.perf_counter()
    root = target.resolve()

    stack_data = detect_stack.detect_repo(root)
    ci_data = audit_ci.audit_repo(root)
    test_data = audit_tests.audit_tests(root)

    history_data: dict[str, Any] | None = None
    history_error: str | None = None
    if history_json is not None:
        snap = json.loads(history_json.read_text(encoding="utf-8"))
        history_data = ci_history.analyze_history(
            snap, repo_root=root, workflow_filter=workflow
        )
    elif with_history:
        gh_repo = repo or ci_history.detect_github_repo(root)
        if gh_repo:
            try:
                snap = ci_history.fetch_github_runs(
                    gh_repo, workflow=workflow, limit=max(1, limit)
                )
                history_data = ci_history.analyze_history(
                    snap, repo_root=root, workflow_filter=workflow
                )
            except Exception as exc:
                history_error = str(exc)
        else:
            history_error = "Could not detect GitHub repo from git remote; pass --repo owner/name."

    scorecard = compute_scorecard(ci_data, test_data, history_data=history_data)

    root_label = display_target if display_target is not None else str(root)
    if display_target is not None:
        for section in (stack_data, ci_data, test_data):
            if isinstance(section, dict) and "root" in section:
                section["root"] = display_target
        if isinstance(history_data, dict) and "root" in history_data:
            history_data["root"] = display_target

    elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)
    result: dict[str, Any] = {
        "root": root_label,
        "elapsed_ms": elapsed_ms,
        "scorecard": scorecard,
        "stack": stack_data,
        "ci": ci_data,
        "tests": test_data,
    }
    if history_data is not None:
        result["ci_history"] = history_data
    if history_error is not None:
        result["ci_history_error"] = history_error
    return result


def format_report(data: dict[str, Any], *, top: int = 10) -> str:
    sc = data["scorecard"]
    stack = data["stack"]
    ci = data["ci"]
    tests = data["tests"]

    lines: list[str] = []
    lines.append(
        f"Greenlight Audit | Grade {sc['grade']} ({sc['score']}/100 | CI {sc['ci_score']}, Tests {sc['test_score']}) | {data['elapsed_ms']}ms"
    )
    lines.append(f"Target: {data['root']}")
    lines.append("")

    detected_stacks = ", ".join(stack["stacks"].keys()) or "none"
    runners = ", ".join(stack["runners"].keys())
    dbs = ", ".join(stack["db_and_containers"].keys())
    meta_parts = [f"stacks: {detected_stacks}"]
    if runners:
        meta_parts.append(f"runners: {runners}")
    if dbs:
        meta_parts.append(f"db: {dbs}")
    meta_parts.append(f"workflows: {len(ci['workflows_scanned'])}")
    if ci.get("dockerfiles_scanned"):
        meta_parts.append(f"dockerfiles: {len(ci['dockerfiles_scanned'])}")
    meta_parts.append(f"test files: {tests['files_scanned']}")
    lines.append("Detected:  " + " | ".join(meta_parts))

    ci_c = sc["ci_counts_by_severity"]
    t_c = sc["test_counts_by_severity"]
    est_part = (
        f" | Heuristic est. savings: ~{sc['est_minutes_saved_per_pr']}m/PR"
        if sc.get("est_minutes_saved_per_pr", 0) > 0 and "ci_history" not in data
        else ""
    )
    lines.append(
        f"Summary:   CI {sc['ci_findings']} (high: {ci_c['high']}, medium: {ci_c['medium']}, low: {ci_c['low']}) | "
        f"Tests {sc['test_findings']} (high: {t_c.get('high', 0)}, medium: {t_c.get('medium', 0)}, info: {t_c.get('info', 0)}){est_part}"
    )

    vp = tests["vitest_partition"]
    if vp["total_js_ts_files"] > 0:
        iso_pct = round(100.0 - vp["dom_shared_pct"], 1)
        if tests.get("vitest_browser_mode") or vp.get("vitest_browser_mode"):
            lines.append(
                f"Vitest:    dom-shared {vp['dom_shared_count']}/{vp['total_js_ts_files']} ({vp['dom_shared_pct']}%) | "
                f"dom-isolated {vp['dom_isolated_count']} ({iso_pct}%) — "
                "Vitest Browser Mode detected — isolate:false gains are typically smaller (~1.1-1.3x) than jsdom/happy-dom (2x-7x); check vite optimizeDeps caching first"
            )
        else:
            lines.append(
                f"Vitest:    dom-shared {vp['dom_shared_count']}/{vp['total_js_ts_files']} ({vp['dom_shared_pct']}%) isolate:false candidates | "
                f"dom-isolated {vp['dom_isolated_count']} ({iso_pct}%)"
            )

    if "ci_history" in data:
        h = data["ci_history"]
        wt = h["wall_time"]
        cp = h["critical_path_p50"]
        fl = h["flakiness"]
        lines.append(
            f"Live CI:   p50 {ci_history._fmt_dur(wt['p50_s'])} | p95 {ci_history._fmt_dur(wt['p95_s'])} | "
            f"critical path {ci_history._fmt_dur(cp['total_s'])} | flakes {fl['flake_rate_pct']}%"
        )
    elif "ci_history_error" in data:
        lines.append(f"Live CI:   unavailable ({data['ci_history_error']})")

    ci_findings = ci["findings"]
    test_findings = tests["findings"]

    if not ci_findings and not test_findings:
        lines.append("")
        lines.append("PASS: 0 static CI or test-suite bottlenecks detected.")
    else:
        if "ci_history" in data and data["ci_history"].get("impact_ranked_findings"):
            opps = data["ci_history"]["impact_ranked_findings"]
            lines.append("")
            lines.append(f"Top Prioritized CI Optimizations ({len(opps)}, measured telemetry first):")
            for idx, item in enumerate(opps[:top], start=1):
                tag = "MEASURED" if item.get("basis") == "measured" else "HEURISTIC EST."
                lines.append(
                    f"  {idx}. [{tag} {item['est_minutes_saved_per_pr']:.2f}m/PR] [{item['severity'].upper()}] [{item['rule']}] {item['target']}"
                )
                lines.append(f"     Fix: {item['fix']}")
        elif ci_findings:
            lines.append("")
            lines.append(f"CI Findings ({len(ci_findings)}):")
            for f in ci_findings[:top]:
                lines.append(
                    f"  [{f['severity'].upper()}] [{f['rule']}] {f['file']}:{f['line']} (job: {f['job']})"
                )
                lines.append(f"    Fix: {f['fix']}")
            if len(ci_findings) > top:
                lines.append(
                    f"  ... +{len(ci_findings) - top} more CI findings (run audit_ci.py or --json for full list)"
                )

        if test_findings:
            lines.append("")
            lines.append(f"Test Findings ({len(test_findings)}):")
            for f in test_findings[:top]:
                lines.append(
                    f"  [{f['severity'].upper()}] [{f['rule']}] {f['file']}:{f['line']}"
                )
                lines.append(f"    Fix: {f['fix']}")
            if len(test_findings) > top:
                lines.append(
                    f"  ... +{len(test_findings) - top} more test findings (run audit_tests.py or --json for full list)"
                )

    if stack["baseline_commands"]:
        lines.append("")
        lines.append("Next - Baseline & Affected-Only Commands:")
        for st_name, cmd_map in stack["baseline_commands"].items():
            lines.append(f"  - {st_name}: {cmd_map['baseline']}")
            if "affected_pr" in cmd_map:
                lines.append(f"    affected PR: {cmd_map['affected_pr']}")

    if stack["references_to_load"]:
        lines.append("")
        lines.append("Playbooks to Load:")
        for ref in stack["references_to_load"]:
            lines.append(f"  - {ref}")

    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run Greenlight's unified stack, CI, test-suite, and optional live CI history audit in one command."
    )
    parser.add_argument(
        "path",
        nargs="?",
        default=".",
        help="Target repository directory, GitHub owner/repo slug, or https://github.com/owner/repo URL (default: current directory).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit full machine-readable JSON output.",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit with code 1 if any CI finding or high-severity test finding is reported.",
    )
    parser.add_argument(
        "--top",
        type=int,
        default=10,
        help="Max findings shown per section in text mode (default: 10).",
    )
    parser.add_argument(
        "--with-history",
        action="store_true",
        help="Also pull recent GitHub Actions runs/jobs via `ci_history.py` and rank findings by minutes saved/PR.",
    )
    parser.add_argument(
        "--history-json",
        help="Merge an offline `ci_history.py` raw snapshot JSON file into the audit.",
    )
    parser.add_argument("--repo", help="GitHub repo `owner/name` for `--with-history`.")
    parser.add_argument("--workflow", help="Filter `--with-history` to a workflow filename.")
    parser.add_argument("--limit", type=int, default=20, help="Runs limit for `--with-history` (default: 20).")
    args = parser.parse_args(argv)

    target = Path(args.path)
    hist_path = Path(args.history_json) if args.history_json else None

    try:
        is_local_dir = target.is_dir()
    except OSError:
        is_local_dir = False

    if is_local_dir:
        if hist_path is not None and not hist_path.is_file():
            print(f"error: history snapshot file not found: {hist_path}", file=sys.stderr)
            return 2

        data = run_audit(
            target,
            with_history=args.with_history,
            history_json=hist_path,
            repo=args.repo,
            workflow=args.workflow,
            limit=args.limit,
        )
    else:
        repo_slug = parse_github_repo_spec(args.path)
        if repo_slug is None:
            print(f"error: target directory not found: {target}", file=sys.stderr)
            return 2

        if hist_path is not None and not hist_path.is_file():
            print(f"error: history snapshot file not found: {hist_path}", file=sys.stderr)
            return 2

        tmp_dir = Path(tempfile.mkdtemp(prefix="greenlight-"))
        try:
            try:
                clone_remote_repo(repo_slug, tmp_dir)
            except RuntimeError as exc:
                print(f"error: {exc}", file=sys.stderr)
                return 2

            data = run_audit(
                tmp_dir,
                with_history=args.with_history,
                history_json=hist_path,
                repo=args.repo or repo_slug,
                workflow=args.workflow,
                limit=args.limit,
                display_target=f"https://github.com/{repo_slug}",
            )
        finally:
            for _attempt in range(3):
                try:
                    _rmtree_safe(tmp_dir)
                    break
                except OSError:
                    time.sleep(0.05)
            else:
                shutil.rmtree(tmp_dir, ignore_errors=True)
    if args.json:
        print(json.dumps(data, indent=2))
    else:
        print(format_report(data, top=max(1, args.top)))

    if args.strict and data["scorecard"]["strict_fail"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
