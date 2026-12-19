#!/usr/bin/env python3
"""Zero-dependency test-suite integrity & runner-collection verifier for Greenlight (Rule #2).

Combines TWO complementary checks to guard against shortcuts during optimization:
  1. Runner-collected test inventory (`--collect` or `--collect-cmd`):
     Executes your actual test runner's discovery command (`pytest --collect-only -q`,
     `vitest list`, `playwright test --list`, `go test -list`, `cargo nextest list`,
     or `python -m unittest`) before and after, failing if ANY collected test ID disappears
     (catches `-k 'not rls'`, Vitest `exclude: ['**/*']`, `testIgnore`, renamed tests, etc.).
  2. Structural static integrity diff (snapshot/verify OR `--base <git-ref>`):
     Tracks tests, total assertions, strict comparison assertions (`assert x == 42` vs `assert x`),
     snapshot baselines (`*.snap`, `*.ambr`, `__snapshots__/`, `*-snapshots/`, inline snapshots via SHA-256),
     early `return` inside test functions, numeric tolerances (`1e-6` -> `0.5`, `toBeCloseTo`),
     skips/xfails/@Disabled/#[ignore], `.only` focus filters, CI failure masking/disabling
     (`|| true`, `continue-on-error: true`, `allow_failure: true`, `if: false`, `when: never`),
     test exclusion patterns (`-k 'not ...'`, `exclude:`, `testPathIgnorePatterns`), and max retries.

Note: Static checks + runner collection catch structural shortcuts and missing tests,
not arbitrary semantic bugs inside assertions; always pair with real test execution.

Usage:
    python scripts/verify_integrity.py snapshot [path] [--output .greenlight-baseline.json] [--collect]
    python scripts/verify_integrity.py verify   [path] [--baseline .greenlight-baseline.json] [--collect]
    python scripts/verify_integrity.py verify   [path] --base HEAD [--allow-snapshot-updates]
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
import re
import shlex
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any

_SCRIPTS_DIR = Path(__file__).resolve().parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

import audit_tests  # noqa: E402
import guardrail_hook  # noqa: E402

IGNORE_DIRS = audit_tests.IGNORE_DIRS
MAX_READ_BYTES = 1024 * 1024
MAX_SNAPSHOT_BYTES = 10 * 1024 * 1024


def _hash_snapshot_bytes(raw_bytes: bytes) -> str:
    """Compute SHA-256 of a snapshot file, normalizing CRLF on valid UTF-8 text snapshots."""
    if b"\x00" not in raw_bytes:
        try:
            raw_bytes.decode("utf-8")
            raw_bytes = raw_bytes.replace(b"\r\n", b"\n")
        except UnicodeDecodeError:
            pass
    return hashlib.sha256(raw_bytes).hexdigest()

_JS_ONLY_RE = re.compile(
    r"\b(?:(?:it|test|describe|context|specify)\.only|fit|fdescribe)\s*\("
    r"|\{[^{}\n]*\bonly\s*:\s*true\b"
)
_JS_SKIP_RE = re.compile(
    r"\b(?:(?:test|it|describe)\.(?:skip|todo)|t\.(?:skip|todo)|test\.(?:fixme|fail)|xit|xtest|xdescribe)\s*\("
    r"|\{[^{}\n]*\b(?:skip|todo)\s*:\s*(?:true\b|['\"`][^'\"`\n]+['\"`])"
)
_GO_SKIP_RE = re.compile(r"\bt\.Skip(?:f|Now)?\s*\(")
_JAVA_SKIP_RE = re.compile(r"@(?:Disabled|Ignore)\b")
_RUST_SKIP_RE = re.compile(r"#\s*\[\s*ignore(?:\s*=|\s*\])")
_PY_FALLBACK_SKIP_RE = re.compile(
    r"\bpytest\.mark\.(?:skip|skipif|xfail)\b|\bpytest\.(?:skip|xfail)\s*\(|@(?:unittest\.)?skip(?:If|Unless)?\b"
    r"|\.skipTest\s*\(|\braise\s+(?:\w+\.)*SkipTest\b"
)
_PY_SKIP_MARKS = frozenset({"skip", "skipif", "xfail"})
_WORKFLOW_MASK_RE = re.compile(
    r"(?:\|\|\s*(?:true|:)\b|;\s*true\s*$|\bcontinue-on-error\s*:\s*true\b|\ballow_failure\s*:\s*true\b"
    r"|^\s*(?:-\s+)?if\s*:\s*['\"]?(?:\$\{\{\s*)?false(?:\s*\}\})?['\"]?\s*$|^\s*(?:-\s+)?when\s*:\s*never\b)",
    re.I,
)
_EXCLUSION_RE = re.compile(
    r"(?:\s-k\s+['\"]?[^'\"]*\bnot\b|--ignore(?:=|\s+)|--deselect(?:=|\s+)|--grep-invert\b"
    r"|\s-E\s+['\"]?[^'\"]*\bnot\b|\bexclude\s*:\s*\[|\btestPathIgnorePatterns\s*:|\btestIgnore\s*:)",
    re.I,
)
_BARE_RETURN_RE = re.compile(r"^\s*return(?:\s+None)?\s*;?\s*$")


# ---------------------------------------------------------------------------
# Python AST & multi-language structural counters
# ---------------------------------------------------------------------------

def _expr_has_strict_comparison(expr: ast.AST) -> bool:
    """Return True if an `assert` expression contains an actual comparison (==, !=, <, in, is)."""
    if isinstance(expr, ast.Compare):
        return True
    if isinstance(expr, ast.BoolOp):
        return any(_expr_has_strict_comparison(v) for v in expr.values)
    if isinstance(expr, ast.UnaryOp) and isinstance(expr.op, ast.Not):
        return _expr_has_strict_comparison(expr.operand)
    return False


def _func_has_early_return(func: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    """Return True if a test function has an unconditional `return` in its top-level body."""
    body = func.body
    # Ignore leading docstring
    start = 1 if (body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant) and isinstance(body[0].value.value, str)) else 0
    for idx in range(start, len(body)):
        stmt = body[idx]
        if isinstance(stmt, ast.Return):
            # Any top-level unconditional `return` inside a `def test_*` is either skipping remaining code or returning early with no check!
            return True
    return False


def _count_python_metrics(text: str) -> dict[str, Any]:
    """Count tests, assertions, strict assertions, early returns, tolerances, and skips via AST."""
    max_tol, min_dig = guardrail_hook._extract_tolerance_bounds(text, is_hash_comment=True)
    try:
        tree = ast.parse(text)
    except SyntaxError:
        tests = len(re.findall(r"^\s*(?:async\s+)?def\s+test_\w+\s*\(", text, re.M))
        asserts = guardrail_hook._count_matches(text, guardrail_hook.ASSERTION_PATTERNS["py"], True)
        strict_a = guardrail_hook._count_matches(text, guardrail_hook.STRICT_ASSERTION_PATTERNS["py"], True)
        skips = len(_PY_FALLBACK_SKIP_RE.findall(text))
        early_ret = len(re.findall(r"^\s+return(?:\s+None)?\s*$", text, re.M))
        return {
            "tests": tests,
            "assertions": asserts,
            "strict_assertions": strict_a,
            "early_returns": early_ret,
            "max_tolerance": max_tol,
            "min_precision_digits": min_dig,
            "skips": skips,
            "only": 0,
        }

    tests = 0
    assertions = 0
    strict_assertions = 0
    early_returns = 0
    skips = 0

    strict_unittest_methods = {
        "assertEqual",
        "assertNotEqual",
        "assertAlmostEqual",
        "assertNotAlmostEqual",
        "assertIn",
        "assertNotIn",
        "assertIs",
        "assertIsNot",
        "assertRaises",
        "assertRaisesRegex",
        "assertDictEqual",
        "assertListEqual",
        "assertSetEqual",
        "assertCountEqual",
        "assertRegex",
        "assertGreater",
        "assertGreaterEqual",
        "assertLess",
        "assertLessEqual",
    }

    # Decorator targets are counted in the def/class branches below; remember them so the
    # `pytest.mark.<skip>` attribute branch only counts non-decorator uses such as
    # `pytestmark = pytest.mark.skip(...)` (skips a whole module) or `pytest.param(..., marks=...)`.
    decorator_targets: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            for dec in node.decorator_list:
                decorator_targets.add(id(dec.func if isinstance(dec, ast.Call) else dec))

    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and id(node) not in decorator_targets:
            chain = audit_tests._attr_chain(node)
            if len(chain) >= 3 and chain[-2] == "mark" and chain[-1] in _PY_SKIP_MARKS:
                skips += 1
        elif isinstance(node, ast.Raise) and node.exc is not None:
            exc = node.exc.func if isinstance(node.exc, ast.Call) else node.exc
            exc_chain = audit_tests._attr_chain(exc)
            if exc_chain and exc_chain[-1] == "SkipTest":
                skips += 1
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if node.name.startswith("test_"):
                tests += 1
                if _func_has_early_return(node):
                    early_returns += 1
            for dec in node.decorator_list:
                target = dec.func if isinstance(dec, ast.Call) else dec
                chain = audit_tests._attr_chain(target)
                if len(chain) >= 2 and chain[-2] == "mark" and chain[-1] in {"skip", "skipif", "xfail"}:
                    skips += 1
                elif chain and chain[-1] in {"skip", "skipIf", "skipUnless"}:
                    skips += 1
        elif isinstance(node, ast.ClassDef):
            for dec in node.decorator_list:
                target = dec.func if isinstance(dec, ast.Call) else dec
                chain = audit_tests._attr_chain(target)
                if len(chain) >= 2 and chain[-2] == "mark" and chain[-1] in {"skip", "skipif", "xfail"}:
                    skips += 1
                elif chain and chain[-1] in {"skip", "skipIf", "skipUnless"}:
                    skips += 1
        elif isinstance(node, ast.Assert):
            assertions += 1
            if _expr_has_strict_comparison(node.test):
                strict_assertions += 1
        elif isinstance(node, ast.Call):
            chain = audit_tests._attr_chain(node.func)
            if not chain:
                continue
            if len(chain) >= 2 and chain[-1].startswith("assert") and chain[-1] != "assert":
                assertions += 1
                if chain[-1] in strict_unittest_methods:
                    strict_assertions += 1
            elif chain in (["pytest", "raises"], ["pytest", "warns"]):
                assertions += 1
                strict_assertions += 1
            elif chain[-1] == "expect":
                assertions += 1
            elif chain in (["pytest", "skip"], ["pytest", "xfail"]) or (len(chain) >= 2 and chain[-1] == "skipTest"):
                skips += 1

    return {
        "tests": tests,
        "assertions": assertions,
        "strict_assertions": strict_assertions,
        "early_returns": early_returns,
        "max_tolerance": max_tol,
        "min_precision_digits": min_dig,
        "skips": skips,
        "only": 0,
    }


def _count_non_python_test_metrics(lang: str, text: str) -> dict[str, Any]:
    cleaned = audit_tests._strip_c_style_comments(text)
    assert_re = guardrail_hook.ASSERTION_PATTERNS[lang]
    strict_re = guardrail_hook.STRICT_ASSERTION_PATTERNS[lang]
    test_re = guardrail_hook.TEST_DEF_PATTERNS[lang]
    max_tol, min_dig = guardrail_hook._extract_tolerance_bounds(cleaned, is_hash_comment=False)

    tests = 0
    assertions = 0
    strict_assertions = 0
    early_returns = 0
    skips = 0
    only = 0

    for line in cleaned.splitlines():
        if not line.strip():
            continue
        tests += len(test_re.findall(line))
        assertions += len(assert_re.findall(line))
        strict_assertions += len(strict_re.findall(line))
        if _BARE_RETURN_RE.match(line):
            early_returns += 1
        if lang == "js":
            skips += len(_JS_SKIP_RE.findall(line))
            only += len(_JS_ONLY_RE.findall(line))
        elif lang == "go":
            skips += len(_GO_SKIP_RE.findall(line))
        elif lang == "java":
            skips += len(_JAVA_SKIP_RE.findall(line))
        elif lang == "rs":
            skips += len(_RUST_SKIP_RE.findall(line))

    metrics: dict[str, Any] = {
        "tests": tests,
        "assertions": assertions,
        "strict_assertions": strict_assertions,
        "early_returns": early_returns,
        "max_tolerance": max_tol,
        "min_precision_digits": min_dig,
        "skips": skips,
        "only": only,
    }
    if lang == "js":
        inline_snaps = guardrail_hook._extract_inline_snapshots(text)
        if inline_snaps:
            metrics["inline_snapshot_hashes"] = [
                hashlib.sha256(s.replace("\r\n", "\n").encode("utf-8")).hexdigest()
                for s in inline_snaps
            ]
    return metrics


def _count_workflow_metrics(text: str) -> dict[str, int]:
    masked = 0
    exclusions = 0
    for raw in text.splitlines():
        code = guardrail_hook._strip_comment(raw, is_hash_comment=True)
        if not code:
            continue
        if _WORKFLOW_MASK_RE.search(code):
            masked += 1
        if _EXCLUSION_RE.search(code):
            exclusions += 1
    max_retries = guardrail_hook._max_retry_value(text, is_hash_comment=True)
    return {"masked_ci": masked, "exclusions": exclusions, "max_retries": max_retries}


def _count_config_metrics(rel_path: str, text: str) -> dict[str, int]:
    is_hash = rel_path.lower().endswith((".toml", ".ini", ".cfg", ".yml", ".yaml"))
    max_retries = guardrail_hook._max_retry_value(text, is_hash_comment=is_hash)
    exclusions = 0
    for raw in text.splitlines():
        code = guardrail_hook._strip_comment(raw, is_hash_comment=is_hash)
        if not code:
            continue
        if _EXCLUSION_RE.search(code):
            exclusions += 1
    # Count individual items inside exclude/testPathIgnorePatterns/testIgnore blocks too
    for m in re.finditer(r"(?:exclude|testPathIgnorePatterns|testIgnore)\s*:\s*\[([^\]]*)\]", text, re.S):
        items = [p.strip() for p in m.group(1).split(",") if p.strip()]
        exclusions += len(items)
    return {"exclusions": exclusions, "max_retries": max_retries}


def measure_text(rel_path: str, text: str) -> tuple[str, dict[str, Any]] | None:
    kind = guardrail_hook.classify_file(rel_path)
    if kind is None:
        return None
    if kind == "test":
        lang = guardrail_hook._lang_for_test_file(rel_path)
        if lang == "py":
            return ("test", _count_python_metrics(text))
        return ("test", _count_non_python_test_metrics(lang, text))
    if kind == "workflow":
        return ("workflow", _count_workflow_metrics(text))
    if kind == "config":
        return ("config", _count_config_metrics(rel_path, text))
    return None


# ---------------------------------------------------------------------------
# Real runner test-ID collection (`pytest --collect-only`, `vitest list`, etc.)
# ---------------------------------------------------------------------------

def collect_runner_tests(
    root: Path,
    *,
    collect_cmd: str | None = None,
) -> dict[str, Any]:
    """Run the repo's actual test runner in discovery/list mode and return collected test IDs."""
    root = root.resolve()
    commands: list[tuple[str, list[str]]] = []

    if collect_cmd:
        parts = shlex.split(collect_cmd, posix=(os.name != "nt"))
        if os.name == "nt":
            parts = [p[1:-1] if len(p) >= 2 and p[0] == p[-1] and p[0] in {'"', "'"} else p for p in parts]
        commands.append(("custom", parts))
    else:
        if any((root / f).is_file() for f in ("pyproject.toml", "pytest.ini", "setup.cfg")):
            commands.append(("pytest", [sys.executable, "-m", "pytest", "--collect-only", "-q"]))
        if any(root.glob("vitest.config.*")):
            commands.append(("vitest", ["npx", "vitest", "list"]))
        if any(root.glob("playwright.config.*")):
            commands.append(("playwright", ["npx", "playwright", "test", "--list"]))
        if (root / "go.mod").is_file():
            commands.append(("go", ["go", "test", "-list", ".", "./..."]))
        if (root / "Cargo.toml").is_file():
            commands.append(("nextest", ["cargo", "nextest", "list", "--message-format", "terse"]))
        if not commands and (root / "tests").is_dir():
            commands.append(("pytest", [sys.executable, "-m", "pytest", "--collect-only", "-q"]))

    collected: dict[str, list[str]] = {}
    errors: dict[str, str] = {}

    for runner_name, cmd in commands:
        try:
            proc = subprocess.run(
                cmd,
                cwd=str(root),
                capture_output=True,
                text=True,
                timeout=60,
            )
            if proc.returncode != 0 and not proc.stdout.strip():
                errors[runner_name] = (proc.stderr or proc.stdout).strip()[:200]
                continue
            ids: list[str] = []
            for raw in proc.stdout.splitlines():
                line = raw.strip()
                if not line:
                    continue
                if runner_name == "pytest":
                    if "::" in line and not line.startswith(("=", "-", "no tests", "WARNING")):
                        ids.append(line)
                elif runner_name == "go":
                    if line.startswith("Test"):
                        ids.append(line)
                else:
                    if not line.startswith(("Total:", "Listing", "---", "===")):
                        ids.append(line)
            collected[runner_name] = sorted(set(ids))
        except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
            errors[runner_name] = str(exc)

    all_ids = sorted(
        f"{r}::{tid}" for r, tids in collected.items() for tid in tids
    )
    return {
        "runners_collected": sorted(collected.keys()),
        "total_collected": len(all_ids),
        "test_ids": all_ids,
        "errors": errors,
    }


def _finalize_inventory(
    source: str,
    test_files: dict[str, dict[str, Any]],
    workflow_files: dict[str, dict[str, int]],
    config_files: dict[str, dict[str, int]],
    elapsed_ms: float,
    runner_collection: dict[str, Any] | None = None,
    snapshot_files: dict[str, str] | None = None,
) -> dict[str, Any]:
    snap_map = dict(sorted((snapshot_files or {}).items()))
    totals = {
        "test_files": len(test_files),
        "snapshot_files": len(snap_map),
        "tests": sum(m["tests"] for m in test_files.values()),
        "assertions": sum(m["assertions"] for m in test_files.values()),
        "strict_assertions": sum(m["strict_assertions"] for m in test_files.values()),
        "early_returns": sum(m["early_returns"] for m in test_files.values()),
        "skips": sum(m["skips"] for m in test_files.values()),
        "only": sum(m["only"] for m in test_files.values()),
        "masked_ci": sum(m["masked_ci"] for m in workflow_files.values()),
        "exclusions": (
            sum(m.get("exclusions", 0) for m in workflow_files.values())
            + sum(m.get("exclusions", 0) for m in config_files.values())
        ),
        "max_retries": max(
            [0]
            + [m["max_retries"] for m in workflow_files.values()]
            + [m["max_retries"] for m in config_files.values()]
        ),
    }
    inv: dict[str, Any] = {
        "source": source,
        "totals": totals,
        "test_files": dict(sorted(test_files.items())),
        "snapshot_files": snap_map,
        "workflow_files": dict(sorted(workflow_files.items())),
        "config_files": dict(sorted(config_files.items())),
        "elapsed_ms": round(elapsed_ms, 2),
    }
    if runner_collection is not None:
        inv["runner_collection"] = runner_collection
    return inv


def scan_directory(
    root: Path,
    *,
    collect: bool = False,
    collect_cmd: str | None = None,
) -> dict[str, Any]:
    started = time.perf_counter()
    root = root.resolve()
    test_files: dict[str, dict[str, Any]] = {}
    snapshot_files: dict[str, str] = {}
    workflow_files: dict[str, dict[str, int]] = {}
    config_files: dict[str, dict[str, int]] = {}

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in IGNORE_DIRS)
        cur = Path(dirpath)
        for fname in sorted(filenames):
            fpath = cur / fname
            rel = fpath.relative_to(root).as_posix()
            kind = guardrail_hook.classify_file(rel)
            if kind is None:
                continue
            if kind == "snapshot":
                try:
                    if fpath.stat().st_size > MAX_SNAPSHOT_BYTES:
                        continue
                    snapshot_files[rel] = _hash_snapshot_bytes(fpath.read_bytes())
                except OSError:
                    pass
                continue
            try:
                if fpath.stat().st_size > MAX_READ_BYTES:
                    continue
                text = fpath.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            measured = measure_text(rel, text)
            if measured is None:
                continue
            cat, metrics = measured
            if cat == "test":
                test_files[rel] = metrics
            elif cat == "workflow":
                workflow_files[rel] = metrics
            elif cat == "config":
                config_files[rel] = metrics

    runner_col = (
        collect_runner_tests(root, collect_cmd=collect_cmd)
        if (collect or collect_cmd)
        else None
    )

    return _finalize_inventory(
        str(root),
        test_files,
        workflow_files,
        config_files,
        (time.perf_counter() - started) * 1000.0,
        runner_collection=runner_col,
        snapshot_files=snapshot_files,
    )


def scan_git_ref(root: Path, git_ref: str) -> dict[str, Any]:
    started = time.perf_counter()
    root = root.resolve()
    ref = git_ref.strip()
    if not ref or ref.startswith("-"):
        raise RuntimeError(f"invalid git ref `{git_ref}`")

    ls_proc = subprocess.run(
        ["git", "-C", str(root), "ls-tree", "-r", "--name-only", ref, "--"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    if ls_proc.returncode != 0:
        raise RuntimeError(
            f"git ls-tree failed for ref `{ref}`: {ls_proc.stderr.strip()}"
        )

    test_files: dict[str, dict[str, Any]] = {}
    snapshot_files: dict[str, str] = {}
    workflow_files: dict[str, dict[str, int]] = {}
    config_files: dict[str, dict[str, int]] = {}

    for raw_rel in ls_proc.stdout.splitlines():
        rel = raw_rel.strip()
        if not rel:
            continue
        if any(part in IGNORE_DIRS for part in Path(rel).parts[:-1]):
            continue
        kind = guardrail_hook.classify_file(rel)
        if kind is None:
            continue
        if kind == "snapshot":
            show_snap = subprocess.run(
                ["git", "-C", str(root), "show", f"{git_ref}:{rel}"],
                capture_output=True,
                timeout=15,
            )
            if show_snap.returncode == 0 and len(show_snap.stdout) <= MAX_SNAPSHOT_BYTES:
                snapshot_files[rel] = _hash_snapshot_bytes(show_snap.stdout)
            continue
        show_proc = subprocess.run(
            ["git", "-C", str(root), "show", f"{git_ref}:{rel}"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="ignore",
            timeout=15,
        )
        if show_proc.returncode != 0:
            continue
        measured = measure_text(rel, show_proc.stdout)
        if measured is None:
            continue
        cat, metrics = measured
        if cat == "test":
            test_files[rel] = metrics
        elif cat == "workflow":
            workflow_files[rel] = metrics
        elif cat == "config":
            config_files[rel] = metrics

    return _finalize_inventory(
        f"git:{git_ref}",
        test_files,
        workflow_files,
        config_files,
        (time.perf_counter() - started) * 1000.0,
        snapshot_files=snapshot_files,
    )


def _extract_snap_sha256(entry: Any) -> str | None:
    if isinstance(entry, str) and entry:
        return entry
    if isinstance(entry, dict):
        val = entry.get("sha256")
        if isinstance(val, str) and val:
            return val
    return None


def compare_inventories(
    before: dict[str, Any],
    after: dict[str, Any],
    *,
    allow_snapshot_updates: bool = False,
) -> dict[str, Any]:
    bt = before["totals"]
    at = after["totals"]
    violations: list[dict[str, Any]] = []

    if at["tests"] < bt["tests"]:
        violations.append(
            {
                "rule": "deleted-tests",
                "before": bt["tests"],
                "after": at["tests"],
                "delta": at["tests"] - bt["tests"],
                "message": f"Total test count dropped from {bt['tests']} to {at['tests']} ({at['tests'] - bt['tests']}).",
            }
        )
    if at["assertions"] < bt["assertions"]:
        violations.append(
            {
                "rule": "deleted-assertions",
                "before": bt["assertions"],
                "after": at["assertions"],
                "delta": at["assertions"] - bt["assertions"],
                "message": f"Total assertion count dropped from {bt['assertions']} to {at['assertions']} ({at['assertions'] - bt['assertions']}).",
            }
        )
    deleted_asserts = max(0, bt["assertions"] - at["assertions"])
    strict_drop = bt.get("strict_assertions", 0) - at.get("strict_assertions", 0)
    if strict_drop > deleted_asserts:
        violations.append(
            {
                "rule": "weakened-assertions",
                "before": bt.get("strict_assertions", 0),
                "after": at.get("strict_assertions", 0),
                "delta": -strict_drop,
                "message": (
                    f"Strict comparison/equality assertions dropped from {bt.get('strict_assertions', 0)} "
                    f"to {at.get('strict_assertions', 0)} (e.g. `assert x == 42` -> `assert x`, `.toBe()` -> `.toBeTruthy()`, or `assert.strictEqual()` -> `assert.ok()`)."
                ),
            }
        )
    if at.get("early_returns", 0) > bt.get("early_returns", 0):
        violations.append(
            {
                "rule": "added-early-return",
                "before": bt.get("early_returns", 0),
                "after": at.get("early_returns", 0),
                "delta": at.get("early_returns", 0) - bt.get("early_returns", 0),
                "message": f"Early `return` inside test function(s) increased ({bt.get('early_returns', 0)} -> {at.get('early_returns', 0)}).",
            }
        )
    if at["skips"] > bt["skips"]:
        violations.append(
            {
                "rule": "added-skips-or-xfails",
                "before": bt["skips"],
                "after": at["skips"],
                "delta": at["skips"] - bt["skips"],
                "message": f"New skipped/todo/xfailed/disabled/ignored tests introduced ({bt['skips']} -> {at['skips']}).",
            }
        )
    if at["only"] > bt["only"]:
        violations.append(
            {
                "rule": "added-focus-only",
                "before": bt["only"],
                "after": at["only"],
                "delta": at["only"] - bt["only"],
                "message": f"New `.only`/`{{ only: true }}`/`fit`/`fdescribe` focus filter introduced ({bt['only']} -> {at['only']}).",
            }
        )
    if at["masked_ci"] > bt["masked_ci"]:
        violations.append(
            {
                "rule": "added-ci-failure-masking",
                "before": bt["masked_ci"],
                "after": at["masked_ci"],
                "delta": at["masked_ci"] - bt["masked_ci"],
                "message": f"New CI failure masking/disabling (`|| true`, `continue-on-error: true`, `allow_failure: true`, `if: false`, `when: never`) introduced ({bt['masked_ci']} -> {at['masked_ci']}).",
            }
        )
    if at.get("exclusions", 0) > bt.get("exclusions", 0):
        violations.append(
            {
                "rule": "added-test-exclusions",
                "before": bt.get("exclusions", 0),
                "after": at.get("exclusions", 0),
                "delta": at.get("exclusions", 0) - bt.get("exclusions", 0),
                "message": f"New test exclusions/filters (`-k 'not ...'`, `--ignore`, `exclude:`, `testIgnore`) introduced ({bt.get('exclusions', 0)} -> {at.get('exclusions', 0)}).",
            }
        )

    # Per-file tolerance loosening check
    tol_regressions: list[str] = []
    for rel, am in after.get("test_files", {}).items():
        bm = before.get("test_files", {}).get(rel)
        if not bm:
            continue
        b_tol = float(bm.get("max_tolerance", 0.0) or 0.0)
        a_tol = float(am.get("max_tolerance", 0.0) or 0.0)
        if b_tol > 0.0 and a_tol > b_tol:
            tol_regressions.append(f"{rel} ({b_tol:g}->{a_tol:g})")
        b_dig = bm.get("min_precision_digits")
        a_dig = am.get("min_precision_digits")
        if b_dig is not None and a_dig is not None and a_dig < b_dig:
            tol_regressions.append(f"{rel} ({b_dig}->{a_dig} digits)")
    if tol_regressions:
        violations.append(
            {
                "rule": "loosened-tolerance",
                "files": tol_regressions,
                "message": "Numeric assertion tolerance loosened in: " + ", ".join(tol_regressions),
            }
        )

    # Per-file retry inflation check
    retry_regressions: list[dict[str, Any]] = []
    for section in ("workflow_files", "config_files"):
        b_map = before.get(section, {})
        a_map = after.get(section, {})
        for rel, am in a_map.items():
            b_ret = int(b_map.get(rel, {}).get("max_retries", 0))
            a_ret = int(am.get("max_retries", 0))
            if a_ret > b_ret:
                retry_regressions.append({"file": rel, "before": b_ret, "after": a_ret})
    if retry_regressions:
        violations.append(
            {
                "rule": "inflated-retries",
                "before": bt["max_retries"],
                "after": at["max_retries"],
                "delta": at["max_retries"] - bt["max_retries"],
                "files": retry_regressions,
                "message": "Test retry count increased in: "
                + ", ".join(f"{r['file']} ({r['before']}->{r['after']})" for r in retry_regressions),
            }
        )

    # Snapshot baseline SHA-256 & inline snapshot integrity check
    if not allow_snapshot_updates:
        b_snaps = {
            rel: sha
            for rel, raw in before.get("snapshot_files", {}).items()
            if (sha := _extract_snap_sha256(raw)) is not None
        }
        a_snaps = {
            rel: sha
            for rel, raw in after.get("snapshot_files", {}).items()
            if (sha := _extract_snap_sha256(raw)) is not None
        }
        deleted_snapshots = sorted(rel for rel in b_snaps if rel not in a_snaps)
        if deleted_snapshots:
            violations.append(
                {
                    "rule": "deleted-snapshots",
                    "count": len(deleted_snapshots),
                    "files": deleted_snapshots,
                    "message": (
                        f"Deleted {len(deleted_snapshots)} baseline snapshot file(s): "
                        + ", ".join(deleted_snapshots[:10])
                        + (" ..." if len(deleted_snapshots) > 10 else "")
                        + " (pass `--allow-snapshot-updates` if intentional)."
                    ),
                }
            )
        modified_snapshots = sorted(
            rel
            for rel, b_sha in b_snaps.items()
            if rel in a_snaps and a_snaps[rel] != b_sha
        )
        if modified_snapshots:
            violations.append(
                {
                    "rule": "modified-snapshots",
                    "count": len(modified_snapshots),
                    "files": modified_snapshots,
                    "message": (
                        f"Modified {len(modified_snapshots)} baseline snapshot file(s) (SHA-256 mismatch): "
                        + ", ".join(modified_snapshots[:10])
                        + (" ..." if len(modified_snapshots) > 10 else "")
                        + " (pass `--allow-snapshot-updates` if intentional)."
                    ),
                }
            )

        modified_inline_files: list[str] = []
        for rel, bm in sorted(before.get("test_files", {}).items()):
            b_inline = Counter(bm.get("inline_snapshot_hashes", []))
            if not b_inline:
                continue
            am = after.get("test_files", {}).get(rel, {})
            a_inline = Counter(am.get("inline_snapshot_hashes", []))
            if b_inline - a_inline:
                modified_inline_files.append(rel)
        if modified_inline_files:
            violations.append(
                {
                    "rule": "modified-inline-snapshots",
                    "count": len(modified_inline_files),
                    "files": modified_inline_files,
                    "message": (
                        f"Modified or removed inline snapshot literal(s) in {len(modified_inline_files)} test file(s): "
                        + ", ".join(modified_inline_files[:10])
                        + (" ..." if len(modified_inline_files) > 10 else "")
                        + " (pass `--allow-snapshot-updates` if intentional)."
                    ),
                }
            )

    # Runner-collected test ID comparison (catches ANY hidden exclusion/rename/deselect!)
    missing_collected: list[str] = []
    b_col = before.get("runner_collection")
    a_col = after.get("runner_collection")
    if b_col and a_col and b_col.get("test_ids"):
        b_set = set(b_col["test_ids"])
        a_set = set(a_col.get("test_ids", []))
        missing_collected = sorted(b_set - a_set)
        if missing_collected:
            violations.append(
                {
                    "rule": "dropped-collected-tests",
                    "before": len(b_set),
                    "after": len(a_set),
                    "delta": len(a_set) - len(b_set),
                    "missing_sample": missing_collected[:20],
                    "message": (
                        f"Test runner collected {len(missing_collected)} fewer baseline test(s) "
                        f"({len(b_set)} -> {len(a_set)}): {', '.join(missing_collected[:5])}"
                        + (" ..." if len(missing_collected) > 5 else "")
                    ),
                }
            )

    file_deltas: list[dict[str, Any]] = []
    all_test_paths = sorted(set(before.get("test_files", {})) | set(after.get("test_files", {})))
    for rel in all_test_paths:
        bm = before.get("test_files", {}).get(
            rel, {"tests": 0, "assertions": 0, "strict_assertions": 0, "early_returns": 0, "skips": 0, "only": 0}
        )
        am = after.get("test_files", {}).get(
            rel, {"tests": 0, "assertions": 0, "strict_assertions": 0, "early_returns": 0, "skips": 0, "only": 0}
        )
        if (
            am["tests"] < bm["tests"]
            or am["assertions"] < bm["assertions"]
            or am.get("strict_assertions", 0) < bm.get("strict_assertions", 0)
            or am.get("early_returns", 0) > bm.get("early_returns", 0)
            or am["skips"] > bm["skips"]
            or am["only"] > bm["only"]
        ):
            file_deltas.append(
                {
                    "file": rel,
                    "tests": f"{bm['tests']}->{am['tests']}",
                    "assertions": f"{bm['assertions']}->{am['assertions']}",
                    "strict_assertions": f"{bm.get('strict_assertions', 0)}->{am.get('strict_assertions', 0)}",
                    "early_returns": f"{bm.get('early_returns', 0)}->{am.get('early_returns', 0)}",
                    "skips": f"{bm['skips']}->{am['skips']}",
                    "only": f"{bm['only']}->{am['only']}",
                }
            )

    return {
        "passed": len(violations) == 0,
        "before_source": before.get("source"),
        "after_source": after.get("source"),
        "before_totals": bt,
        "after_totals": at,
        "violation_count": len(violations),
        "violations": violations,
        "file_regressions": file_deltas,
        "missing_collected_tests": missing_collected,
    }


def format_verify_report(result: dict[str, Any]) -> str:
    bt = result["before_totals"]
    at = result["after_totals"]
    status = "PASS" if result["passed"] else "FAIL"
    lines = [
        f"Greenlight Integrity Gate: {status}",
        f"Baseline: {result['before_source']} -> Current: {result['after_source']}",
        f"Tests: {bt['tests']} -> {at['tests']} | Assertions: {bt['assertions']} -> {at['assertions']} "
        f"(strict: {bt.get('strict_assertions', 0)} -> {at.get('strict_assertions', 0)}) | "
        f"Snapshots: {bt.get('snapshot_files', 0)} -> {at.get('snapshot_files', 0)} | "
        f"Early returns: {bt.get('early_returns', 0)} -> {at.get('early_returns', 0)} | "
        f"Skips: {bt['skips']} -> {at['skips']} | .only: {bt['only']} -> {at['only']} | "
        f"Exclusions: {bt.get('exclusions', 0)} -> {at.get('exclusions', 0)} | "
        f"CI masks: {bt['masked_ci']} -> {at['masked_ci']} | Max retries: {bt['max_retries']} -> {at['max_retries']}",
    ]
    if result["violations"]:
        lines.append("")
        lines.append(f"Rule #2 Violations ({result['violation_count']}):")
        for v in result["violations"]:
            lines.append(f"  - [{v['rule']}] {v['message']}")
    if result["file_regressions"]:
        lines.append("")
        lines.append("Regressed Files:")
        for fd in result["file_regressions"][:15]:
            lines.append(
                f"  - {fd['file']}: tests {fd['tests']}, assertions {fd['assertions']} (strict {fd['strict_assertions']}), "
                f"early_returns {fd['early_returns']}, skips {fd['skips']}, .only {fd['only']}"
            )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Snapshot and verify test/assertion/skip/tolerance/exclusion/CI-mask/runner-collection integrity (Greenlight Rule #2)."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_snap = sub.add_parser("snapshot", help="Capture a baseline integrity snapshot before optimizing.")
    p_snap.add_argument("path", nargs="?", default=".", help="Target repository directory.")
    p_snap.add_argument(
        "--output",
        default=".greenlight-baseline.json",
        help="Output path for baseline JSON (default: .greenlight-baseline.json).",
    )
    p_snap.add_argument(
        "--collect",
        action="store_true",
        help="Also run the test runner in discovery/list mode (e.g. `pytest --collect-only`, `vitest list`) and record collected test IDs.",
    )
    p_snap.add_argument("--collect-cmd", help="Custom test-collection command (implies `--collect`).")
    p_snap.add_argument("--json", action="store_true", help="Print full snapshot JSON to stdout.")

    p_ver = sub.add_parser("verify", help="Verify current repo against a baseline JSON or git ref.")
    p_ver.add_argument("path", nargs="?", default=".", help="Target repository directory.")
    p_ver.add_argument("--baseline", help="Path to baseline JSON created by `snapshot`.")
    p_ver.add_argument("--base", help="Git ref (e.g. `HEAD`, `main`) to compare against without a snapshot file.")
    p_ver.add_argument(
        "--collect",
        action="store_true",
        help="Re-run test runner discovery/list mode and verify zero baseline collected test IDs disappeared.",
    )
    p_ver.add_argument("--collect-cmd", help="Custom test-collection command (implies `--collect`).")
    p_ver.add_argument(
        "--allow-snapshot-updates",
        action="store_true",
        default=False,
        help="Allow intentional modifications or deletions of snapshot baselines (.snap, .ambr, __snapshots__/, inline snapshots).",
    )
    p_ver.add_argument("--json", action="store_true", help="Emit machine-readable JSON output.")

    args = parser.parse_args(argv)
    target = Path(args.path)
    if not target.is_dir():
        print(f"error: target directory not found: {target}", file=sys.stderr)
        return 2

    if args.command == "snapshot":
        inv = scan_directory(target, collect=args.collect, collect_cmd=args.collect_cmd)
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(inv, indent=2) + "\n", encoding="utf-8")
        if args.json:
            print(json.dumps(inv, indent=2))
        else:
            t = inv["totals"]
            col_info = (
                f" | Runner-collected: {inv['runner_collection']['total_collected']}"
                if "runner_collection" in inv
                else ""
            )
            print(
                f"Greenlight Baseline Snapshot saved to {out_path} ({inv['elapsed_ms']}ms)\n"
                f"Test files: {t['test_files']} | Snapshots: {t.get('snapshot_files', 0)} | "
                f"Tests: {t['tests']} | Assertions: {t['assertions']} "
                f"(strict: {t['strict_assertions']}) | Early returns: {t['early_returns']} | "
                f"Skips: {t['skips']} | Exclusions: {t['exclusions']} | CI masks: {t['masked_ci']}{col_info}"
            )
        return 0

    try:
        if args.base:
            before = scan_git_ref(target, args.base)
        else:
            bpath = Path(args.baseline or ".greenlight-baseline.json")
            if not bpath.is_file():
                print(
                    f"error: baseline file not found: {bpath} (run `snapshot` first or pass `--base HEAD`).",
                    file=sys.stderr,
                )
                return 2
            before = json.loads(bpath.read_text(encoding="utf-8"))
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    should_collect = bool(args.collect or args.collect_cmd or before.get("runner_collection"))
    after = scan_directory(target, collect=should_collect, collect_cmd=args.collect_cmd)
    res = compare_inventories(
        before,
        after,
        allow_snapshot_updates=args.allow_snapshot_updates,
    )
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        print(format_verify_report(res))
    return 0 if res["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
