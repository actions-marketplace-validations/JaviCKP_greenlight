#!/usr/bin/env python3
"""Zero-dependency static test-suite speed & flakiness auditor for Greenlight.

Walks test files across Python, TypeScript/JavaScript, Go, Java, and Rust using
Python's standard library only, reporting concrete speed/flakiness antipatterns
with file:line, rule, severity, and a 1-line fix, plus a Vitest `isolate: false`
partition map for JS/TS suites.

Usage:
    python scripts/audit_tests.py [path] [--json] [--strict]
"""

from __future__ import annotations

import argparse
import ast
import json
import os
import re
import sys
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

IGNORE_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        ".venv",
        "venv",
        "env",
        "dist",
        "build",
        "out",
        "target",
        "__pycache__",
        ".next",
        ".nuxt",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".turbo",
        ".tox",
        ".nox",
        ".gradle",
        "vendor",
        "coverage",
        "htmlcov",
    }
)

MAX_READ_BYTES = 1024 * 1024

JS_TS_TEST_RE = re.compile(
    r"(?:(?:\.(?:test|spec)|[-_]test)\.(?:[cm]?[tj]sx?)$|^test(?:[-_].+)?\.(?:[cm]?[tj]sx?)$)",
    re.I,
)
PY_TEST_RE = re.compile(r"^(?:test_.+\.py|.+_test\.py|conftest\.py)$")
GO_TEST_RE = re.compile(r"^.+_test\.go$")
JAVA_TEST_RE = re.compile(r"^.+Test\.java$")

REGISTRY_IDENT_RE = re.compile(
    r"(?:registr(?:y|ies)|tools?|actions?|apps?|tables?|columns?|components?|routes?|endpoints?)",
    re.I,
)

# Regex rules for non-Python files (run on comment-stripped text)
JS_FIXED_SLEEP_RE = re.compile(r"\b(?:waitForTimeout|wait_for_timeout)\s*\(")
JS_BROWSER_LAUNCH_RE = re.compile(r"\b(?:chromium|firefox|webkit)\.launch\s*\(")
JS_VITEST_MOCK_RE = re.compile(
    r"\b(?:vi\.(?:mock|doMock|resetModules|stubEnv|stubGlobal)|jest\.mock)\s*\("
)
VITEST_CONFIG_FILE_RE = re.compile(
    r"^(?:vitest|vite)\.(?:config|workspace)\.(?:[cm]?[tj]s)$", re.I
)
VITEST_BROWSER_PKG_RE = re.compile(
    r"@vitest/browser(?:-[a-z0-9-]+)?\b", re.I
)
VITEST_BROWSER_ENABLED_RE = re.compile(
    r"\bbrowser\s*:\s*\{(?:[^{}]|\{[^{}]*\})*\benabled\s*:\s*true\b",
    re.S,
)
JS_SKIP_RE = re.compile(
    r"\b(?:(?:test|it|describe)\.(?:skip|todo)|t\.(?:skip|todo))\s*\("
    r"|\{[^{}\n]*\b(?:skip|todo)\s*:\s*(?:true\b|['\"`][^'\"`\n]+['\"`])"
)
JS_ONLY_RE = re.compile(
    r"\b(?:(?:test|it|describe)\.only|fit|fdescribe)\s*\("
    r"|\{[^{}\n]*\bonly\s*:\s*true\b"
)
JS_BRITTLE_COUNT_RE = re.compile(
    r"\bexpect\s*\(\s*([^)\n]+?)\.length\s*\)\s*\.\s*(?:toBe|toEqual|toStrictEqual)\s*\(\s*(\d+)\s*\)"
    r"|\bexpect\s*\(\s*([^)\n]+?)\s*\)\s*\.\s*toHaveLength\s*\(\s*(\d+)\s*\)"
    r"|\bassert\.(?:strictEqual|equal)\s*\(\s*([^,\n]+?)\.length\s*,\s*(\d+)\s*\)"
)

GO_PARALLEL_RE = re.compile(r"\bt\.Parallel\s*\(")
GO_SETENV_RE = re.compile(r"\bt\.Setenv\s*\(")
GO_SKIP_RE = re.compile(r"\bt\.Skip(?:f|Now)?\s*\(")

JAVA_SLEEP_RE = re.compile(r"\bThread\.sleep\s*\(")
JAVA_DIRTIES_RE = re.compile(r"@DirtiesContext\b")
JAVA_DISABLED_RE = re.compile(r"@Disabled\b")

RUST_IGNORE_RE = re.compile(r"#\s*\[\s*ignore(?:\s*=|\s*\])")

# Fallback regexes for Python files with syntax errors
PY_FALLBACK_SLEEP_RE = re.compile(
    r"\b(?:time\.sleep|asyncio\.sleep|wait_for_timeout)\s*\("
)
PY_FALLBACK_SUBPROC_RE = re.compile(
    r"\bsubprocess\.Popen\s*\(|\bsubprocess\.run\s*\(\s*[\[(]\s*sys\.executable\b"
)
PY_FALLBACK_BROWSER_RE = re.compile(r"\b(?:chromium|firefox|webkit)\.launch\s*\(")
PY_FALLBACK_SKIP_RE = re.compile(
    r"@pytest\.mark\.(?:skip|xfail)\b|\bpytest\.skip\s*\("
)


@dataclass
class Finding:
    rule: str
    severity: str
    file: str
    line: int
    message: str
    fix: str


def classify_test_file(path: Path, root: Path | None = None) -> str | None:
    """Return stack tag ('python', 'js_ts', 'go', 'java', 'rust') if path is a test file."""
    name = path.name
    if PY_TEST_RE.match(name):
        return "python"
    if JS_TS_TEST_RE.search(name):
        return "js_ts"
    if GO_TEST_RE.match(name):
        return "go"
    if JAVA_TEST_RE.match(name):
        return "java"
    if path.suffix == ".rs":
        try:
            rel_parts = path.relative_to(root).parts if root is not None else path.parts
        except ValueError:
            rel_parts = path.parts
        if "tests" in rel_parts[:-1]:
            return "rust"
    return None


def _safe_read(path: Path) -> str:
    try:
        if path.stat().st_size > MAX_READ_BYTES:
            return ""
        return path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ""


def _strip_c_style_comments(text: str) -> str:
    """Replace // and /* */ comments with spaces while preserving newlines and string literals."""
    out: list[str] = []
    n = len(text)
    i = 0
    in_str: str | None = None

    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""

        if in_str is not None:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == in_str:
                in_str = None
            elif ch == "\n" and in_str != "`":
                in_str = None
            i += 1
            continue

        if ch in {"'", '"', "`"}:
            in_str = ch
            out.append(ch)
            i += 1
            continue

        if ch == "/" and nxt == "/":
            out.append("  ")
            i += 2
            while i < n and text[i] != "\n":
                out.append(" ")
                i += 1
            continue

        if ch == "/" and nxt == "*":
            out.append("  ")
            i += 2
            while i < n:
                if text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    out.append("  ")
                    i += 2
                    break
                out.append("\n" if text[i] == "\n" else " ")
                i += 1
            continue

        out.append(ch)
        i += 1

    return "".join(out)


def _attr_chain(node: ast.AST) -> list[str]:
    parts: list[str] = []
    cur: ast.AST = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
    parts.reverse()
    return parts


def _is_sys_executable(node: ast.AST) -> bool:
    return _attr_chain(node) == ["sys", "executable"]


def _is_int_ge(node: ast.AST, threshold: int) -> int | None:
    if (
        isinstance(node, ast.Constant)
        and isinstance(node.value, int)
        and not isinstance(node.value, bool)
        and node.value >= threshold
    ):
        return node.value
    return None


def _extract_len_target(node: ast.AST) -> str | None:
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "len"
        and len(node.args) == 1
    ):
        try:
            return ast.unparse(node.args[0])
        except Exception:
            return None
    return None


def _decorator_has_autouse(dec: ast.AST) -> bool:
    if not isinstance(dec, ast.Call):
        return False
    chain = _attr_chain(dec.func)
    if not chain or chain[-1] != "fixture":
        return False
    for kw in dec.keywords:
        if (
            kw.arg == "autouse"
            and isinstance(kw.value, ast.Constant)
            and kw.value.value is True
        ):
            return True
    return False


def _decorator_skip_kind(dec: ast.AST) -> str | None:
    target = dec.func if isinstance(dec, ast.Call) else dec
    chain = _attr_chain(target)
    if len(chain) >= 2 and chain[-2] == "mark" and chain[-1] in {"skip", "xfail"}:
        return f"@pytest.mark.{chain[-1]}"
    return None


class _PythonTestVisitor(ast.NodeVisitor):
    def __init__(self, rel_path: str, is_conftest: bool, lines: list[str]) -> None:
        self.rel_path = rel_path
        self.is_conftest = is_conftest
        self.lines = lines
        self.findings: list[Finding] = []
        self._loop_depth = 0
        self._in_autouse_fixture = False
        self._imported_popen = False
        self._imported_sleep_names: set[str] = set()
        self._has_clear_cache = "clear_cache" in "\n".join(lines)

    def _add(
        self, rule: str, severity: str, line: int, message: str, fix: str
    ) -> None:
        self.findings.append(
            Finding(
                rule=rule,
                severity=severity,
                file=self.rel_path,
                line=line,
                message=message,
                fix=fix,
            )
        )

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        mod = node.module or ""
        for alias in node.names:
            bound = alias.asname or alias.name
            if mod == "subprocess" and alias.name == "Popen":
                self._imported_popen = True
            if mod in {"time", "asyncio"} and alias.name == "sleep":
                self._imported_sleep_names.add(bound)
        self.generic_visit(node)

    def _check_decorators(
        self, decorators: list[ast.expr]
    ) -> bool:
        has_autouse = False
        for dec in decorators:
            if _decorator_has_autouse(dec):
                has_autouse = True
            skip_kind = _decorator_skip_kind(dec)
            if skip_kind:
                self._add(
                    "skipped-test",
                    "info",
                    dec.lineno,
                    f"Test marked with `{skip_kind}`.",
                    "Audit whether this skip/xfail hides a slow or flaky test; fix the root cause or isolate with an explicit marker.",
                )
        return has_autouse

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self._check_decorators(node.decorator_list)
        self.generic_visit(node)

    def _visit_func(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        has_autouse = self._check_decorators(node.decorator_list)
        prev_autouse = self._in_autouse_fixture
        if has_autouse:
            self._in_autouse_fixture = True
        self.generic_visit(node)
        self._in_autouse_fixture = prev_autouse

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._visit_func(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._visit_func(node)

    def visit_For(self, node: ast.For) -> None:
        self._loop_depth += 1
        self.generic_visit(node)
        self._loop_depth -= 1

    def visit_AsyncFor(self, node: ast.AsyncFor) -> None:
        self._loop_depth += 1
        self.generic_visit(node)
        self._loop_depth -= 1

    def visit_While(self, node: ast.While) -> None:
        self._loop_depth += 1
        self.generic_visit(node)
        self._loop_depth -= 1

    def _visit_comp(self, node: ast.AST) -> None:
        self._loop_depth += 1
        self.generic_visit(node)
        self._loop_depth -= 1

    def visit_ListComp(self, node: ast.ListComp) -> None:
        self._visit_comp(node)

    def visit_SetComp(self, node: ast.SetComp) -> None:
        self._visit_comp(node)

    def visit_DictComp(self, node: ast.DictComp) -> None:
        self._visit_comp(node)

    def visit_GeneratorExp(self, node: ast.GeneratorExp) -> None:
        self._visit_comp(node)

    def visit_Assert(self, node: ast.Assert) -> None:
        test = node.test
        if (
            isinstance(test, ast.Compare)
            and len(test.ops) == 1
            and isinstance(test.ops[0], ast.Eq)
            and len(test.comparators) == 1
        ):
            left, right = test.left, test.comparators[0]
            self._check_magic_count(node.lineno, left, right)
            self._check_magic_count(node.lineno, right, left)
        self.generic_visit(node)

    def _check_magic_count(
        self, lineno: int, len_side: ast.AST, count_side: ast.AST
    ) -> None:
        count = _is_int_ge(count_side, 5)
        if count is None:
            return
        expr = _extract_len_target(len_side)
        if expr and REGISTRY_IDENT_RE.search(expr):
            self._add(
                "brittle-magic-count",
                "medium",
                lineno,
                f"Hardcoded count `len({expr}) == {count}` breaks on benign additions.",
                "Replace exact count with structural invariants (contract checks, uniqueness, required subset `CORE <= actual`) unless KEEP_STRICT.",
            )

    def _near_autouse(self, lineno: int) -> bool:
        start = max(0, lineno - 16)
        end = min(len(self.lines), lineno + 3)
        window = "\n".join(self.lines[start:end])
        return "autouse=True" in window or "autouse = True" in window

    def visit_Call(self, node: ast.Call) -> None:
        chain = _attr_chain(node.func)

        # 1. Fixed sleeps
        if chain in (["time", "sleep"], ["asyncio", "sleep"]) or (
            len(chain) == 1 and chain[0] in self._imported_sleep_names
        ):
            label = ".".join(chain)
            self._add(
                "fixed-sleep",
                "high",
                node.lineno,
                f"Fixed sleep `{label}(...)` adds wall time and race flakiness.",
                "Replace with condition-based polling, event waits, or an injected clock.",
            )
        elif chain and chain[-1] == "wait_for_timeout":
            self._add(
                "fixed-sleep",
                "high",
                node.lineno,
                "Playwright `wait_for_timeout(...)` hard-waits every run.",
                "Use web-first assertions (`expect(locator).to_be_visible()`) or `wait_for_response()`.",
            )

        # 2. Cold subprocess & per-test browser launch (skip conftest.py session/worker setup)
        if not self.is_conftest:
            if chain == ["subprocess", "Popen"] or (
                self._imported_popen and chain == ["Popen"]
            ):
                self._add(
                    "cold-subprocess",
                    "high",
                    node.lineno,
                    "Test spawns a cold subprocess via `subprocess.Popen(...)`.",
                    "Run server/CLI in-process (thread/ASGI client) or share one worker-scoped process; keep an opt-in escape hatch for process tests.",
                )
            elif chain == ["subprocess", "run"] and node.args:
                first_arg = node.args[0]
                if (
                    isinstance(first_arg, (ast.List, ast.Tuple))
                    and first_arg.elts
                    and _is_sys_executable(first_arg.elts[0])
                ):
                    self._add(
                        "cold-subprocess",
                        "high",
                        node.lineno,
                        "Test boots a fresh Python interpreter via `subprocess.run([sys.executable, ...])`.",
                        "Invoke the target module/entrypoint in-process or reuse a single worker process instead of paying interpreter cold-start per test.",
                    )

            if (
                len(chain) >= 2
                and chain[-1] == "launch"
                and chain[-2] in {"chromium", "firefox", "webkit"}
            ):
                self._add(
                    "per-test-browser-launch",
                    "high",
                    node.lineno,
                    f"Test launches `{chain[-2]}.launch(...)` outside conftest session/worker setup.",
                    "Share one browser instance per worker in `conftest.py` and isolate each test with a fresh `BrowserContext` (~20ms).",
                )

        # 3. Fixture / disk I/O storms
        if (
            self.is_conftest
            and len(chain) >= 2
            and chain[-2] == "tmp_path_factory"
            and chain[-1] == "mktemp"
            and (self._in_autouse_fixture or self._near_autouse(node.lineno))
        ):
            self._add(
                "autouse-mktemp",
                "high",
                node.lineno,
                "`tmp_path_factory.mktemp(...)` called inside an `autouse=True` fixture in `conftest.py`.",
                "Create temp directories lazily on demand or scope them to worker/session to avoid per-test filesystem storms.",
            )

        if (
            self.is_conftest
            and not self._has_clear_cache
            and chain
            and chain[-1] == "call_command"
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and node.args[0].value == "flush"
        ):
            self._add(
                "django-flush-without-cache-clear",
                "medium",
                node.lineno,
                "`call_command('flush', ...)` in `conftest.py` without clearing Django ORM caches (`clear_cache()`).",
                "Call `ContentType.objects.clear_cache()` and drop cached baseline ID watermarks after full flush so shard tests do not hit stale-PK `IntegrityError`s.",
            )

        if (
            self._loop_depth > 0
            and len(chain) >= 2
            and chain[-2] == "yaml"
            and chain[-1] == "safe_load"
        ):
            self._add(
                "uncached-yaml-load",
                "medium",
                node.lineno,
                "`yaml.safe_load(...)` executed inside a loop in a test file.",
                "Load and cache YAML fixtures once at module/session scope (`@functools.lru_cache` or module fixture).",
            )

        # 4. Brittle magic counts via unittest self.assertEqual(len(...), N)
        if len(chain) >= 2 and chain[-1] == "assertEqual" and len(node.args) >= 2:
            self._check_magic_count(node.lineno, node.args[0], node.args[1])
            self._check_magic_count(node.lineno, node.args[1], node.args[0])

        # 5. Skipped tests via pytest.skip(...)
        if chain == ["pytest", "skip"]:
            self._add(
                "skipped-test",
                "info",
                node.lineno,
                "Test calls `pytest.skip(...)`.",
                "Audit whether this skip hides a slow or flaky test; fix the underlying bottleneck rather than silently weakening coverage.",
            )

        self.generic_visit(node)


def _audit_python_file(rel_path: str, path: Path, text: str) -> list[Finding]:
    is_conftest = path.name == "conftest.py"
    lines = text.splitlines()
    try:
        tree = ast.parse(text, filename=rel_path)
    except SyntaxError:
        return _audit_python_fallback(rel_path, is_conftest, lines)

    visitor = _PythonTestVisitor(rel_path, is_conftest, lines)
    visitor.visit(tree)
    return visitor.findings


def _audit_python_fallback(
    rel_path: str, is_conftest: bool, lines: list[str]
) -> list[Finding]:
    findings: list[Finding] = []
    for idx, raw in enumerate(lines, start=1):
        stripped = raw.lstrip()
        if not stripped or stripped.startswith("#"):
            continue
        code = stripped.split("#", 1)[0]
        if PY_FALLBACK_SLEEP_RE.search(code):
            findings.append(
                Finding(
                    rule="fixed-sleep",
                    severity="high",
                    file=rel_path,
                    line=idx,
                    message="Fixed sleep call detected.",
                    fix="Replace with condition-based polling, web-first assertions, or an injected clock.",
                )
            )
        if not is_conftest and PY_FALLBACK_SUBPROC_RE.search(code):
            findings.append(
                Finding(
                    rule="cold-subprocess",
                    severity="high",
                    file=rel_path,
                    line=idx,
                    message="Cold subprocess invocation detected in test file.",
                    fix="Run in-process or reuse a worker-scoped process.",
                )
            )
        if not is_conftest and PY_FALLBACK_BROWSER_RE.search(code):
            findings.append(
                Finding(
                    rule="per-test-browser-launch",
                    severity="high",
                    file=rel_path,
                    line=idx,
                    message="Browser launch detected outside conftest setup.",
                    fix="Share one browser per worker and use fresh BrowserContexts.",
                )
            )
        if PY_FALLBACK_SKIP_RE.search(code):
            findings.append(
                Finding(
                    rule="skipped-test",
                    severity="info",
                    file=rel_path,
                    line=idx,
                    message="Skipped/xfail test detected.",
                    fix="Audit whether this skip hides a slow or flaky test.",
                )
            )
    return findings


def _audit_js_ts_file(
    rel_path: str, text: str
) -> tuple[list[Finding], bool]:
    """Return (findings, uses_module_mocks)."""
    cleaned = _strip_c_style_comments(text)
    uses_mocks = bool(JS_VITEST_MOCK_RE.search(cleaned))
    findings: list[Finding] = []

    for idx, line in enumerate(cleaned.splitlines(), start=1):
        if not line.strip():
            continue
        if JS_FIXED_SLEEP_RE.search(line):
            findings.append(
                Finding(
                    rule="fixed-sleep",
                    severity="high",
                    file=rel_path,
                    line=idx,
                    message="Fixed wait (`waitForTimeout` / `wait_for_timeout`) detected.",
                    fix="Use Playwright web-first assertions (`await expect(locator).toBeVisible()`) or wait for a network/DOM event.",
                )
            )
        if JS_BROWSER_LAUNCH_RE.search(line):
            findings.append(
                Finding(
                    rule="per-test-browser-launch",
                    severity="high",
                    file=rel_path,
                    line=idx,
                    message="Direct browser `.launch(...)` inside a test file.",
                    fix="Use Playwright's built-in worker-scoped `browser`/`context` fixtures instead of launching a new browser per test.",
                )
            )
        for m in JS_BRITTLE_COUNT_RE.finditer(line):
            if m.group(1) is not None:
                expr, count = m.group(1), int(m.group(2))
            elif m.group(3) is not None:
                expr, count = m.group(3), int(m.group(4))
            else:
                expr, count = m.group(5), int(m.group(6))
            if count >= 5 and expr and REGISTRY_IDENT_RE.search(expr):
                findings.append(
                    Finding(
                        rule="brittle-magic-count",
                        severity="medium",
                        file=rel_path,
                        line=idx,
                        message=f"Hardcoded length check on `{expr.strip()}` == {count} breaks on benign additions.",
                        fix="Assert structural invariants (schema, uniqueness, required core items) unless KEEP_STRICT.",
                    )
                )
        if JS_SKIP_RE.search(line):
            findings.append(
                Finding(
                    rule="skipped-test",
                    severity="info",
                    file=rel_path,
                    line=idx,
                    message="Skipped/todo JS/TS test (`test.skip` / `test.todo` / `it.skip` / `it.todo` / `describe.skip` / `describe.todo` / `t.skip` / `t.todo` / `{ skip|todo: true }`).",
                    fix="Audit whether this skip/todo hides a slow or flaky test instead of fixing the root cause.",
                )
            )
        if JS_ONLY_RE.search(line):
            findings.append(
                Finding(
                    rule="focused-test",
                    severity="high",
                    file=rel_path,
                    line=idx,
                    message="Focused JS/TS test (`.only` / `{ only: true }`) skips sibling tests in the file.",
                    fix="Remove `.only` / `{ only: true }` so the full test suite runs in CI.",
                )
            )

    return findings, uses_mocks


def _audit_go_file(rel_path: str, text: str) -> list[Finding]:
    cleaned = _strip_c_style_comments(text)
    findings: list[Finding] = []
    has_parallel = False
    first_setenv_line: int | None = None

    for idx, line in enumerate(cleaned.splitlines(), start=1):
        if not line.strip():
            continue
        if GO_PARALLEL_RE.search(line):
            has_parallel = True
        if first_setenv_line is None and GO_SETENV_RE.search(line):
            first_setenv_line = idx
        if GO_SKIP_RE.search(line):
            findings.append(
                Finding(
                    rule="skipped-test",
                    severity="info",
                    file=rel_path,
                    line=idx,
                    message="Skipped Go test (`t.Skip(...)`).",
                    fix="Audit whether this skip hides a slow or flaky test rather than fixing it.",
                )
            )

    if has_parallel and first_setenv_line is not None:
        findings.append(
            Finding(
                rule="go-setenv-with-parallel",
                severity="high",
                file=rel_path,
                line=first_setenv_line,
                message="Go test file uses both `t.Parallel()` and `t.Setenv(...)`.",
                fix="Separate `t.Setenv` tests from `t.Parallel()` (Go panics if combined) or pass config via a struct instead of process env.",
            )
        )

    return findings


def _audit_java_file(rel_path: str, text: str) -> list[Finding]:
    cleaned = _strip_c_style_comments(text)
    findings: list[Finding] = []

    for idx, line in enumerate(cleaned.splitlines(), start=1):
        if not line.strip():
            continue
        if JAVA_SLEEP_RE.search(line):
            findings.append(
                Finding(
                    rule="fixed-sleep",
                    severity="high",
                    file=rel_path,
                    line=idx,
                    message="Fixed `Thread.sleep(...)` call in Java test.",
                    fix="Use Awaitility (`await().until(...)`), latches, or an injected `Clock` instead of `Thread.sleep`.",
                )
            )
        if JAVA_DIRTIES_RE.search(line):
            findings.append(
                Finding(
                    rule="spring-dirties-context",
                    severity="high",
                    file=rel_path,
                    line=idx,
                    message="`@DirtiesContext` wipes Spring's TestContext cache and forces full context reboot.",
                    fix="Remove `@DirtiesContext`; use `@Transactional` rollback or targeted `@AfterEach` cleanup.",
                )
            )
        if JAVA_DISABLED_RE.search(line):
            findings.append(
                Finding(
                    rule="skipped-test",
                    severity="info",
                    file=rel_path,
                    line=idx,
                    message="Disabled JUnit test (`@Disabled`).",
                    fix="Audit whether `@Disabled` hides a slow or flaky test rather than fixing it.",
                )
            )

    return findings


def _audit_rust_file(rel_path: str, text: str) -> list[Finding]:
    cleaned = _strip_c_style_comments(text)
    findings: list[Finding] = []

    for idx, line in enumerate(cleaned.splitlines(), start=1):
        if not line.strip():
            continue
        if RUST_IGNORE_RE.search(line):
            findings.append(
                Finding(
                    rule="skipped-test",
                    severity="info",
                    file=rel_path,
                    line=idx,
                    message="Ignored Rust test (`#[ignore]`).",
                    fix="Audit whether `#[ignore]` hides a slow/flaky test; isolate slow integration tests with nextest filter groups.",
                )
            )

    return findings


def _collect_test_files(target: Path) -> tuple[Path, list[tuple[Path, str]]]:
    if target.is_file():
        root = target.parent.resolve()
        stack = classify_test_file(target.resolve(), root)
        if stack is None:
            return root, []
        return root, [(target.resolve(), stack)]

    root = target.resolve()
    collected: list[tuple[Path, str]] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in IGNORE_DIRS)
        current = Path(dirpath)
        for fname in sorted(filenames):
            fpath = current / fname
            stack = classify_test_file(fpath, root)
            if stack is not None:
                collected.append((fpath, stack))
    return root, collected


def detect_vitest_browser_mode(root: Path) -> bool:
    """Detect Vitest Browser Mode (`@vitest/browser*` or `browser: { enabled: true }`)."""
    if not root.is_dir():
        return False
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in IGNORE_DIRS)
        current = Path(dirpath)
        for fname in sorted(filenames):
            if fname == "package.json":
                raw = _safe_read(current / fname)
                if not raw:
                    continue
                try:
                    pkg = json.loads(raw)
                except (ValueError, TypeError):
                    continue
                if isinstance(pkg, dict):
                    for sec in (
                        "dependencies",
                        "devDependencies",
                        "optionalDependencies",
                        "peerDependencies",
                    ):
                        deps = pkg.get(sec)
                        if isinstance(deps, dict):
                            for dep_name in deps:
                                low = str(dep_name).lower()
                                if low == "@vitest/browser" or low.startswith(
                                    "@vitest/browser-"
                                ):
                                    return True
            elif VITEST_CONFIG_FILE_RE.match(fname):
                raw = _safe_read(current / fname)
                if not raw:
                    continue
                cleaned = _strip_c_style_comments(raw)
                if VITEST_BROWSER_PKG_RE.search(cleaned) or VITEST_BROWSER_ENABLED_RE.search(cleaned):
                    return True
    return False


def audit_tests(target: Path) -> dict[str, Any]:
    started = time.perf_counter()
    root, test_files = _collect_test_files(target)
    vitest_browser_mode = detect_vitest_browser_mode(root)

    scanned_by_stack = {"python": 0, "js_ts": 0, "go": 0, "java": 0, "rust": 0}
    findings: list[Finding] = []
    dom_isolated: list[str] = []
    dom_shared: list[str] = []

    for fpath, stack in test_files:
        scanned_by_stack[stack] += 1
        rel = fpath.relative_to(root).as_posix()
        text = _safe_read(fpath)
        if not text:
            if stack == "js_ts":
                dom_shared.append(rel)
            continue

        if stack == "python":
            findings.extend(_audit_python_file(rel, fpath, text))
        elif stack == "js_ts":
            js_findings, uses_mocks = _audit_js_ts_file(rel, text)
            findings.extend(js_findings)
            if uses_mocks:
                dom_isolated.append(rel)
            else:
                dom_shared.append(rel)
        elif stack == "go":
            findings.extend(_audit_go_file(rel, text))
        elif stack == "java":
            findings.extend(_audit_java_file(rel, text))
        elif stack == "rust":
            findings.extend(_audit_rust_file(rel, text))

    severity_rank = {"high": 0, "medium": 1, "info": 2}
    findings.sort(
        key=lambda f: (severity_rank.get(f.severity, 9), f.file, f.line, f.rule)
    )

    counts = {"high": 0, "medium": 0, "info": 0}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    total_js = len(dom_isolated) + len(dom_shared)
    shared_pct = round((len(dom_shared) / total_js) * 100.0, 1) if total_js else 0.0
    est_isolate_speedup = (
        ("1.1x-1.3x" if vitest_browser_mode else "2x-7x")
        if len(dom_shared) > 0
        else None
    )

    elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)
    return {
        "root": str(root),
        "files_scanned": len(test_files),
        "scanned_by_stack": scanned_by_stack,
        "finding_count": len(findings),
        "counts_by_severity": counts,
        "findings": [asdict(f) for f in findings],
        "vitest_browser_mode": vitest_browser_mode,
        "vitest_partition": {
            "total_js_ts_files": total_js,
            "dom_isolated_count": len(dom_isolated),
            "dom_shared_count": len(dom_shared),
            "dom_shared_pct": shared_pct,
            "vitest_browser_mode": vitest_browser_mode,
            "est_isolate_speedup": est_isolate_speedup,
            "dom_isolated_files": dom_isolated,
            "dom_shared_files": dom_shared,
        },
        "elapsed_ms": elapsed_ms,
    }


def format_report(data: dict[str, Any]) -> str:
    lines: list[str] = []
    lines.append(f"Greenlight Test Suite Audit ({data['elapsed_ms']}ms)")
    lines.append(f"Target: {data['root']}")

    total_files = data["files_scanned"]
    if total_files == 0:
        lines.append("No test files found.")
        return "\n".join(lines)

    by_stack = ", ".join(
        f"{k}: {v}" for k, v in data["scanned_by_stack"].items() if v > 0
    )
    lines.append(f"Test files scanned: {total_files} ({by_stack})")

    vp = data["vitest_partition"]
    if vp["total_js_ts_files"] > 0:
        lines.append("")
        lines.append(
            f"Vitest `isolate: false` Partition Map ({vp['total_js_ts_files']} JS/TS test files):"
        )
        iso_pct = round(100.0 - vp["dom_shared_pct"], 1)
        lines.append(
            f"  - dom-shared   (isolate: false candidates): {vp['dom_shared_count']} files ({vp['dom_shared_pct']}%) — no vi.mock/vi.doMock/vi.resetModules/vi.stubEnv/vi.stubGlobal/jest.mock"
        )
        lines.append(
            f"  - dom-isolated (keep isolate: true):        {vp['dom_isolated_count']} files ({iso_pct}%) — uses module mocks"
        )
        if vp["dom_shared_count"] > 0:
            if data.get("vitest_browser_mode") or vp.get("vitest_browser_mode"):
                lines.append(
                    "  -> Vitest Browser Mode detected — isolate:false gains are typically smaller (~1.1-1.3x) than jsdom/happy-dom (2x-7x); check vite optimizeDeps caching first."
                )
            else:
                lines.append(
                    "  -> Split via Vitest `test.projects` and prove with `--sequence.shuffle.files` x2."
                )

    findings = data["findings"]
    counts = data["counts_by_severity"]
    lines.append("")
    if not findings:
        lines.append("PASS: 0 test speed/flakiness antipatterns found.")
        return "\n".join(lines)

    lines.append(
        f"Findings: {len(findings)} (high: {counts['high']}, medium: {counts['medium']}, info: {counts['info']})"
    )
    lines.append("")
    for f in findings:
        lines.append(
            f"[{f['severity'].upper()}] [{f['rule']}] {f['file']}:{f['line']}"
        )
        lines.append(f"  Issue: {f['message']}")
        lines.append(f"  Fix:   {f['fix']}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Static test-suite scanner for speed, flakiness, and brittle-test antipatterns."
    )
    parser.add_argument(
        "path",
        nargs="?",
        default=".",
        help="Target repository directory or single test file (default: current directory).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON output.",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit with code 1 if any high-severity findings are reported.",
    )
    args = parser.parse_args(argv)

    target = Path(args.path)
    if not target.exists():
        print(f"error: target path not found: {target}", file=sys.stderr)
        return 2

    data = audit_tests(target)
    if args.json:
        print(json.dumps(data, indent=2))
    else:
        print(format_report(data))

    if args.strict and data["counts_by_severity"]["high"] > 0:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
