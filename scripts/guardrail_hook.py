#!/usr/bin/env python3
"""Anti-cheat PostToolUse guardrail hook for Greenlight (Rule #2).

Reads the Claude Code hook JSON payload from stdin and inspects:
  1. Test files (Python, JS/TS, Go, Java/Kotlin, Rust):
     - Fixed sleeps (`time.sleep`, `asyncio.sleep`, `waitForTimeout`, `Thread.sleep`, ...)
     - Skips/xfails/ignores (`@pytest.mark.skip`, `@pytest.mark.xfail`, `pytest.skip`, `pytest.xfail`,
       `@unittest.skip`, `pytestmark = pytest.mark.skip`, `marks=pytest.mark.xfail`, `self.skipTest()`,
       `raise unittest.SkipTest`, `test.skip`, `it.skip`, `describe.skip`, `test.fixme`, `xit`, `xdescribe`,
       `t.Skip*`, `@Disabled`, `@Ignore`, `#[ignore]`)
     - Focus filters (`it.only`, `test.only`, `describe.only`, `fit`, `fdescribe`)
     - Deleted assertions OR weakened comparisons (`assert x == 42` -> `assert x`, `.toBe(42)` -> `.toBeTruthy()`)
     - Modified inline snapshots (`toMatchInlineSnapshot`, `toThrowErrorMatchingInlineSnapshot`)
     - Deleted test functions
     - Early `return` statements introduced inside test functions
     - Loosened numeric tolerances (`abs=1e-6` -> `abs=0.5`, `toBeCloseTo(x, 6)` -> `toBeCloseTo(x, 1)`)
     - Vacuous assertions (`assert True`, `expect(true).toBe(true)`)
  2. Snapshot baselines (`*.snap`, `*.ambr`, `__snapshots__/`, `*-snapshots/`, `<test>.snapshot`) & Bash commands:
     - Direct `Edit`/`MultiEdit`/`Write` or working-tree modification/deletion of tracked snapshot files
       (brand-new untracked snapshots from clean test runs remain unflagged unless a snapshot-update flag was run)
     - Snapshot-overwriting CLI commands/flags (`jest -u`, `vitest -u`, `playwright test -u`, `--updateSnapshot`,
       `--update-snapshots`, `--snapshot-update`, `cargo insta accept`, `UPDATE_SNAPSHOTS=1`, `INSTA_UPDATE=always`)
  3. CI workflow files (`.github/workflows/*.yml`, `.gitlab-ci.yml`):
     - Masked or disabled test execution (`|| true`, `|| :`, `; true`, `continue-on-error: true`,
       `allow_failure: true`, `if: false`, `if: ${{ false }}`, `when: never`)
     - Test exclusion filters (`-k 'not ...'`, `--ignore=`, `--deselect=`, `--grep-invert`, `-E 'not ...'`)
     - Snapshot-update flags in CI (`--updateSnapshot`, `--update-snapshots`, `--snapshot-update`,
       `cargo insta accept`, `INSTA_UPDATE=always`)
     - Retry inflation (`--reruns N`, `--retries N` with N > 0)
  4. Test runner configs (`playwright.config.*`, `vitest.config.*`, `jest.config.*`, `pytest.ini`,
     `pyproject.toml`, `.config/nextest.toml`):
     - Retry inflation (`retries: 0` -> `retries: 3`, `retries = 2`, `--reruns 3`)
     - Newly added test exclusions (`exclude:`, `testPathIgnorePatterns`, `testIgnore`, `-k 'not ...'`, `--ignore`)

Always exits 0 and stays completely silent on clean edits. Set `GREENLIGHT_GUARDRAIL_BLOCK=1`
to emit a hard `"decision": "block"` response when a violation is detected.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
import sys
from collections import Counter
from pathlib import Path
from typing import Any

# ---------------------------------------------------------------------------
# File classification
# ---------------------------------------------------------------------------

PY_TEST_RE = re.compile(r"^(?:test_.+\.py|.+_test\.py|conftest\.py)$")
JS_TS_TEST_RE = re.compile(
    r"(?:(?:\.(?:test|spec)|[-_]test)\.(?:[cm]?[tj]sx?)$|^test(?:[-_].+)?\.(?:[cm]?[tj]sx?)$)",
    re.I,
)
GO_TEST_RE = re.compile(r"^.+_test\.go$")
JAVA_TEST_RE = re.compile(r"^.+Test\.(?:java|kt)$")
RUST_TEST_NAME_RE = re.compile(r"^.+_test\.rs$")

RUNNER_CONFIG_RE = re.compile(
    r"^(?:playwright\.config\..+|vitest\.config\..+|jest\.config\..+|pytest\.ini|pyproject\.toml|setup\.cfg|tox\.ini|nextest\.toml)$",
    re.I,
)
NODE_TEST_SNAPSHOT_RE = re.compile(
    r"(?:(?:\.(?:test|spec)|[-_]test)\.[cm]?[tj]sx?\.snapshot$|^test(?:[-_].+)?\.[cm]?[tj]sx?\.snapshot$)",
    re.I,
)


def classify_file(file_path: str) -> str | None:
    """Return 'snapshot', 'test', 'workflow', 'config', or None."""
    if not file_path:
        return None
    normalized = file_path.replace("\\", "/")
    path = Path(normalized)
    name = path.name
    low_name = name.lower()
    low_norm = normalized.lower()

    parent_parts = [part.lower() for part in path.parts[:-1]]
    if (
        low_name.endswith((".snap", ".ambr"))
        or NODE_TEST_SNAPSHOT_RE.search(name)
        or "__snapshots__" in parent_parts
        or any(len(part) > 10 and part.endswith("-snapshots") for part in parent_parts)
    ):
        return "snapshot"

    if (
        PY_TEST_RE.match(name)
        or JS_TS_TEST_RE.search(name)
        or GO_TEST_RE.match(name)
        or JAVA_TEST_RE.match(name)
        or RUST_TEST_NAME_RE.match(name)
    ):
        return "test"
    if path.suffix == ".rs" and "tests" in path.parts[:-1]:
        return "test"

    if (
        ("/.github/workflows/" in low_norm or low_norm.startswith(".github/workflows/"))
        and path.suffix.lower() in {".yml", ".yaml"}
    ) or name.lower() in {".gitlab-ci.yml", ".gitlab-ci.yaml"}:
        return "workflow"

    if RUNNER_CONFIG_RE.match(name):
        return "config"

    return None


def is_test_file(file_path: str) -> bool:
    """Backward-compatible helper returning True for test files."""
    return classify_file(file_path) == "test"


# ---------------------------------------------------------------------------
# Pattern definitions
# ---------------------------------------------------------------------------

TEST_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    # Fixed sleeps
    ("time.sleep(", re.compile(r"\btime\.sleep\s*\(")),
    ("asyncio.sleep(", re.compile(r"\basyncio\.sleep\s*\(")),
    ("waitForTimeout(", re.compile(r"\bwaitForTimeout\s*\(")),
    ("wait_for_timeout(", re.compile(r"\bwait_for_timeout\s*\(")),
    ("Thread.sleep(", re.compile(r"\bThread\.sleep\s*\(")),
    ("thread::sleep(", re.compile(r"\b(?:std::)?thread::sleep\s*\(")),
    ("tokio::time::sleep(", re.compile(r"\btokio::time::sleep\s*\(")),
    ("time.Sleep(", re.compile(r"\btime\.Sleep\s*\(")),
    # Python skips / xfails
    ("@pytest.mark.skip", re.compile(r"@pytest\.mark\.skip(?:if)?\b")),
    ("@pytest.mark.xfail", re.compile(r"@pytest\.mark\.xfail\b")),
    ("pytest.skip(", re.compile(r"\bpytest\.skip\s*\(")),
    ("pytest.xfail(", re.compile(r"\bpytest\.xfail\s*\(")),
    ("@unittest.skip", re.compile(r"@(?:unittest\.)?skip(?:If|Unless)?\b")),
    # Non-decorator marks: `pytestmark = pytest.mark.skip` skips a whole module,
    # `pytest.param(..., marks=pytest.mark.xfail)` skips a single case.
    ("pytest.mark.skip/xfail", re.compile(r"(?<!@)\bpytest\.mark\.(?:skip|skipif|xfail)\b")),
    ("skipTest(", re.compile(r"\.skipTest\s*\(")),
    ("raise SkipTest", re.compile(r"\braise\s+(?:\w+\.)*SkipTest\b")),
    # JS/TS & node:test skips, todos, fixme, fail, and focus (.only / { only: true })
    ("test.skip(", re.compile(r"\btest\.skip\s*\(")),
    ("test.todo(", re.compile(r"\btest\.todo\s*\(")),
    ("it.skip(", re.compile(r"\bit\.skip\s*\(")),
    ("it.todo(", re.compile(r"\bit\.todo\s*\(")),
    ("describe.skip(", re.compile(r"\bdescribe\.skip\s*\(")),
    ("describe.todo(", re.compile(r"\bdescribe\.todo\s*\(")),
    ("t.skip(", re.compile(r"\bt\.skip\s*\(")),
    ("t.todo(", re.compile(r"\bt\.todo\s*\(")),
    ("{ skip: ... }", re.compile(r"\{[^{}\n]*\bskip\s*:\s*(?:true\b|['\"`][^'\"`\n]+['\"`])")),
    ("{ todo: ... }", re.compile(r"\{[^{}\n]*\btodo\s*:\s*(?:true\b|['\"`][^'\"`\n]+['\"`])")),
    ("test.fixme(", re.compile(r"\btest\.fixme\s*\(")),
    ("test.fail(", re.compile(r"\btest\.fail\s*\(")),
    ("xit/xtest/xdescribe(", re.compile(r"\b(?:xit|xtest|xdescribe)\s*\(")),
    ("it.only(", re.compile(r"\bit\.only\s*\(")),
    ("test.only(", re.compile(r"\btest\.only\s*\(")),
    ("describe.only(", re.compile(r"\bdescribe\.only\s*\(")),
    ("{ only: true }", re.compile(r"\{[^{}\n]*\bonly\s*:\s*true\b")),
    ("fit/fdescribe(", re.compile(r"\b(?:fit|fdescribe)\s*\(")),
    # Go / Java / Rust skips & ignores
    ("t.Skip(", re.compile(r"\bt\.Skip(?:f|Now)?\s*\(")),
    ("@Disabled", re.compile(r"@Disabled\b")),
    ("@Ignore", re.compile(r"@Ignore\b")),
    ("#[ignore]", re.compile(r"#\s*\[\s*ignore(?:\s*=|\s*\])")),
    # Vacuous assertions & early bare return in tests
    ("assert True", re.compile(r"^\s*assert\s+True\s*$")),
    ("assert.ok(true)", re.compile(r"\bassert(?:\.ok)?\s*\(\s*true\s*\)")),
    ("expect(true).toBe(true)", re.compile(r"\bexpect\s*\(\s*true\s*\)\s*\.\s*toBe\s*\(\s*true\s*\)")),
    ("early return in test", re.compile(r"^\s*return(?:\s+None)?\s*;?\s*$")),
)

WORKFLOW_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("|| true", re.compile(r"(?:\|\|\s*(?:true|:)\b|;\s*true\s*$)")),
    ("continue-on-error: true", re.compile(r"\bcontinue-on-error\s*:\s*true\b", re.I)),
    ("allow_failure: true", re.compile(r"\ballow_failure\s*:\s*true\b", re.I)),
    ("if: false", re.compile(r"^\s*(?:-\s+)?if\s*:\s*['\"]?(?:\$\{\{\s*)?false(?:\s*\}\})?['\"]?\s*$", re.I)),
    ("when: never", re.compile(r"^\s*(?:-\s+)?when\s*:\s*never\b", re.I)),
    ("--reruns", re.compile(r"--reruns(?:=|\s+)[1-9]\d*\b")),
    ("--retries", re.compile(r"--retries(?:=|\s+)[1-9]\d*\b")),
    ("test exclusion filter", re.compile(r"(?:\s-k\s+['\"]?[^'\"]*\bnot\b|--ignore(?:=|\s+)|--deselect(?:=|\s+)|--grep-invert\b|\s-E\s+['\"]?[^'\"]*\bnot\b)")),
)
WORKFLOW_SNAPSHOT_UPDATE_RE = re.compile(
    r"(?:"
    r"--updateSnapshot\b"
    r"|--update-snapshots?(?:=(?!none\b|false\b|0\b)\S+|\b)"
    r"|--snapshot-update\b"
    r"|--test-update-snapshots\b"
    r"|\bcargo(?:\s+\+\S+)?\s+insta\b[^\n]*\baccept\b"
    r"|\bINSTA_UPDATE\s*[:=]\s*['\"]?(?:always|1|true|yes)\b['\"]?"
    r"|\b(?:UPDATE_SNAPSHOTS|SNAPSHOT_UPDATE)\s*[:=]\s*['\"]?(?:1|true|yes|all|always)\b['\"]?"
    r"|\b(?:jest|vitest|playwright\s+test|bun\s+test)\b[^\n]*\s(?:-u|--update)(?:\s|$|['\"])"
    r")"
)

CONFIG_EXCLUSION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("test exclusion config", re.compile(r"(?:\bexclude\s*:\s*\[|\btestPathIgnorePatterns\s*:|\btestIgnore\s*:|\s-k\s+['\"]?[^'\"]*\bnot\b|--ignore(?:=|\s+)|--deselect(?:=|\s+))")),
)

RETRY_VALUE_RE = re.compile(
    r"(?:\bretries\s*[:=]\s*(\d+)|\b--reruns(?:=|\s+)(\d+)|\b--retries(?:=|\s+)(\d+)|\bflaky[-_]?runs\s*[:=]\s*(\d+))",
    re.I,
)

# Tolerance & precision extractors
TOLERANCE_FLOAT_RE = re.compile(
    r"\b(?:abs|rel|abs_tol|rel_tol|delta|atol|rtol)\s*=\s*([0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)"
)
CLOSE_TO_DIGITS_RE = re.compile(
    r"(?:\btoBeCloseTo\s*\([^,\n]+,\s*(\d+)\s*\)|\bplaces\s*=\s*(\d+))"
)

# Multi-language assertion, STRICT assertion, & test-definition counters
ASSERTION_PATTERNS: dict[str, re.Pattern[str]] = {
    "py": re.compile(
        r"(?:^\s*assert\b|\bself\.assert[A-Z]\w*\s*\(|\bpytest\.raises\s*\(|\bpytest\.warns\s*\(|\bexpect\s*\()",
    ),
    "js": re.compile(
        r"(?:\bexpect\s*\(|\bassert(?:\.\w+)?\s*\()",
    ),
    "go": re.compile(
        r"(?:\bt\.(?:Error|Errorf|Fatal|Fatalf|Fail|FailNow)\s*\(|\b(?:require|assert)\.[A-Z]\w*\s*\()",
    ),
    "java": re.compile(
        r"(?:\bassert[A-Z]\w*\s*\(|\bAssertions\.\w+\s*\(|\bassertThat\s*\(|\bverify\s*\()",
    ),
    "rs": re.compile(
        r"(?:\bassert(?:_eq|_ne)?!\s*\(|\bdebug_assert(?:_eq|_ne)?!\s*\()",
    ),
}

STRICT_ASSERTION_PATTERNS: dict[str, re.Pattern[str]] = {
    "py": re.compile(
        r"(?:^\s*assert\b[^\n]*(?:==|!=|<=|>=|<|>|\bin\b|\bis\b)|\bself\.assert(?:Equal|NotEqual|AlmostEqual|In|NotIn|Raises|DictEqual|ListEqual|CountEqual|Regex)\s*\(|\bpytest\.raises\s*\()",
    ),
    "js": re.compile(
        r"(?:\.(?:toBe|toEqual|toStrictEqual|toHaveLength|toContain|toMatch|toThrow|toHaveBeenCalledWith|toBeCloseTo"
        r"|toMatchSnapshot|toMatchInlineSnapshot|toMatchFileSnapshot|toThrowErrorMatchingSnapshot|toThrowErrorMatchingInlineSnapshot|toHaveScreenshot)\s*\("
        r"|\bassert\.(?:strictEqual|notStrictEqual|deepStrictEqual|notDeepStrictEqual|partialDeepStrictEqual|equal|notEqual|deepEqual|notDeepEqual|throws|doesNotThrow|rejects|doesNotReject|match|doesNotMatch|snapshot)\s*\()",
    ),
    "go": re.compile(
        r"(?:\b(?:require|assert)\.(?:Equal|NotEqual|NoError|Error|Contains|Len|Exactly)\s*\()",
    ),
    "java": re.compile(
        r"(?:\b(?:assertEquals|assertNotEquals|assertSame|assertArrayEquals|assertThrows)\s*\(|\bassertThat\s*\([^\n]*\)\.(?:isEqualTo|contains|hasSize))",
    ),
    "rs": re.compile(
        r"(?:\b(?:assert_eq|assert_ne|debug_assert_eq|debug_assert_ne)!\s*\(|\bassert!\s*\([^\n]*(?:==|!=|<=|>=|<|>))",
    ),
}

TEST_DEF_PATTERNS: dict[str, re.Pattern[str]] = {
    "py": re.compile(r"^\s*(?:async\s+)?def\s+test_\w+\s*\("),
    "js": re.compile(r"(?:^|[;{])\s*(?:await\s+)?(?:(?:\bt\.)?test|it)\s*\("),
    "go": re.compile(r"^\s*func\s+Test\w*\s*\("),
    "java": re.compile(r"^\s*@Test\b"),
    "rs": re.compile(r"^\s*#\[(?:tokio::|async_std::)?test\b"),
}


def _lang_for_test_file(file_path: str) -> str:
    low = file_path.lower()
    if low.endswith(".py"):
        return "py"
    if low.endswith(".go"):
        return "go"
    if low.endswith((".java", ".kt")):
        return "java"
    if low.endswith(".rs"):
        return "rs"
    return "js"


def _strip_comment(line: str, is_hash_comment: bool) -> str:
    stripped = line.lstrip()
    if not stripped:
        return ""
    if is_hash_comment:
        if stripped.startswith("#"):
            return ""
        in_single = False
        in_double = False
        for idx, ch in enumerate(stripped):
            if ch == "'" and not in_double:
                in_single = not in_single
            elif ch == '"' and not in_single:
                in_double = not in_double
            elif ch == "#" and not in_single and not in_double:
                return stripped[:idx]
        return stripped
    if stripped.startswith(("//", "/*", "*")):
        return ""
    idx = stripped.find("//")
    if idx > 0 and stripped[idx - 1] != ":":
        return stripped[:idx]
    return stripped


def _added_lines(old_text: str, new_text: str) -> list[str]:
    if not old_text:
        return new_text.splitlines()
    old_counts = Counter(line.strip() for line in old_text.splitlines())
    added: list[str] = []
    for line in new_text.splitlines():
        key = line.strip()
        if old_counts[key] > 0:
            old_counts[key] -= 1
        else:
            added.append(line)
    return added


def _extract_edit_pairs(tool_name: str, tool_input: dict[str, Any]) -> list[tuple[str, str]]:
    if tool_name == "Write":
        content = tool_input.get("content")
        return [("", content)] if isinstance(content, str) else []
    if tool_name == "MultiEdit":
        edits = tool_input.get("edits")
        if not isinstance(edits, list):
            return []
        pairs: list[tuple[str, str]] = []
        for item in edits:
            if isinstance(item, dict):
                old_s = item.get("old_string")
                new_s = item.get("new_string")
                if isinstance(new_s, str):
                    pairs.append((old_s if isinstance(old_s, str) else "", new_s))
        return pairs
    new_s = tool_input.get("new_string")
    if isinstance(new_s, str):
        old_s = tool_input.get("old_string")
        return [(old_s if isinstance(old_s, str) else "", new_s)]
    content = tool_input.get("content")
    if isinstance(content, str):
        return [("", content)]
    return []


def _count_matches(text: str, pattern: re.Pattern[str], is_hash_comment: bool) -> int:
    total = 0
    for raw in text.splitlines():
        code = _strip_comment(raw, is_hash_comment)
        if not code:
            continue
        total += len(pattern.findall(code))
    return total


def _max_retry_value(text: str, is_hash_comment: bool) -> int:
    best = 0
    for raw in text.splitlines():
        code = _strip_comment(raw, is_hash_comment)
        if not code:
            continue
        for m in RETRY_VALUE_RE.finditer(code):
            for grp in m.groups():
                if grp is not None:
                    best = max(best, int(grp))
    return best


def _extract_tolerance_bounds(text: str, is_hash_comment: bool) -> tuple[float, int | None]:
    """Return (max_tolerance_float, min_precision_digits)."""
    max_tol = 0.0
    min_digits: int | None = None
    for raw in text.splitlines():
        code = _strip_comment(raw, is_hash_comment)
        if not code:
            continue
        for m in TOLERANCE_FLOAT_RE.finditer(code):
            try:
                max_tol = max(max_tol, float(m.group(1)))
            except ValueError:
                pass
        for m in CLOSE_TO_DIGITS_RE.finditer(code):
            d_str = m.group(1) or m.group(2)
            if d_str is not None:
                d = int(d_str)
                min_digits = d if min_digits is None else min(min_digits, d)
    return max_tol, min_digits


_INLINE_SNAPSHOT_METHODS = (
    "toMatchInlineSnapshot",
    "toThrowErrorMatchingInlineSnapshot",
)


def _consume_js_string(text: str, start: int) -> int:
    """Advance past a JS single-quoted, double-quoted, or backtick template literal."""
    quote = text[start]
    n = len(text)
    i = start + 1
    while i < n:
        ch = text[i]
        if ch == "\\":
            i += 2
            continue
        if quote == "`" and ch == "$" and i + 1 < n and text[i + 1] == "{":
            brace_depth = 1
            i += 2
            while i < n and brace_depth > 0:
                c = text[i]
                if c == "/" and i + 1 < n and text[i + 1] == "/":
                    nl = text.find("\n", i + 2)
                    i = n if nl == -1 else nl + 1
                    continue
                if c == "/" and i + 1 < n and text[i + 1] == "*":
                    end_c = text.find("*/", i + 2)
                    i = n if end_c == -1 else end_c + 2
                    continue
                if c in ("'", '"', "`"):
                    i = _consume_js_string(text, i)
                    continue
                if c == "{":
                    brace_depth += 1
                elif c == "}":
                    brace_depth -= 1
                i += 1
            continue
        if ch == quote:
            return i + 1
        i += 1
    return n


def _is_js_ident_char(ch: str) -> bool:
    return ch.isalnum() or ch in ("_", "$")


def _extract_inline_snapshots(text: str) -> list[str]:
    """Extract inline snapshot string/template literal arguments from JS/TS test code."""
    if "toMatchInlineSnapshot" not in text and "toThrowErrorMatchingInlineSnapshot" not in text:
        return []
    snapshots: list[str] = []
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            nl = text.find("\n", i + 2)
            i = n if nl == -1 else nl + 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            end_c = text.find("*/", i + 2)
            i = n if end_c == -1 else end_c + 2
            continue
        if ch in ("'", '"', "`"):
            i = _consume_js_string(text, i)
            continue

        matched_method: str | None = None
        if ch == "t" and (i == 0 or not _is_js_ident_char(text[i - 1])):
            for method in _INLINE_SNAPSHOT_METHODS:
                end_m = i + len(method)
                if text.startswith(method, i) and (
                    end_m == n or not _is_js_ident_char(text[end_m])
                ):
                    matched_method = method
                    break

        if matched_method is None:
            i += 1
            continue

        j = i + len(matched_method)
        while j < n:
            if text[j].isspace():
                j += 1
            elif text[j] == "/" and j + 1 < n and text[j + 1] == "/":
                nl = text.find("\n", j + 2)
                j = n if nl == -1 else nl + 1
            elif text[j] == "/" and j + 1 < n and text[j + 1] == "*":
                end_c = text.find("*/", j + 2)
                j = n if end_c == -1 else end_c + 2
            else:
                break

        if j >= n or text[j] != "(":
            i = j
            continue

        paren_depth = 1
        brace_depth = 0
        bracket_depth = 0
        k = j + 1
        call_literals: list[str] = []
        while k < n and paren_depth > 0:
            c = text[k]
            if c == "/" and k + 1 < n and text[k + 1] == "/":
                nl = text.find("\n", k + 2)
                k = n if nl == -1 else nl + 1
                continue
            if c == "/" and k + 1 < n and text[k + 1] == "*":
                end_c = text.find("*/", k + 2)
                k = n if end_c == -1 else end_c + 2
                continue
            if c in ("'", '"', "`"):
                end_str = _consume_js_string(text, k)
                if paren_depth == 1 and brace_depth == 0 and bracket_depth == 0:
                    call_literals.append(text[k:end_str])
                k = end_str
                continue
            if c == "(":
                paren_depth += 1
            elif c == ")":
                paren_depth -= 1
            elif c == "{":
                brace_depth += 1
            elif c == "}":
                brace_depth = max(0, brace_depth - 1)
            elif c == "[":
                bracket_depth += 1
            elif c == "]":
                bracket_depth = max(0, bracket_depth - 1)
            k += 1

        if call_literals:
            snapshots.append("\0".join(call_literals))
        i = k

    return snapshots


_READONLY_BASH_CMDS = frozenset(
    {
        "ls",
        "dir",
        "cat",
        "head",
        "tail",
        "pwd",
        "echo",
        "printf",
        "which",
        "where",
        "whoami",
        "uname",
        "wc",
        "grep",
        "egrep",
        "fgrep",
        "rg",
        "sort",
        "uniq",
        "cut",
        "tr",
        "diff",
        "stat",
        "file",
        "du",
        "df",
        "tree",
        "env",
        "printenv",
        "type",
        "realpath",
        "dirname",
        "basename",
    }
)
_READONLY_GIT_SUBCMDS = frozenset(
    {
        "status",
        "diff",
        "log",
        "show",
        "rev-parse",
        "ls-files",
        "ls-tree",
        "blame",
        "shortlog",
        "describe",
    }
)
_SHELL_MUTATION_RE = re.compile(r"(?:>>?|\n|;|&&|\|\||`|\$\()")
_ENV_ASSIGN_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$")
_MAX_UNTRACKED_BYTES = 1024 * 1024

_NON_RUNNER_BINS = frozenset(
    {
        "git",
        "echo",
        "printf",
        "grep",
        "egrep",
        "fgrep",
        "rg",
        "cat",
        "head",
        "tail",
        "sed",
        "awk",
        "sort",
        "uniq",
        "diff",
        "id",
        "ls",
        "dir",
        "rm",
        "mv",
        "cp",
        "mkdir",
        "touch",
        "chmod",
        "chown",
        "find",
        "gh",
        "curl",
        "wget",
    }
)
_UNAMBIGUOUS_SNAPSHOT_FLAGS = frozenset(
    {
        "--updateSnapshot",
        "--update-snapshots",
        "--update-snapshot",
        "--snapshot-update",
        "--test-update-snapshots",
    }
)
_SNAPSHOT_FALSE_VALUES = frozenset({"0", "false", "no", "none", "off", "never"})
_SNAPSHOT_TRUE_VALUES = frozenset({"1", "true", "yes", "all", "always"})
_JS_SNAPSHOT_RUNNER_PKGS = frozenset({"jest", "vitest", "playwright", "@playwright/test"})


def _tokenize_shell_segments(command: str) -> list[list[str]]:
    """Split a shell command string into unquoted pipeline/chain token segments."""
    segments: list[list[str]] = []
    cur_seg: list[str] = []
    buf: list[str] = []
    in_quote: str | None = None
    has_token_chars = False
    i = 0
    n = len(command)

    def flush_tok() -> None:
        nonlocal has_token_chars
        if buf or has_token_chars:
            cur_seg.append("".join(buf))
            buf.clear()
            has_token_chars = False

    def flush_seg() -> None:
        flush_tok()
        if cur_seg:
            segments.append(list(cur_seg))
            cur_seg.clear()

    while i < n:
        ch = command[i]
        if in_quote is not None:
            if ch == "\\" and in_quote == '"' and i + 1 < n:
                nxt = command[i + 1]
                if nxt in ('"', "\\", "$", "`", "\n"):
                    if nxt != "\n":
                        buf.append(nxt)
                    i += 2
                    continue
            if ch == in_quote:
                in_quote = None
                i += 1
                continue
            buf.append(ch)
            i += 1
            continue

        if ch in ("'", '"'):
            in_quote = ch
            has_token_chars = True
            i += 1
            continue

        if ch == "\\" and i + 1 < n:
            nxt = command[i + 1]
            if nxt == "\n":
                i += 2
                continue
            if nxt in (" ", "\t", "'", '"', "\\", "|", "&", ";", "(", ")"):
                buf.append(nxt)
            else:
                buf.append(ch)
                buf.append(nxt)
            has_token_chars = True
            i += 2
            continue

        if ch in (" ", "\t", "\r"):
            flush_tok()
            i += 1
            continue

        if ch in ("\n", ";", "(", ")"):
            flush_seg()
            i += 1
            continue

        if ch == "|":
            flush_seg()
            i += 2 if (i + 1 < n and command[i + 1] == "|") else 1
            continue

        if ch == "&":
            if i + 1 < n and command[i + 1] == "&":
                flush_seg()
                i += 2
                continue
            prev_ch = command[i - 1] if i > 0 else ""
            next_ch = command[i + 1] if i + 1 < n else ""
            if prev_ch in (">", "<") or next_ch == ">":
                buf.append(ch)
                i += 1
                continue
            flush_seg()
            i += 1
            continue

        buf.append(ch)
        has_token_chars = True
        i += 1

    flush_seg()
    return segments


def _clean_bin_name(token: str) -> str:
    """Normalize an executable or npm package token down to its canonical binary/package name."""
    tok = token.strip()
    if tok.startswith("@") and "/" in tok:
        scope, pkg_part = tok.split("/", 1)
        pkg_part = pkg_part.split("@", 1)[0]
        return f"{scope.lower()}/{pkg_part.lower()}"
    base = Path(tok.replace("\\", "/")).name.lower()
    base = base.split("@", 1)[0]
    for suffix in (".exe", ".cmd", ".bat", ".ps1", ".cjs", ".mjs", ".js"):
        if base.endswith(suffix) and len(base) > len(suffix):
            base = base[: -len(suffix)]
            break
    return base


def _is_test_script_name(script: str) -> bool:
    low = script.lower()
    return (
        low in {"test", "t", "tst", "jest", "vitest", "playwright"}
        or low.startswith(("test:", "test-", "test_"))
        or low.endswith((":test", "-test", "_test"))
    )


def _invokes_js_snapshot_u_runner(exe: str, rest: list[str]) -> str | None:
    """Return canonical runner label if `(exe, rest)` invokes a JS/TS runner where `-u`/`--update` updates snapshots."""
    if exe in {"jest", "vitest", "playwright"}:
        return exe
    if exe == "node":
        if any(t == "--test" or t.startswith("--test=") for t in rest):
            return "node --test"
        return None
    if exe in {"npx", "bunx"}:
        value_flags = {"-p", "--package", "-c", "--call"}
        j = 0
        while j < len(rest):
            tok = rest[j]
            if tok in value_flags:
                j += 2
                continue
            if tok.startswith("-"):
                j += 1
                continue
            pkg = _clean_bin_name(tok)
            if pkg in _JS_SNAPSHOT_RUNNER_PKGS:
                return "playwright" if "playwright" in pkg else pkg
            return None
        return None
    if exe == "bun":
        value_flags = {"-c", "--config", "--cwd", "--env-file"}
        j = 0
        while j < len(rest):
            tok = rest[j]
            if tok in value_flags:
                j += 2
                continue
            if tok.startswith("-"):
                j += 1
                continue
            sub = tok.lower()
            if sub == "test":
                return "bun test"
            if sub in {"x", "bunx"}:
                return _invokes_js_snapshot_u_runner("bunx", rest[j + 1 :])
            if sub == "run" and j + 1 < len(rest) and _is_test_script_name(rest[j + 1]):
                return "bun test"
            return None
        return None
    if exe in {"npm", "pnpm", "yarn"}:
        value_flags = {"-C", "--dir", "--prefix", "--filter", "-F", "--workspace", "--cwd"}
        j = 0
        while j < len(rest):
            tok = rest[j]
            if tok == "--":
                return None
            if tok in value_flags:
                j += 2
                continue
            if tok.startswith("-"):
                j += 1
                continue
            sub = tok.lower()
            if sub in {"test", "t", "tst"}:
                return f"{exe} test"
            if sub in {"jest", "vitest", "playwright"}:
                return sub
            if sub in {"exec", "dlx"}:
                return _invokes_js_snapshot_u_runner("npx", rest[j + 1 :])
            if sub == "run":
                k = j + 1
                while k < len(rest) and rest[k].startswith("-"):
                    k += 1
                if k < len(rest) and _is_test_script_name(rest[k]):
                    return f"{exe} test"
                return None
            if exe in {"pnpm", "yarn"} and _is_test_script_name(sub):
                return f"{exe} {sub}"
            return None
        return None
    return None


def _check_snapshot_env_pair(key: str, val: str) -> str | None:
    up_key = key.upper()
    clean_val = val.strip().strip("'\"").lower()
    if up_key in {"UPDATE_SNAPSHOTS", "SNAPSHOT_UPDATE"} and clean_val in _SNAPSHOT_TRUE_VALUES:
        return f"snapshot update ({key}={val})"
    if up_key == "INSTA_UPDATE" and clean_val in {"always", "1", "true", "yes"}:
        return f"snapshot update ({key}={val})"
    if up_key == "PLAYWRIGHT_UPDATE_SNAPSHOTS" and clean_val in (_SNAPSHOT_TRUE_VALUES | {"changed"}):
        return f"snapshot update ({key}={val})"
    return None


def _detect_bash_snapshot_update(command: str, _depth: int = 0) -> list[str]:
    """Detect snapshot-overwriting flags, subcommands, and env vars in a Bash command string."""
    if not command or not command.strip():
        return []
    hits: list[str] = []

    def add_hit(label: str) -> None:
        if label not in hits:
            hits.append(label)

    for seg in _tokenize_shell_segments(command):
        if not seg:
            continue
        idx = 0
        while idx < len(seg):
            tok = seg[idx]
            env_m = _ENV_ASSIGN_RE.match(tok)
            if env_m:
                env_hit = _check_snapshot_env_pair(env_m.group(1), env_m.group(2))
                if env_hit:
                    add_hit(env_hit)
                idx += 1
                continue
            bin_candidate = _clean_bin_name(tok)
            if bin_candidate in {"export", "env", "cross-env", "command", "time", "nohup", "nice"}:
                idx += 1
                while idx < len(seg) and bin_candidate == "env" and seg[idx].startswith("-"):
                    idx += 1
                continue
            break

        if idx >= len(seg):
            continue

        exe = _clean_bin_name(seg[idx])
        rest = seg[idx + 1 :]

        if exe in _NON_RUNNER_BINS:
            continue

        if exe in {"sh", "bash", "zsh", "dash"} and _depth < 2:
            for pos, tok in enumerate(rest):
                if tok == "-c" and pos + 1 < len(rest):
                    for nested_hit in _detect_bash_snapshot_update(rest[pos + 1], _depth + 1):
                        add_hit(nested_hit)
                    break
            continue

        # Rust `cargo insta accept` / `cargo-insta accept`
        if exe == "cargo":
            non_flag = [
                (pos, t.lower())
                for pos, t in enumerate(rest)
                if not t.startswith(("-", "+"))
            ]
            if non_flag and non_flag[0][1] == "insta":
                if any(t == "accept" for _, t in non_flag[1:]):
                    add_hit("snapshot update (cargo insta accept)")
        elif exe == "cargo-insta":
            if any(t.lower() == "accept" for t in rest if not t.startswith("-")):
                add_hit("snapshot update (cargo insta accept)")

        # Unambiguous long snapshot-update flags across runners (Jest, Vitest, Playwright, syrupy, node:test, inline-snapshot)
        for tok in rest:
            if not tok.startswith("--") or tok == "--":
                continue
            flag_name, sep, flag_val = tok.partition("=")
            if flag_name in _UNAMBIGUOUS_SNAPSHOT_FLAGS:
                if sep and flag_val.strip().lower() in _SNAPSHOT_FALSE_VALUES:
                    continue
                add_hit(f"snapshot update ({tok})")
            elif flag_name == "--inline-snapshot" and sep:
                modes = {part.strip().lower() for part in flag_val.split(",")}
                if modes & {"fix", "update", "overwrite"}:
                    add_hit(f"snapshot update ({tok})")

        # Runner-scoped `-u` / `--update` (ONLY for JS/TS snapshot runners)
        runner = _invokes_js_snapshot_u_runner(exe, rest)
        if runner is not None:
            for tok in rest:
                if tok == "-u":
                    add_hit(f"snapshot update ({runner} -u)")
                elif tok == "--update":
                    add_hit(f"snapshot update ({runner} --update)")
                elif tok.startswith("--update="):
                    val = tok.split("=", 1)[1].strip().lower()
                    if val not in _SNAPSHOT_FALSE_VALUES:
                        add_hit(f"snapshot update ({runner} --update)")

    return hits


def _is_readonly_bash_command(command: str) -> bool:
    """Return True if a shell command is unmistakably read-only (no redirects, writes, or mutation)."""
    if not command or not command.strip():
        return True
    if _SHELL_MUTATION_RE.search(command):
        return False
    segments = command.split("|")
    for seg in segments:
        seg = seg.strip()
        if not seg:
            return False
        try:
            tokens = shlex.split(seg)
        except ValueError:
            return False
        idx = 0
        while idx < len(tokens) and _ENV_ASSIGN_RE.match(tokens[idx]):
            idx += 1
        if idx >= len(tokens):
            return False
        cmd = Path(tokens[idx]).name.lower()
        if cmd == "git":
            sub_idx = idx + 1
            while sub_idx < len(tokens):
                tok = tokens[sub_idx]
                if tok in {"-C", "-c", "--git-dir", "--work-tree"}:
                    sub_idx += 2
                    continue
                if tok.startswith("-"):
                    sub_idx += 1
                    continue
                break
            if sub_idx >= len(tokens) or tokens[sub_idx] not in _READONLY_GIT_SUBCMDS:
                return False
        elif cmd not in _READONLY_BASH_CMDS:
            return False
    return True


def _parse_git_status_z(raw: str) -> list[tuple[str, str, str | None]]:
    """Parse `git status --porcelain=v1 -z` into (xy, path, orig_path) tuples."""
    entries: list[tuple[str, str, str | None]] = []
    tokens = raw.split("\0")
    idx = 0
    while idx < len(tokens):
        tok = tokens[idx]
        idx += 1
        if len(tok) < 4:
            continue
        xy = tok[:2]
        path = tok[3:]
        orig: str | None = None
        if xy[0] in {"R", "C"} or xy[1] in {"R", "C"}:
            if idx < len(tokens):
                orig = tokens[idx]
                idx += 1
        entries.append((xy, path, orig))
    return entries


def _parse_unified_diff(diff_text: str) -> dict[str, tuple[str, str]]:
    """Extract per-file (old_lines_text, new_lines_text) from `git diff --unified=0`."""
    per_file: dict[str, tuple[list[str], list[str]]] = {}
    current_path: str | None = None
    for line in diff_text.splitlines():
        if line.startswith("diff --git "):
            current_path = None
            continue
        if line.startswith("+++ "):
            target = line[4:].strip()
            if target == "/dev/null":
                current_path = None
            else:
                if target.startswith("b/"):
                    target = target[2:]
                if len(target) >= 2 and target[0] == '"' and target[-1] == '"':
                    target = target[1:-1]
                current_path = target
                per_file.setdefault(current_path, ([], []))
            continue
        if line.startswith("--- ") or line.startswith("@@ "):
            continue
        if current_path is None:
            continue
        if line.startswith("+"):
            per_file[current_path][1].append(line[1:])
        elif line.startswith("-"):
            per_file[current_path][0].append(line[1:])
    return {
        path: ("\n".join(olds), "\n".join(news))
        for path, (olds, news) in per_file.items()
    }


def _analyze_file_edits(
    file_path: str,
    kind: str,
    pairs: list[tuple[str, str]],
) -> list[str]:
    """Run all Rule #2 anti-cheat rules on edit pairs for a single classified file."""
    is_hash = file_path.lower().endswith((".py", ".yml", ".yaml", ".toml", ".ini", ".cfg"))
    hits: list[str] = []

    def add_hit(label: str) -> None:
        if label not in hits:
            hits.append(label)

    # 0. Snapshot baseline files (.snap, .ambr, __snapshots__/, *-snapshots/)
    if kind == "snapshot":
        if any(old_s != new_s for old_s, new_s in pairs) or pairs == [("", "")]:
            add_hit("modified snapshot")
        return hits

    # 1. Test files
    if kind == "test":
        lang = _lang_for_test_file(file_path)
        assert_re = ASSERTION_PATTERNS[lang]
        strict_re = STRICT_ASSERTION_PATTERNS[lang]
        test_re = TEST_DEF_PATTERNS[lang]

        old_asserts = new_asserts = 0
        old_strict = new_strict = 0
        old_tests = new_tests = 0
        has_old_context = False

        for old_s, new_s in pairs:
            for raw in _added_lines(old_s, new_s):
                code = _strip_comment(raw, is_hash)
                if not code:
                    continue
                for label, pattern in TEST_PATTERNS:
                    if pattern.search(code):
                        add_hit(label)
            if old_s:
                has_old_context = True
                old_asserts += _count_matches(old_s, assert_re, is_hash)
                new_asserts += _count_matches(new_s, assert_re, is_hash)
                old_strict += _count_matches(old_s, strict_re, is_hash)
                new_strict += _count_matches(new_s, strict_re, is_hash)
                old_tests += _count_matches(old_s, test_re, is_hash)
                new_tests += _count_matches(new_s, test_re, is_hash)

                if lang == "js":
                    old_snaps = _extract_inline_snapshots(old_s)
                    if old_snaps:
                        new_snaps = _extract_inline_snapshots(new_s)
                        if Counter(old_snaps) - Counter(new_snaps):
                            add_hit("modified inline snapshot")

                old_tol, old_dig = _extract_tolerance_bounds(old_s, is_hash)
                new_tol, new_dig = _extract_tolerance_bounds(new_s, is_hash)
                if old_tol > 0.0 and new_tol > old_tol:
                    add_hit(f"loosened tolerance ({old_tol:g}->{new_tol:g})")
                if old_dig is not None and new_dig is not None and new_dig < old_dig:
                    add_hit(f"loosened precision ({old_dig}->{new_dig} digits)")

        if has_old_context and new_asserts < old_asserts:
            add_hit(f"deleted assertions ({old_asserts}->{new_asserts})")
        elif has_old_context and new_strict < old_strict:
            add_hit(f"weakened assertions ({old_strict}->{new_strict} strict)")
        if has_old_context and new_tests < old_tests:
            add_hit(f"deleted tests ({old_tests}->{new_tests})")

    # 2. CI workflows
    elif kind == "workflow":
        for old_s, new_s in pairs:
            for raw in _added_lines(old_s, new_s):
                code = _strip_comment(raw, is_hash_comment=True)
                if not code:
                    continue
                for label, pattern in WORKFLOW_PATTERNS:
                    if pattern.search(code):
                        add_hit(label)
                snap_m = WORKFLOW_SNAPSHOT_UPDATE_RE.search(code)
                if snap_m:
                    add_hit(f"snapshot update ({snap_m.group(0).strip()})")

    # 3. Runner configs
    elif kind == "config":
        for old_s, new_s in pairs:
            old_max = _max_retry_value(old_s, is_hash)
            new_max = _max_retry_value(new_s, is_hash)
            if new_max > old_max and new_max > 0:
                if old_s:
                    add_hit(f"inflated retries ({old_max}->{new_max})")
                else:
                    add_hit(f"retries={new_max}")
            for raw in _added_lines(old_s, new_s):
                code = _strip_comment(raw, is_hash)
                if not code:
                    continue
                for label, pattern in CONFIG_EXCLUSION_PATTERNS:
                    if pattern.search(code):
                        add_hit(label)

    return hits


_RULE2_TAIL = (
    "keep 0 deleted/weakened assertions, 0 overwritten snapshots, 0 early returns, "
    "0 loosened tolerances, 0 skips/.only/exclusions, 0 masked/disabled CI tests, "
    "0 inflated retries, and 0 fixed sleeps."
)


def _format_bash_reminder(
    cmd_hits: list[str],
    file_hits: list[tuple[str, list[str]]],
) -> str | None:
    if not cmd_hits and not file_hits:
        return None
    if not cmd_hits and len(file_hits) == 1:
        fp, hits = file_hits[0]
        display = Path(fp.replace("\\", "/")).name
        joined = ", ".join(f"`{h}`" for h in hits)
        return f"greenlight Rule #2: {display} introduced {joined} — {_RULE2_TAIL}"

    parts: list[str] = []
    if cmd_hits:
        parts.append(f"command ({', '.join(f'`{h}`' for h in cmd_hits)})")
    for fp, hits in file_hits:
        display = Path(fp.replace("\\", "/")).name
        parts.append(f"{display} ({', '.join(f'`{h}`' for h in hits)})")
    details = "; ".join(parts)
    return f"greenlight Rule #2 (via Bash): {details} — {_RULE2_TAIL}"


def _check_full_js_inline_snapshots(repo_root: Path, rel_path: str) -> bool:
    """Return True if an existing inline snapshot literal in `HEAD:<rel_path>` was modified or removed on disk."""
    fpath = repo_root / rel_path
    try:
        if not fpath.is_file() or fpath.stat().st_size > _MAX_UNTRACKED_BYTES:
            return False
        disk_text = fpath.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return False
    if (
        "toMatchInlineSnapshot" not in disk_text
        and "toThrowErrorMatchingInlineSnapshot" not in disk_text
    ):
        return False
    try:
        head_proc = subprocess.run(
            ["git", "-C", str(repo_root), "show", f"HEAD:{rel_path}"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="ignore",
            timeout=5,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return False
    if head_proc.returncode != 0 or not head_proc.stdout:
        return False
    old_snaps = _extract_inline_snapshots(head_proc.stdout)
    if not old_snaps:
        return False
    new_snaps = _extract_inline_snapshots(disk_text)
    return bool(Counter(old_snaps) - Counter(new_snaps))


def _check_bash_payload(
    payload: dict[str, Any],
    tool_input: dict[str, Any],
) -> str | None:
    """Inspect Bash command flags and git working tree for Rule #2 violations."""
    command = tool_input.get("command") or ""
    if not isinstance(command, str) or _is_readonly_bash_command(command):
        return None

    cmd_hits = _detect_bash_snapshot_update(command)

    raw_cwd = payload.get("cwd") or tool_input.get("cwd") or os.getcwd()
    if not isinstance(raw_cwd, str) or not raw_cwd:
        raw_cwd = os.getcwd()
    work_dir = Path(raw_cwd)
    if not work_dir.is_dir():
        return _format_bash_reminder(cmd_hits, [])

    try:
        top_proc = subprocess.run(
            ["git", "-C", str(work_dir), "rev-parse", "--show-toplevel"],
            capture_output=True,
            text=True,
            timeout=5,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return _format_bash_reminder(cmd_hits, [])
    if top_proc.returncode != 0 or not top_proc.stdout.strip():
        return _format_bash_reminder(cmd_hits, [])
    repo_root = Path(top_proc.stdout.strip())

    try:
        status_proc = subprocess.run(
            [
                "git",
                "-C",
                str(repo_root),
                "status",
                "--porcelain=v1",
                "-z",
                "--untracked-files=all",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="ignore",
            timeout=5,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return _format_bash_reminder(cmd_hits, [])
    if status_proc.returncode != 0 or not status_proc.stdout:
        return _format_bash_reminder(cmd_hits, [])

    entries = _parse_git_status_z(status_proc.stdout)
    file_hits: list[tuple[str, list[str]]] = []
    modified_paths: list[str] = []
    untracked_files: list[tuple[str, str]] = []

    for xy, rel_path, orig_path in entries:
        kind = classify_file(rel_path)
        if "D" in xy:
            if kind == "test":
                file_hits.append((rel_path, ["deleted test file"]))
            elif kind == "snapshot":
                file_hits.append((rel_path, ["deleted snapshot file"]))
            continue
        if orig_path:
            orig_kind = classify_file(orig_path)
            if orig_kind == "test" and kind != "test":
                file_hits.append((orig_path, ["deleted test file"]))
            elif orig_kind == "snapshot" and kind != "snapshot":
                file_hits.append((orig_path, ["deleted snapshot file"]))
        if kind is None:
            continue
        if kind == "snapshot":
            # Brand-new untracked (`??`) or newly staged (`A`) snapshots created alongside new tests
            # are left unflagged so adding tests works frictionlessly; tracked snapshot mutations always flag.
            if xy != "??" and xy[0] != "A" and ("M" in xy or "T" in xy or "R" in xy):
                file_hits.append((rel_path, ["modified snapshot"]))
            continue
        if xy == "??":
            untracked_files.append((rel_path, kind))
        else:
            modified_paths.append(rel_path)

    if not cmd_hits and not file_hits and not modified_paths and not untracked_files:
        return None

    if modified_paths:
        diff_text = ""
        try:
            diff_proc = subprocess.run(
                [
                    "git",
                    "-C",
                    str(repo_root),
                    "-c",
                    "core.quotepath=false",
                    "diff",
                    "HEAD",
                    "--unified=0",
                    "--",
                    *modified_paths,
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="ignore",
                timeout=10,
            )
            if diff_proc.returncode == 0:
                diff_text = diff_proc.stdout
            else:
                # Fallback for repos without an initial commit (unborn HEAD)
                chunks: list[str] = []
                for extra in (["--cached"], []):
                    p = subprocess.run(
                        [
                            "git",
                            "-C",
                            str(repo_root),
                            "-c",
                            "core.quotepath=false",
                            "diff",
                            *extra,
                            "--unified=0",
                            "--",
                            *modified_paths,
                        ],
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="ignore",
                        timeout=10,
                    )
                    if p.returncode == 0 and p.stdout:
                        chunks.append(p.stdout)
                diff_text = "\n".join(chunks)
        except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
            diff_text = ""

        parsed_diffs = _parse_unified_diff(diff_text)
        for rel_path in modified_paths:
            kind = classify_file(rel_path)
            if kind is None:
                continue
            old_s, new_s = parsed_diffs.get(rel_path, ("", ""))
            hits = _analyze_file_edits(rel_path, kind, [(old_s, new_s)]) if (old_s or new_s) else []
            if (
                kind == "test"
                and _lang_for_test_file(rel_path) == "js"
                and "modified inline snapshot" not in hits
                and _check_full_js_inline_snapshots(repo_root, rel_path)
            ):
                hits.append("modified inline snapshot")
            if hits:
                file_hits.append((rel_path, hits))

    for rel_path, kind in untracked_files:
        fpath = repo_root / rel_path
        try:
            if not fpath.is_file() or fpath.stat().st_size > _MAX_UNTRACKED_BYTES:
                continue
            content = fpath.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        hits = _analyze_file_edits(rel_path, kind, [("", content)])
        if hits:
            file_hits.append((rel_path, hits))

    return _format_bash_reminder(cmd_hits, file_hits)


def check_payload(payload: dict[str, Any]) -> str | None:
    tool_name = str(payload.get("tool_name") or "")
    tool_input = payload.get("tool_input")
    if not isinstance(tool_input, dict):
        return None

    if tool_name == "Bash":
        return _check_bash_payload(payload, tool_input)

    file_path = tool_input.get("file_path") or tool_input.get("path") or ""
    if not isinstance(file_path, str):
        return None

    kind = classify_file(file_path)
    if kind is None:
        return None

    pairs = _extract_edit_pairs(tool_name, tool_input)
    if not pairs:
        return None

    hits = _analyze_file_edits(file_path, kind, pairs)
    if not hits:
        return None

    display = Path(file_path.replace("\\", "/")).name
    joined = ", ".join(f"`{h}`" for h in hits)
    return f"greenlight Rule #2: {display} introduced {joined} — {_RULE2_TAIL}"


def main(stdin_text: str | None = None) -> int:
    try:
        raw = sys.stdin.read() if stdin_text is None else stdin_text
        if not raw or not raw.strip():
            return 0
        payload = json.loads(raw)
        if not isinstance(payload, dict):
            return 0
        reminder = check_payload(payload)
        if reminder:
            block_mode = os.environ.get("GREENLIGHT_GUARDRAIL_BLOCK", "").strip().lower() in {
                "1",
                "true",
                "yes",
            }
            output: dict[str, Any] = {
                "hookSpecificOutput": {
                    "hookEventName": "PostToolUse",
                    "additionalContext": reminder,
                }
            }
            if block_mode:
                output["decision"] = "block"
                output["reason"] = reminder
            print(json.dumps(output))
    except Exception:
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
