#!/usr/bin/env python3
"""Zero-dependency CI bottleneck auditor for Greenlight (GitHub Actions, GitLab CI, Dockerfiles).

Scans:
  - `.github/workflows/*.yml` / `*.yaml` (with local reusable workflow & composite action resolution,
    graph-semantic `needs:` output/artifact checking, and `merge_group` concurrency-group evaluation)
  - `.gitlab-ci.yml` / `.gitlab-ci.yaml` (with recursive local `include:` and `extends:` template resolution)
  - `Dockerfile*` (layer ordering, BuildKit cache mounts, `.dockerignore`)

Uses Python stdlib only with line-aware parsing and zero external dependencies.

Usage:
    python scripts/audit_ci.py [path] [--json] [--strict]
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import re
import sys
import time
from dataclasses import asdict, dataclass, field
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
        ".turbo",
        "vendor",
    }
)


@dataclass
class StepInfo:
    line: int
    name: str = ""
    uses: str = ""
    uses_raw_line: str = ""
    run: str = ""
    run_line: int = 0
    if_cond: str = ""
    continue_on_error: bool = False
    continue_on_error_line: int = 0
    with_map: dict[str, str] = field(default_factory=dict)
    env_map: dict[str, tuple[str, int]] = field(default_factory=dict)
    raw_lines: list[tuple[int, str]] = field(default_factory=list)


@dataclass
class JobInfo:
    job_id: str
    line: int
    name: str = ""
    runs_on: str = ""
    uses: str = ""
    uses_line: int = 0
    if_cond: str = ""
    has_outputs: bool = False
    timeout_minutes: str = ""
    timeout_line: int = 0
    continue_on_error: bool = False
    continue_on_error_line: int = 0
    needs: list[str] = field(default_factory=list)
    needs_line: int = 0
    strategy_line: int = 0
    has_matrix: bool = False
    has_shard_matrix: bool = False
    has_fail_fast_false: bool = False
    services: dict[str, tuple[int, str]] = field(default_factory=dict)
    env_map: dict[str, tuple[str, int]] = field(default_factory=dict)
    steps: list[StepInfo] = field(default_factory=list)
    raw_lines: list[tuple[int, str]] = field(default_factory=list)


@dataclass
class WorkflowInfo:
    path: str
    name: str = ""
    has_pr_or_push: bool = False
    has_pull_request: bool = False
    has_pull_request_target: bool = False
    has_push: bool = False
    has_push_tags_only: bool = False
    has_schedule: bool = False
    has_workflow_dispatch: bool = False
    has_merge_group: bool = False
    has_workflow_call: bool = False
    has_release_trigger: bool = False
    has_top_paths_filter: bool = False
    concurrency_line: int = 0
    concurrency_group_raw: str = ""
    has_cancel_in_progress: bool = False
    cancel_in_progress_raw: str = ""
    env_map: dict[str, tuple[str, int]] = field(default_factory=dict)
    jobs: dict[str, JobInfo] = field(default_factory=dict)
    raw_text: str = ""


@dataclass
class Finding:
    rule: str
    severity: str
    file: str
    line: int
    job: str
    message: str
    fix: str


def _strip_comment(line: str) -> str:
    in_single = False
    in_double = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx]
    return line


def _unquote(val: str) -> str:
    val = val.strip()
    if len(val) >= 2 and val[0] == val[-1] and val[0] in {"'", '"'}:
        return val[1:-1]
    return val


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _split_kv(text: str) -> tuple[str, str] | None:
    stripped = text.strip()
    if not stripped or stripped.startswith("-"):
        return None
    m = re.match(r"^(['\"]?)([A-Za-z0-9_./:-]+)\1\s*:(?:\s*(.*))?$", stripped)
    if not m:
        return None
    return m.group(2), (m.group(3) or "").strip()


def _parse_inline_list(val: str) -> list[str]:
    v = val.strip()
    if v.startswith("[") and v.endswith("]"):
        inner = v[1:-1].strip()
        if not inner:
            return []
        return [_unquote(part) for part in inner.split(",") if part.strip()]
    if v:
        return [_unquote(v)]
    return []


def _parse_inline_map(val: str) -> dict[str, str]:
    v = val.strip()
    if not (v.startswith("{") and v.endswith("}")):
        return {}
    inner = v[1:-1].strip()
    if not inner:
        return {}
    result: dict[str, str] = {}
    for pair in inner.split(","):
        kv = _split_kv(pair)
        if kv:
            result[kv[0]] = _unquote(kv[1])
    return result


def _active_shell_lines(run_text: str) -> str:
    return "\n".join(
        line
        for line in run_text.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    )


def _extract_action_major(uses: str, raw_line: str = "") -> int | None:
    """Extract major version integer from `owner/action@v10` or SHA-pinned `# v10.2.0`."""
    m = re.search(r"@v(\d+)(?:\.\d+)*\b", uses)
    if m:
        return int(m.group(1))
    if raw_line:
        cm = re.search(r"#\s*v?(\d+)(?:\.\d+)*\b", raw_line)
        if cm:
            return int(cm.group(1))
    return None


# ---------------------------------------------------------------------------
# GitHub Actions YAML parser & local composite action loader
# ---------------------------------------------------------------------------

def parse_workflow(rel_path: str, text: str) -> WorkflowInfo:
    wf = WorkflowInfo(path=rel_path, raw_text=text)
    lines = text.splitlines()
    n = len(lines)

    top_sections: list[tuple[str, int, int, str]] = []
    for idx, raw in enumerate(lines):
        cleaned = _strip_comment(raw).rstrip()
        if not cleaned.strip():
            continue
        if _indent(cleaned) == 0:
            kv = _split_kv(cleaned)
            if kv:
                key, val = kv
                top_sections.append((key, idx, -1, val))

    for s_idx, (key, start, _, val) in enumerate(top_sections):
        end = top_sections[s_idx + 1][1] if s_idx + 1 < len(top_sections) else n
        top_sections[s_idx] = (key, start, end, val)

    for key, start, end, val in top_sections:
        block = [(i + 1, lines[i]) for i in range(start + 1, end)]
        if key == "name":
            wf.name = _unquote(val)
        elif key in {"on", "true"}:
            _parse_on_block(wf, val, block)
        elif key == "concurrency":
            wf.concurrency_line = start + 1
            inline_conc = _parse_inline_map(val)
            if inline_conc:
                wf.concurrency_group_raw = inline_conc.get("group", "")
                c_inline = inline_conc.get("cancel-in-progress", "").strip()
                if c_inline:
                    wf.cancel_in_progress_raw = c_inline
                    if c_inline.lower() != "false":
                        wf.has_cancel_in_progress = True
            elif val:
                wf.concurrency_group_raw = _unquote(val)
            for _, raw in block:
                cleaned = _strip_comment(raw).strip()
                if cleaned.startswith("group:"):
                    wf.concurrency_group_raw = _unquote(cleaned.split(":", 1)[1].strip())
                elif cleaned.startswith("cancel-in-progress:"):
                    cval = cleaned.split(":", 1)[1].strip()
                    wf.cancel_in_progress_raw = cval
                    if cval and cval.lower() != "false":
                        wf.has_cancel_in_progress = True
        elif key == "env":
            for ek, ev in _parse_inline_map(val).items():
                wf.env_map[ek] = (ev, start + 1)
            for lineno, raw in block:
                kv = _split_kv(_strip_comment(raw))
                if kv:
                    wf.env_map[kv[0]] = (_unquote(kv[1]), lineno)
        elif key == "jobs":
            _parse_jobs_block(wf, block)

    return wf


def _parse_on_block(
    wf: WorkflowInfo, inline_val: str, block: list[tuple[int, str]]
) -> None:
    def _record_event(ev: str) -> None:
        if ev == "push":
            wf.has_push = True
            wf.has_pr_or_push = True
        elif ev == "pull_request":
            wf.has_pull_request = True
            wf.has_pr_or_push = True
        elif ev == "pull_request_target":
            wf.has_pull_request_target = True
            wf.has_pr_or_push = True
        elif ev == "merge_group":
            wf.has_merge_group = True
        elif ev == "workflow_call":
            wf.has_workflow_call = True
        elif ev == "workflow_dispatch":
            wf.has_workflow_dispatch = True
        elif ev == "schedule":
            wf.has_schedule = True
        elif ev == "release":
            wf.has_release_trigger = True

    if inline_val:
        for ev in _parse_inline_list(inline_val):
            _record_event(ev)
        return

    in_pr = False
    pr_indent = -1
    in_push = False
    push_indent = -1
    push_has_tags = False
    push_has_branches = False

    for _, raw in block:
        cleaned = _strip_comment(raw).rstrip()
        if not cleaned.strip():
            continue
        ind = _indent(cleaned)
        stripped = cleaned.strip()
        if stripped.startswith("- ") and not in_pr and not in_push:
            _record_event(_unquote(stripped[2:].strip()))
            continue

        kv = _split_kv(cleaned)
        if not kv:
            continue
        k, _ = kv
        if in_pr and ind <= pr_indent:
            in_pr = False
        if in_push and ind <= push_indent:
            in_push = False

        if k == "push":
            _record_event("push")
            in_push = True
            push_indent = ind
        elif k in {"pull_request", "pull_request_target"}:
            _record_event(k)
            in_pr = True
            pr_indent = ind
        elif k in {"merge_group", "workflow_call", "workflow_dispatch", "schedule", "release"}:
            _record_event(k)
        elif in_pr and k in {"paths", "paths-ignore"}:
            wf.has_top_paths_filter = True
        elif in_push and k in {"tags", "tags-ignore"}:
            push_has_tags = True
        elif in_push and k in {"branches", "branches-ignore"}:
            push_has_branches = True

    if wf.has_push and push_has_tags and not push_has_branches and not wf.has_pull_request:
        wf.has_push_tags_only = True


def _parse_jobs_block(wf: WorkflowInfo, block: list[tuple[int, str]]) -> None:
    if not block:
        return

    job_indent: int | None = None
    job_starts: list[tuple[str, int, int]] = []
    for idx, (lineno, raw) in enumerate(block):
        cleaned = _strip_comment(raw).rstrip()
        if not cleaned.strip():
            continue
        ind = _indent(cleaned)
        if job_indent is None:
            job_indent = ind
        if ind == job_indent:
            kv = _split_kv(cleaned)
            if kv:
                job_starts.append((kv[0], lineno, idx))

    for j_i, (job_id, lineno, start_idx) in enumerate(job_starts):
        end_idx = (
            job_starts[j_i + 1][2] if j_i + 1 < len(job_starts) else len(block)
        )
        job_lines = block[start_idx + 1 : end_idx]
        job = _parse_single_job(job_id, lineno, job_lines)
        wf.jobs[job_id] = job


def _parse_single_job(
    job_id: str, lineno: int, job_lines: list[tuple[int, str]]
) -> JobInfo:
    job = JobInfo(job_id=job_id, line=lineno, raw_lines=job_lines)
    prop_indent: int | None = None
    sections: list[tuple[str, int, int, str]] = []

    for idx, (ln, raw) in enumerate(job_lines):
        cleaned = _strip_comment(raw).rstrip()
        if not cleaned.strip():
            continue
        ind = _indent(cleaned)
        if prop_indent is None:
            prop_indent = ind
        if ind == prop_indent:
            kv = _split_kv(cleaned)
            if kv:
                sections.append((kv[0], ln, idx, kv[1]))

    for s_i, (key, ln, start_idx, val) in enumerate(sections):
        end_idx = (
            sections[s_i + 1][2] if s_i + 1 < len(sections) else len(job_lines)
        )
        sub = job_lines[start_idx + 1 : end_idx]
        if key == "name":
            job.name = _unquote(val)
        elif key == "runs-on":
            job.runs_on = _unquote(val)
        elif key == "uses":
            job.uses = _unquote(val)
            job.uses_line = ln
        elif key == "if":
            job.if_cond = _unquote(val)
        elif key == "outputs":
            job.has_outputs = True
        elif key == "timeout-minutes":
            job.timeout_minutes = _unquote(val)
            job.timeout_line = ln
        elif key == "continue-on-error":
            if _unquote(val).lower() == "true":
                job.continue_on_error = True
                job.continue_on_error_line = ln
        elif key == "needs":
            job.needs_line = ln
            if val:
                job.needs.extend(_parse_inline_list(val))
            else:
                for _, sraw in sub:
                    sc = _strip_comment(sraw).strip()
                    if sc.startswith("- "):
                        job.needs.append(_unquote(sc[2:].strip()))
        elif key == "strategy":
            job.strategy_line = ln
            inline_strategy = _parse_inline_map(val)
            if inline_strategy.get("matrix"):
                job.has_matrix = True
            if inline_strategy.get("fail-fast", "").lower() == "false":
                job.has_fail_fast_false = True
            for _, sraw in sub:
                sc = _strip_comment(sraw).strip()
                if sc.startswith("matrix:"):
                    job.has_matrix = True
                if re.match(
                    r"^(?:shard\w*|partition\w*|group\w*|chunk\w*|split\w*)\s*:",
                    sc,
                    re.I,
                ):
                    job.has_shard_matrix = True
                if re.match(r"^fail-fast\s*:\s*false\b", sc, re.I):
                    job.has_fail_fast_false = True
        elif key == "env":
            for ek, ev in _parse_inline_map(val).items():
                job.env_map[ek] = (ev, ln)
            for sln, sraw in sub:
                kv = _split_kv(_strip_comment(sraw))
                if kv:
                    job.env_map[kv[0]] = (_unquote(kv[1]), sln)
        elif key == "services":
            _parse_services(job, sub)
        elif key == "steps":
            job.steps = _parse_steps(sub)

    return job


def _parse_services(job: JobInfo, sub: list[tuple[int, str]]) -> None:
    svc_indent: int | None = None
    starts: list[tuple[str, int, int]] = []
    for idx, (ln, raw) in enumerate(sub):
        cleaned = _strip_comment(raw).rstrip()
        if not cleaned.strip():
            continue
        ind = _indent(cleaned)
        if svc_indent is None:
            svc_indent = ind
        if ind == svc_indent:
            kv = _split_kv(cleaned)
            if kv:
                starts.append((kv[0], ln, idx))
    for i, (svc_name, ln, start_idx) in enumerate(starts):
        end_idx = starts[i + 1][2] if i + 1 < len(starts) else len(sub)
        body = "\n".join(r for _, r in sub[start_idx:end_idx])
        job.services[svc_name] = (ln, body)


def _parse_steps(sub: list[tuple[int, str]]) -> list[StepInfo]:
    steps: list[StepInfo] = []
    step_indent: int | None = None
    step_starts: list[tuple[int, int]] = []

    for idx, (ln, raw) in enumerate(sub):
        cleaned = _strip_comment(raw).rstrip()
        if not cleaned.strip():
            continue
        ind = _indent(cleaned)
        stripped = cleaned.lstrip()
        if stripped.startswith("- ") or stripped == "-":
            if step_indent is None:
                step_indent = ind
            if ind == step_indent:
                step_starts.append((ln, idx))

    for i, (ln, start_idx) in enumerate(step_starts):
        end_idx = step_starts[i + 1][1] if i + 1 < len(step_starts) else len(sub)
        chunk = sub[start_idx:end_idx]
        steps.append(_parse_single_step(ln, chunk, step_indent or 0))
    return steps


def _parse_single_step(
    start_line: int, chunk: list[tuple[int, str]], step_indent: int
) -> StepInfo:
    step = StepInfo(line=start_line, raw_lines=chunk)
    normalized: list[tuple[int, str]] = []
    for idx, (ln, raw) in enumerate(chunk):
        if idx == 0:
            prefix = " " * step_indent
            rest = raw[step_indent:]
            if rest.startswith("- "):
                raw = prefix + "  " + rest[2:]
            elif rest == "-":
                raw = ""
        normalized.append((ln, raw))

    key_indent: int | None = None
    idx = 0
    total = len(normalized)
    while idx < total:
        ln, raw = normalized[idx]
        cleaned = _strip_comment(raw).rstrip()
        if not cleaned.strip():
            idx += 1
            continue
        ind = _indent(cleaned)
        if key_indent is None:
            key_indent = ind
        if ind != key_indent:
            idx += 1
            continue

        kv = _split_kv(cleaned)
        if not kv:
            idx += 1
            continue
        k, v = kv

        if k == "name":
            step.name = _unquote(v)
            idx += 1
        elif k == "uses":
            step.uses = _unquote(v)
            step.uses_raw_line = raw
            idx += 1
        elif k == "if":
            step.if_cond = _unquote(v)
            idx += 1
        elif k == "continue-on-error":
            if _unquote(v).lower() == "true":
                step.continue_on_error = True
                step.continue_on_error_line = ln
            idx += 1
        elif k == "run":
            step.run_line = ln
            if v in {"|", "|-", "|+", ">", ">-", ">+"}:
                block_lines: list[str] = []
                idx += 1
                while idx < total:
                    _, brow = normalized[idx]
                    if brow.strip() and _indent(brow) <= key_indent:
                        break
                    block_lines.append(brow)
                    idx += 1
                step.run = "\n".join(block_lines)
            else:
                step.run = _unquote(v)
                idx += 1
        elif k == "with":
            if v.startswith("{"):
                step.with_map.update(_parse_inline_map(v))
                idx += 1
                continue
            idx += 1
            while idx < total:
                _, wraw = normalized[idx]
                wclean = _strip_comment(wraw).rstrip()
                if wclean.strip() and _indent(wclean) <= key_indent:
                    break
                wkv = _split_kv(wclean)
                if wkv:
                    step.with_map[wkv[0]] = _unquote(wkv[1])
                idx += 1
        elif k == "env":
            if v.startswith("{"):
                for ek, ev in _parse_inline_map(v).items():
                    step.env_map[ek] = (ev, ln)
                idx += 1
                continue
            idx += 1
            while idx < total:
                eln, eraw = normalized[idx]
                eclean = _strip_comment(eraw).rstrip()
                if eclean.strip() and _indent(eclean) <= key_indent:
                    break
                ekv = _split_kv(eclean)
                if ekv:
                    step.env_map[ekv[0]] = (_unquote(ekv[1]), eln)
                idx += 1
        else:
            idx += 1

    return step


def _load_composite_actions(root: Path) -> dict[str, list[StepInfo]]:
    """Load local composite actions under `.github/actions/**/action.y*ml`."""
    actions_dir = root / ".github" / "actions"
    if not actions_dir.is_dir():
        return {}
    result: dict[str, list[StepInfo]] = {}
    for p in sorted(actions_dir.rglob("action.y*ml")):
        if not p.is_file():
            continue
        rel_dir = "./" + p.parent.relative_to(root).as_posix()
        text = p.read_text(encoding="utf-8", errors="ignore")
        lines = text.splitlines()
        steps_idx = None
        for idx, raw in enumerate(lines):
            if re.match(r"^\s*steps\s*:\s*$", _strip_comment(raw)):
                steps_idx = idx
                break
        if steps_idx is None:
            continue
        base_ind = _indent(lines[steps_idx])
        sub: list[tuple[int, str]] = []
        for j in range(steps_idx + 1, len(lines)):
            cleaned = _strip_comment(lines[j]).rstrip()
            if cleaned.strip() and _indent(cleaned) <= base_ind:
                break
            sub.append((j + 1, lines[j]))
        result[rel_dir] = _parse_steps(sub)
    return result


# ---------------------------------------------------------------------------
# General structural classifiers (ZERO repo-specific hacks!)
# ---------------------------------------------------------------------------

# Strict word boundaries on EVERY token so `ui` NEVER matches inside `build`!
FRONTEND_BUILD_NAME_RE = re.compile(
    r"\b(?:frontend|web|ui|client|assets|spa|storybook)\b.*\b(?:build|bundle)\b"
    r"|\b(?:build|bundle)\b.*\b(?:frontend|web|ui|client|assets|spa|storybook)\b",
    re.I,
)
FRONTEND_BUILD_CMD_RE = re.compile(
    r"\b(?:npm|pnpm|yarn|bun)\s+(?:run\s+)?build\b|\b(?:vite|webpack|esbuild|parcel)\s+build\b",
    re.I,
)
BACKEND_ONLY_NAME_RE = re.compile(
    r"\b(?:backend|api|server|python|pytest|django|fastapi|go|golang|rust|cargo|db|database|migrations|core[-_ ]?(?:test|unit)|unit[-_ ]?backend)\b",
    re.I,
)
BACKEND_CMD_RE = re.compile(
    r"\b(?:pytest|unittest|go\s+test|cargo\s+(?:test|nextest)|ruff|mypy|golangci-lint|mvn\s+test|gradlew\s+test)\b",
    re.I,
)
JS_TS_TEST_CMD_RE = re.compile(
    r"\b(?:vitest|jest|playwright\s+test|cypress|mocha|ava|bun\s+test|pnpm\s+(?:run\s+)?test|npm\s+(?:run\s+)?test|yarn\s+test)\b",
    re.I,
)
GATE_OR_RELEASE_JOB_RE = re.compile(
    r"(?:^|[-_ ])(?:release|publish|deploy|sign|upload|merge|gate|summary|status|all[-_ ]?green|ci[-_ ]?pass|check|promote|notify|tag|package|dist|announce|backport)(?:$|[-_ ])",
    re.I,
)
NON_CI_WORKFLOW_RE = re.compile(
    r"(?:^|[-_ ])(?:release|publish|deploy|backport|sync|label|labeler|triage|stale|bot|semantic|policy|promote|codeql|dependabot|lock|greet|welcome|issue|discussion|comment|changelog|nightly|cron)(?:$|[-_ ])",
    re.I,
)
WEB_OR_BROWSER_JOB_RE = re.compile(
    r"\b(?:e2e|playwright|browser|web|frontend|ui|selenium|screenshot|screenshots|visual|cypress)\b",
    re.I,
)
PW_INSTALL_RE = re.compile(r"\bplaywright(?:-core)?\s+install\b", re.I)
PW_FILTERED_RUN_RE = re.compile(
    r"(?:\bplaywright\s+test\b|--selenium\b|pytest[^\n]*(?:-m['\"]?\s*,?\s*['\"]?(?:web|e2e|browser)|tests?/(?:e2e|web|browser|playwright)))",
    re.I,
)
TEST_CMD_RE = re.compile(
    r"\b(?:pytest|playwright\s+test|vitest|go\s+test|cargo\s+(?:test|nextest)|bun\s+test|jest|unittest|gotestsum|gradlew\s+test|mvnw\s+test)\b",
    re.I,
)
MASKED_FAILURE_RE = re.compile(r"(?:\|\|\s*(?:true|:)\b|;\s*true\s*$)", re.M)
FALSE_IF_RE = re.compile(r"^(?:\$\{\{\s*)?false(?:\s*\}\})?$", re.I)
LOCAL_OR_BOOTSTRAP_PIP_RE = re.compile(
    r"\bpip3?\s+install\b[^\n]*(?:\.whl\b|dist/|/dist\b|--no-deps\b|--no-index\b|--find-links\b|\buv\b|\bbuild\b|\btwine\b|\bmaturin\b|--upgrade\s+pip\b|\s\.\s*$)",
    re.I,
)
# Unique per-merge-group tokens in `concurrency.group`
MERGE_GROUP_UNIQUE_GROUP_RE = re.compile(
    r"(?:github\.ref\b|github\.head_ref\b|github\.sha\b|github\.run_id\b|merge_group\b)",
    re.I,
)
MERGE_GROUP_PATHS_GUARD_RE = re.compile(
    r"""(?:\bmerge_group\b|github\.event_name\s*[!=]=\s*['"]pull_request['"])""",
)
HEAVY_PY_WHEEL_RE = re.compile(
    r"\b(?:torch|torchvision|torchaudio|tensorflow|ray|scipy|pandas|polars|numpy|playwright|opencv(?:-python(?:-headless)?)?)\b",
    re.I,
)
UV_INSTALL_LINE_RE = re.compile(
    r"\b(?:uv\s+(?:pip\s+install|sync|add|tool\s+install|run\b[^\n]*--with)|pip3?\s+install)\b",
    re.I,
)
PYTEST_NON_EXEC_FLAG_RE = re.compile(
    r"(?:^|\s)(?:--version|--help|-h|--fixtures|--markers|--collect-only|--co)(?:\s|$)",
    re.I,
)
PYTEST_XDIST_DISABLED_RE = re.compile(
    r"(?:^|\s)(?:-n\s*=?0\b|--numprocesses(?:=|\s+)0\b)",
    re.I,
)
PYTEST_XDIST_ENABLED_RE = re.compile(
    r"(?:^|\s)(?:-n(?:\s*=?\s*(?:auto|logical|[1-9]\d*|\$\{\{[^}]+\}\})|(?:auto|logical|[1-9]\d*))|--numprocesses(?:=|\s+)(?:auto|logical|[1-9]\d*|\$\{\{[^}]+\}\}))(?:\s|$|['\"])",
    re.I,
)
PYTEST_COV_RE = re.compile(
    r"(?:(?:^|\s)--cov(?:=|\s|$)|\bcoverage\s+run\b)",
    re.I,
)
PYTEST_FOCUSED_JOB_RE = re.compile(
    r"\b(?:smoke|contract|serial|sanity|quick|doctest|e2e|browser|playwright|benchmark|bench|compat|packaging|wheel|sdist|install|import|minimal)\b",
    re.I,
)
PYTEST_FOCUSED_MARKER_RE = re.compile(
    r"(?<!not )\b(?:serial|smoke|contract|doctest|e2e|browser|playwright|benchmark|bench)\b|\bnot (?:parallel|xdist|concurrent)\b",
    re.I,
)
PYTEST_OS_WINDOWS_MACOS_RE = re.compile(r"\b(?:windows|macos|osx)\b", re.I)
PYTEST_OS_LINUX_RE = re.compile(r"\b(?:ubuntu|linux)\b", re.I)

EOL_ACTIONS: dict[str, tuple[int, str]] = {
    "actions/checkout": (3, "actions/checkout@v7"),
    "actions/upload-artifact": (3, "actions/upload-artifact@v7"),
    "actions/download-artifact": (3, "actions/download-artifact@v8"),
    "actions/cache": (3, "actions/cache@v6"),
}


def _resolve_reusable_workflow(
    uses: str, all_workflows: dict[str, WorkflowInfo] | None
) -> WorkflowInfo | None:
    if not uses or not all_workflows:
        return None
    if uses.startswith("./"):
        norm = uses[2:].lstrip("/")
        return all_workflows.get(norm)
    return None


def _expand_job_steps(
    job: JobInfo,
    composite_actions: dict[str, list[StepInfo]] | None = None,
) -> list[StepInfo]:
    """Return job steps plus any steps from local composite actions (`./.github/actions/...`)."""
    expanded: list[StepInfo] = []
    seen: set[str] = set()

    def _walk(steps: list[StepInfo]) -> None:
        for s in steps:
            expanded.append(s)
            if composite_actions and s.uses.startswith("./"):
                key = s.uses.rstrip("/")
                if key in composite_actions and key not in seen:
                    seen.add(key)
                    _walk(composite_actions[key])

    _walk(job.steps)
    return expanded


def _job_effective_runs_and_uses(
    job: JobInfo,
    all_workflows: dict[str, WorkflowInfo] | None,
    composite_actions: dict[str, list[StepInfo]] | None = None,
) -> tuple[str, list[str], bool]:
    if job.uses:
        target = _resolve_reusable_workflow(job.uses, all_workflows)
        if target is None:
            return "", [], True
        all_steps = [
            st
            for sub_job in target.jobs.values()
            for st in _expand_job_steps(sub_job, composite_actions)
        ]
        runs = "\n".join(_active_shell_lines(s.run) for s in all_steps)
        uses = [s.uses.lower() for s in all_steps if s.uses]
        return runs, uses, False
    all_steps = _expand_job_steps(job, composite_actions)
    runs = "\n".join(_active_shell_lines(s.run) for s in all_steps)
    uses = [s.uses.lower() for s in all_steps if s.uses]
    return runs, uses, False


def _job_has_any_cache_step(steps: list[StepInfo]) -> bool:
    """General cache detection: any action with `cache`/`cachix`/`sccache` in name OR non-false `cache*` input."""
    for s in steps:
        u = s.uses.lower()
        if any(tok in u for tok in ("cache", "cachix", "sccache", "depot", "blacksmith")):
            # Respect explicit cache: false
            if s.with_map.get("cache", "").strip().lower() == "false":
                continue
            if s.with_map.get("enable-cache", "").strip().lower() == "false":
                continue
            return True
        for k, v in s.with_map.items():
            if "cache" in k.lower() and v.strip().lower() not in {"", "false", "0", "off", "none"}:
                return True
    return False


def _job_consumes_dependency(job: JobInfo, dep_id: str, dep_job: JobInfo) -> bool:
    """Return True if `job` actually references `needs.<dep_id>.*` (outputs/result/matrix) or downloads artifacts."""
    raw_blob = "\n".join(line for _, line in job.raw_lines)
    # Match `needs.<dep_id>.`, `needs['<dep_id>']`, `needs["<dep_id>"]`
    escaped = re.escape(dep_id)
    if re.search(
        rf"\bneeds\s*(?:\.\s*{escaped}\b|\[\s*['\"]{escaped}['\"]\s*\])",
        raw_blob,
    ):
        return True
    if dep_job.has_outputs and re.search(r"\bneeds\.[A-Za-z0-9_-]+\.outputs\b", raw_blob):
        return True
    return False


def _is_frontend_build_job(
    job: JobInfo,
    all_workflows: dict[str, WorkflowInfo] | None = None,
    composite_actions: dict[str, list[StepInfo]] | None = None,
) -> bool:
    label = f"{job.job_id} {job.name}"
    if FRONTEND_BUILD_NAME_RE.search(label):
        return True
    # Metadata/info/native/binary build jobs are not frontend asset builds
    if job.has_outputs:
        return False
    if re.search(r"\b(?:native|rust|cargo|wheel|sdist|binary|binaries|docker|image|info|meta)\b", label, re.I):
        return False
    runs, _, opaque = _job_effective_runs_and_uses(job, all_workflows, composite_actions)
    if opaque:
        return False
    if FRONTEND_BUILD_CMD_RE.search(runs) and not BACKEND_CMD_RE.search(runs):
        return True
    return False


def _is_independent_backend_core_job(
    job: JobInfo,
    all_workflows: dict[str, WorkflowInfo] | None = None,
    composite_actions: dict[str, list[StepInfo]] | None = None,
) -> bool:
    label = f"{job.job_id} {job.name}"
    if WEB_OR_BROWSER_JOB_RE.search(label) or GATE_OR_RELEASE_JOB_RE.search(label):
        return False
    runs, uses, opaque = _job_effective_runs_and_uses(job, all_workflows, composite_actions)
    if opaque:
        return False
    if any("download-artifact" in u for u in uses):
        return False
    if JS_TS_TEST_CMD_RE.search(runs):
        return False
    if BACKEND_CMD_RE.search(runs):
        return True
    # A job running JS/Node commands (`pnpm`/`npm`/`yarn`/`bun`) without a non-JS backend command is a JS job
    if re.search(r"\b(?:npm|pnpm|yarn|bun)\b", runs):
        return False
    if BACKEND_ONLY_NAME_RE.search(label):
        return True
    return False


def _is_non_pr_ci_workflow(wf: WorkflowInfo) -> bool:
    """Structural check for non-PR / cron / release / bot workflows (no repo-specific names)."""
    if wf.has_release_trigger or wf.has_push_tags_only:
        return True
    if wf.has_workflow_call and not wf.has_pull_request and not wf.has_push:
        return True
    # Cron / schedule-only or manual-only workflows (no PR trigger)
    if (wf.has_schedule or wf.has_workflow_dispatch) and not wf.has_pull_request and not wf.has_push:
        return True
    fname = Path(wf.path).stem
    if NON_CI_WORKFLOW_RE.search(fname) or NON_CI_WORKFLOW_RE.search(wf.name):
        return True
    return False


def _workflow_has_ci_work(
    wf: WorkflowInfo,
    all_workflows: dict[str, WorkflowInfo] | None = None,
    composite_actions: dict[str, list[StepInfo]] | None = None,
) -> bool:
    for job in wf.jobs.values():
        if job.uses:
            return True
        runs, uses, _ = _job_effective_runs_and_uses(job, all_workflows, composite_actions)
        if TEST_CMD_RE.search(runs) or FRONTEND_BUILD_CMD_RE.search(runs):
            return True
        if re.search(r"\b(?:pytest|cargo|go\s+test|vitest|jest|playwright|mypy|ruff|oxlint|tsc|tsgo|eslint|docker\s+build)\b", runs, re.I):
            return True
        if any(k in u for u in uses for k in ("setup-python", "setup-node", "setup-go", "setup-uv", "setup-bun", "setup-rust-toolchain", "rust-cache", "build-push-action")):
            return True
    return False


def audit_workflow(
    wf: WorkflowInfo,
    all_workflows: dict[str, WorkflowInfo] | None = None,
    composite_actions: dict[str, list[StepInfo]] | None = None,
) -> list[Finding]:
    findings: list[Finding] = []
    non_ci = _is_non_pr_ci_workflow(wf)
    has_ci_work = _workflow_has_ci_work(wf, all_workflows, composite_actions)
    is_scheduled_only = wf.has_schedule and not wf.has_pull_request and not wf.has_push

    # 1. Missing concurrency / cancel-in-progress (PR CI workflows only!)
    if wf.has_pull_request and not non_ci and has_ci_work:
        if wf.concurrency_line == 0:
            findings.append(
                Finding(
                    rule="missing-concurrency",
                    severity="high",
                    file=wf.path,
                    line=1,
                    job="(workflow)",
                    message="PR workflow lacks top-level `concurrency:` with `cancel-in-progress`.",
                    fix="Add `concurrency: { group: ${{ github.workflow }}-${{ github.event.pull_request.number || github.run_id }}, cancel-in-progress: ${{ github.event_name == 'pull_request' }} }` (using `github.run_id` for non-PR events prevents queued `main`/`merge_group`/`workflow_dispatch` runs from evicting each other when a 3rd push arrives).",
                )
            )
        elif not wf.has_cancel_in_progress:
            findings.append(
                Finding(
                    rule="missing-cancel-in-progress",
                    severity="high",
                    file=wf.path,
                    line=wf.concurrency_line,
                    job="(workflow)",
                    message="`concurrency:` block does not enable `cancel-in-progress` for PR runs.",
                    fix="Set `group: ${{ github.workflow }}-${{ github.event.pull_request.number || github.run_id }}` and `cancel-in-progress: ${{ github.event_name == 'pull_request' }}` inside `concurrency:` so PR runs cancel stale commits while queued `main`/`merge_group` runs never evict each other.",
                )
            )

    # 1b. Merge queue (`merge_group`) concurrency collision check — evaluates `concurrency.group`!
    if wf.has_merge_group and wf.concurrency_line > 0 and wf.has_cancel_in_progress:
        group_is_unique_on_merge_group = bool(
            MERGE_GROUP_UNIQUE_GROUP_RE.search(wf.concurrency_group_raw)
        )
        raw_c = wf.cancel_in_progress_raw.lower()
        exempts_merge_group = "merge_group" in raw_c or "pull_request" in raw_c
        if not group_is_unique_on_merge_group and not exempts_merge_group:
            findings.append(
                Finding(
                    rule="merge-group-cancel-in-progress",
                    severity="medium",
                    file=wf.path,
                    line=wf.concurrency_line,
                    job="(workflow)",
                    message=(
                        f"Workflow triggers on `merge_group` with `cancel-in-progress` enabled, and `concurrency.group` "
                        f"(`{wf.concurrency_group_raw or '(static)'}`) does not include a unique merge-group key (`github.run_id`/`github.ref`/`github.sha`)."
                    ),
                    fix="Use `group: ${{ github.workflow }}-${{ github.event.pull_request.number || github.run_id }}` and `cancel-in-progress: ${{ github.event_name == 'pull_request' }}` so `merge_group` and `main` runs never cancel or evict each other.",
                )
            )

    has_paths_filter_action = (
        any(
            ("paths-filter" in s.uses.lower() or "changed-files" in s.uses.lower())
            for job in wf.jobs.values()
            for s in _expand_job_steps(job, composite_actions)
        )
        or any(
            re.search(r"^(?:changes|detect[-_]?changes|path[-_]?filter|changed[-_]?files|filter[-_]?changes)$", jid, re.I)
            for jid in wf.jobs
        )
        or bool(re.search(r"\bgit\s+diff\b[^\n]*--name-only", wf.raw_text))
    )

    if wf.has_merge_group and any(
        "paths-filter" in s.uses.lower()
        for job in wf.jobs.values()
        for s in _expand_job_steps(job, composite_actions)
    ):
        jobs_section = wf.raw_text.split("jobs:", 1)[-1]
        jobs_section_active = "\n".join(
            _strip_comment(line) for line in jobs_section.splitlines()
        )
        if not MERGE_GROUP_PATHS_GUARD_RE.search(jobs_section_active):
            findings.append(
                Finding(
                    rule="merge-group-paths-filter-guard",
                    severity="medium",
                    file=wf.path,
                    line=1,
                    job="(workflow)",
                    message="Workflow uses `paths-filter` with `merge_group` without explicitly handling `github.event_name == 'merge_group'` (or `github.event_name != 'pull_request'`).",
                    fix="Force full matrix on `merge_group` (`if: github.event_name != 'pull_request' || needs.changes.outputs.X == 'true'` or `github.event_name == 'merge_group' || github.event_name == 'push' || ...`).",
                )
            )

    has_heavy_job = False
    ci_job_count = 0

    for job_id, job in wf.jobs.items():
        expanded_steps = _expand_job_steps(job, composite_actions)
        all_runs = "\n".join(_active_shell_lines(s.run) for s in expanded_steps)
        all_uses = [s.uses.lower() for s in expanded_steps if s.uses]
        has_any_cache = _job_has_any_cache_step(expanded_steps)
        job_label = f"{job_id} {job.name}"
        is_reusable_caller = bool(job.uses)

        if is_reusable_caller or TEST_CMD_RE.search(all_runs) or FRONTEND_BUILD_CMD_RE.search(all_runs):
            ci_job_count += 1

        # 2. Serial needs: ONLY when job does NOT consume dep's outputs/result/artifacts!
        if job.needs and _is_independent_backend_core_job(job, all_workflows, composite_actions):
            for dep_id in job.needs:
                dep_job = wf.jobs.get(dep_id)
                if (
                    dep_job
                    and _is_frontend_build_job(dep_job, all_workflows, composite_actions)
                    and not _job_consumes_dependency(job, dep_id, dep_job)
                ):
                    findings.append(
                        Finding(
                            rule="serial-needs-build-blocks-core",
                            severity="high",
                            file=wf.path,
                            line=job.needs_line or job.line,
                            job=job_id,
                            message=f"Core/backend job `{job_id}` waits on frontend/build job `{dep_id}` via `needs:` without using its outputs or artifacts.",
                            fix=f"Remove `{dep_id}` from `{job_id}.needs` so core/backend tests start in parallel at t=0.",
                        )
                    )

        if is_reusable_caller:
            continue

        # 3. Playwright/Chromium installed in a non-web / core job
        pw_install_step = next(
            (s for s in job.steps if PW_INSTALL_RE.search(_active_shell_lines(s.run))),
            None,
        )
        if pw_install_step is not None:
            has_heavy_job = True
            is_dedicated_browser_job = bool(
                WEB_OR_BROWSER_JOB_RE.search(job_label)
                or WEB_OR_BROWSER_JOB_RE.search(Path(wf.path).stem)
                or non_ci
            )
            if not is_dedicated_browser_job:
                runs_filtered_web = bool(PW_FILTERED_RUN_RE.search(all_runs))
                runs_unfiltered_pytest = bool(
                    re.search(r"\bpytest\b", all_runs)
                    and not re.search(
                        r"pytest[^\n]*(?:-m['\"]?\s*,?\s*['\"]?(?:web|e2e|browser)|tests?/(?:e2e|web|browser|playwright))",
                        all_runs,
                    )
                )
                if not runs_filtered_web or runs_unfiltered_pytest:
                    findings.append(
                        Finding(
                            rule="playwright-in-non-web-job",
                            severity="high",
                            file=wf.path,
                            line=pw_install_step.run_line or pw_install_step.line,
                            job=job_id,
                            message=f"Job `{job_id}` installs Playwright/Chromium without isolating web/E2E tests.",
                            fix="Split web/E2E tests into a dedicated job (e.g., `pytest -m web` or `playwright test`) and drop `playwright install` from core/unit jobs.",
                        )
                    )

        # 4. Unsharded E2E / Playwright test job
        pw_test_step = next(
            (
                s
                for s in job.steps
                if re.search(r"\bplaywright\s+test\b", _active_shell_lines(s.run))
            ),
            None,
        )
        if pw_test_step is not None and not is_scheduled_only:
            has_heavy_job = True
            if not job.has_shard_matrix and "--shard" not in all_runs:
                findings.append(
                    Finding(
                        rule="unsharded-playwright",
                        severity="medium",
                        file=wf.path,
                        line=pw_test_step.run_line or pw_test_step.line,
                        job=job_id,
                        message=f"Playwright job `{job_id}` runs unsharded (no `--shard` or shard matrix strategy).",
                        fix="Shard with `strategy.matrix.shard: [1, 2, 3, 4]`, `playwright test --shard=${{ matrix.shard }}/4 --reporter=blob`, and a merge job using `actions/download-artifact@v8`.",
                    )
                )

        # 4b. Sharded test matrix missing fail-fast: false
        is_sharded_test_matrix = job.has_matrix and (
            job.has_shard_matrix
            or bool(re.search(r"(?:--shard\b|--splits\b|--partition\b)", all_runs))
        )
        if (
            is_sharded_test_matrix
            and not job.has_fail_fast_false
            and TEST_CMD_RE.search(all_runs)
        ):
            findings.append(
                Finding(
                    rule="matrix-missing-fail-fast-false",
                    severity="medium",
                    file=wf.path,
                    line=job.strategy_line or job.line,
                    job=job_id,
                    message=f"Sharded matrix test job `{job_id}` omits `fail-fast: false`.",
                    fix="Add `fail-fast: false` under `strategy:` so one shard failure does not cancel sibling shards before all errors surface.",
                )
            )

        # 4c. Missing timeout-minutes on PR/push test/build jobs (skip cron-only/release/bot)
        if (
            not job.timeout_minutes
            and not non_ci
            and not is_scheduled_only
            and (
                TEST_CMD_RE.search(all_runs)
                or FRONTEND_BUILD_CMD_RE.search(all_runs)
                or bool(re.search(r"\b(?:docker\s+build|cargo\s+build|go\s+build)\b", all_runs))
            )
        ):
            findings.append(
                Finding(
                    rule="missing-timeout-minutes",
                    severity="low",
                    file=wf.path,
                    line=job.line,
                    job=job_id,
                    message=f"Job `{job_id}` omits `timeout-minutes` (inherits GitHub's 360-minute / 6-hour default).",
                    fix="Add `timeout-minutes: 15` (or 2× p95 duration) so a hung test or browser cannot burn 6 hours of runner time.",
                )
            )

        # 4d. Masked or disabled test execution (`|| true`, `continue-on-error: true`, `if: false`)
        if job.if_cond and FALSE_IF_RE.match(job.if_cond) and TEST_CMD_RE.search(all_runs):
            findings.append(
                Finding(
                    rule="ci-masked-failure",
                    severity="high",
                    file=wf.path,
                    line=job.line,
                    job=job_id,
                    message=f"Test job `{job_id}` is unconditionally disabled with `if: {job.if_cond}`.",
                    fix="Remove `if: false` so the test job executes.",
                )
            )
        if job.continue_on_error and TEST_CMD_RE.search(all_runs) and not non_ci:
            findings.append(
                Finding(
                    rule="ci-masked-failure",
                    severity="high",
                    file=wf.path,
                    line=job.continue_on_error_line or job.line,
                    job=job_id,
                    message=f"Test job `{job_id}` sets `continue-on-error: true`, silently passing failing tests.",
                    fix="Remove `continue-on-error: true` from test jobs; fix flaky or broken tests instead of hiding failures.",
                )
            )
        for step in job.steps:
            active = _active_shell_lines(step.run)
            if TEST_CMD_RE.search(active):
                if step.if_cond and FALSE_IF_RE.match(step.if_cond):
                    findings.append(
                        Finding(
                            rule="ci-masked-failure",
                            severity="high",
                            file=wf.path,
                            line=step.line,
                            job=job_id,
                            message=f"Test step in `{job_id}` is disabled with `if: {step.if_cond}`.",
                            fix="Remove `if: false` so the test step runs.",
                        )
                    )
                if step.continue_on_error:
                    findings.append(
                        Finding(
                            rule="ci-masked-failure",
                            severity="high",
                            file=wf.path,
                            line=step.continue_on_error_line or step.line,
                            job=job_id,
                            message=f"Test step in `{job_id}` sets `continue-on-error: true`.",
                            fix="Remove `continue-on-error: true` so failing tests fail the CI job.",
                        )
                    )
                for line in active.splitlines():
                    if TEST_CMD_RE.search(line) and MASKED_FAILURE_RE.search(line):
                        findings.append(
                            Finding(
                                rule="ci-masked-failure",
                                severity="high",
                                file=wf.path,
                                line=step.run_line or step.line,
                                job=job_id,
                                message=f"Test command in `{job_id}` swallows exit status with `|| true` / `; true`.",
                                fix="Remove `|| true` so test failures fail CI loudly (Greenlight Rule #2).",
                            )
                        )
                        break

        # 4e. Outdated / EOL GitHub Actions majors
        for step in job.steps:
            if not step.uses:
                continue
            action_repo = step.uses.split("@", 1)[0].strip().lower()
            if action_repo in EOL_ACTIONS:
                max_eol, recommended = EOL_ACTIONS[action_repo]
                major = _extract_action_major(step.uses, step.uses_raw_line)
                if major is not None and major <= max_eol:
                    findings.append(
                        Finding(
                            rule="outdated-eol-action",
                            severity="low",
                            file=wf.path,
                            line=step.line,
                            job=job_id,
                            message=f"Job `{job_id}` uses EOL action `{step.uses}`.",
                            fix=f"Upgrade to `{recommended}`.",
                        )
                    )

        if re.search(
            r"\b(?:docker\s+build|build-push-action|playwright|cargo\s+(?:build|test|nextest))\b",
            all_runs + "\n" + "\n".join(all_uses),
        ):
            has_heavy_job = True

        # 5. Missing package-manager caches & known footguns
        _audit_job_caches_and_footguns(
            wf, job, expanded_steps, all_runs, all_uses, has_any_cache, non_ci or is_scheduled_only, findings
        )

    # 6. Missing paths-filter on multi-job PR CI workflows
    if (
        wf.has_pull_request
        and not non_ci
        and not wf.has_top_paths_filter
        and not has_paths_filter_action
        and (ci_job_count >= 3 or (len(wf.jobs) >= 2 and has_heavy_job and has_ci_work))
    ):
        findings.append(
            Finding(
                rule="missing-paths-filter",
                severity="medium",
                file=wf.path,
                line=1,
                job="(workflow)",
                message=f"Multi-job PR workflow ({len(wf.jobs)} jobs) has no `paths-filter` or `pull_request.paths` gate.",
                fix="Add `dorny/paths-filter@v4` (include `.github/workflows/**` + lockfiles, force true on `main` & `merge_group`) paired with an `if: always()` `ci-gate` aggregator job.",
            )
        )

    # 7. Cross-job pytest-xdist asymmetry (`asymmetric-os-xdist`) & serial coverage (`serial-coverage-pytest`)
    _audit_workflow_pytest_xdist_and_coverage(wf, composite_actions, findings)

    return findings


def _extract_pytest_commands(run_text: str) -> list[str]:
    """Extract active `pytest` execution commands from a shell script (excluding installs/collect-only)."""
    active = _active_shell_lines(run_text)
    if not active or "pytest" not in active.lower():
        return []
    joined = re.sub(r"\\\s*\n\s*", " ", active)
    cmds: list[str] = []
    for seg in re.split(r"(?:\n|&&|\|\||;)", joined):
        s = seg.strip()
        if not s or "pytest" not in s.lower():
            continue
        while True:
            m_lead = re.match(
                r"^(?:(?:then|do|else|elif|time|exec|!)\s+|timeout\s+\S+\s+|[A-Za-z_][A-Za-z0-9_]*=(?:'[^']*'|\"[^\"]*\"|\S+)\s+)",
                s,
            )
            if not m_lead:
                break
            s = s[m_lead.end() :].lstrip()
        if re.match(
            r"^(?:pip3?|uv\s+(?:pip|add|sync|tool\s+install|lock|venv)|poetry\s+(?:add|install)|echo|printf|grep|rg|cat|which|command\s+-v|type)\b",
            s,
            re.I,
        ):
            continue
        is_pytest_exec = bool(
            re.match(r"^(?:\S*[/\\])?pytest(?:\.exe)?\b", s, re.I)
            or re.match(
                r"^(?:\S*[/\\])?(?:python3?(?:\.\d+)?|py)(?:\.exe)?\s+(?:-[^\s]+\s+)*-m\s+pytest\b",
                s,
                re.I,
            )
            or re.match(
                r"^(?:(?:\S*[/\\])?(?:python3?(?:\.\d+)?|py)(?:\.exe)?\s+-m\s+)?(?:\S*[/\\])?coverage(?:\.exe)?\s+run\b[^\n]*\bpytest\b",
                s,
                re.I,
            )
            or re.match(
                r"^(?:uv|poetry|pdm|pipenv|hatch|rye|tox)\s+run\b[^\n]*\bpytest\b",
                s,
                re.I,
            )
            or re.match(r"^xvfb-run\b[^\n]*\bpytest\b", s, re.I)
        )
        if not is_pytest_exec:
            continue
        if PYTEST_NON_EXEC_FLAG_RE.search(s):
            continue
        cmds.append(s)
    return cmds


def _pytest_cmd_has_xdist(cmd: str, addopts: str = "") -> bool:
    if PYTEST_XDIST_DISABLED_RE.search(cmd):
        return False
    if PYTEST_XDIST_ENABLED_RE.search(cmd):
        return True
    if (
        addopts
        and not PYTEST_XDIST_DISABLED_RE.search(addopts)
        and PYTEST_XDIST_ENABLED_RE.search(addopts)
    ):
        return True
    return False


def _is_focused_or_serial_pytest_cmd(cmd: str) -> bool:
    py_targets = re.findall(r"(?:^|\s)(?!-)([^\s'\"]+\.py(?:::\S+)?)(?:\s|$|['\"])", cmd)
    if py_targets and len(py_targets) <= 2:
        return True

    if re.search(
        r"(?:^|\s)[^\s'\"]*(?:^|[/\\])(?:smoke|contract|serial|sanity|e2e|browser|playwright|doctest|benchmark)(?:[/\\]|\s|$)",
        cmd,
        re.I,
    ):
        return True

    if re.search(r"(?:^|\s)--doctest-(?:modules|glob)\b", cmd, re.I):
        return True

    for m_match in re.finditer(
        r"""(?:^|\s)-m(?:\s*=\s*|\s+)(?:'([^']*)'|"([^"]*)"|([^\s]+))""",
        cmd,
    ):
        expr = " ".join(
            (m_match.group(1) or m_match.group(2) or m_match.group(3) or "").split()
        )
        if expr and PYTEST_FOCUSED_MARKER_RE.search(expr):
            return True

    for k_match in re.finditer(
        r"""(?:^|\s)-k(?:\s*=\s*|\s+)(?:'([^']*)'|"([^"]*)"|([^\s]+))""",
        cmd,
    ):
        expr = " ".join(
            (k_match.group(1) or k_match.group(2) or k_match.group(3) or "").split()
        )
        if expr and not re.match(r"^not\b", expr, re.I):
            return True

    return False


def _audit_workflow_pytest_xdist_and_coverage(
    wf: WorkflowInfo,
    composite_actions: dict[str, list[StepInfo]] | None,
    findings: list[Finding],
) -> None:
    fname = Path(wf.path).stem
    if (
        wf.has_release_trigger
        or wf.has_push_tags_only
        or NON_CI_WORKFLOW_RE.search(fname)
        or NON_CI_WORKFLOW_RE.search(wf.name)
    ):
        return

    wf_addopts = wf.env_map.get("PYTEST_ADDOPTS", ("", 0))[0]
    job_records: dict[str, dict[str, Any]] = {}

    for job_id, job in wf.jobs.items():
        if job.uses:
            continue
        job_label = f"{job_id} {job.name}"
        if GATE_OR_RELEASE_JOB_RE.search(job_label):
            continue
        expanded_steps = _expand_job_steps(job, composite_actions)
        base_addopts = job.env_map.get("PYTEST_ADDOPTS", (wf_addopts, 0))[0]
        entries: list[dict[str, Any]] = []
        for step in expanded_steps:
            step_addopts = step.env_map.get("PYTEST_ADDOPTS", (base_addopts, 0))[0]
            cmds = _extract_pytest_commands(step.run)
            if not cmds:
                continue
            step_line = (step.run_line or step.line) if step in job.steps else job.line
            for cmd in cmds:
                entries.append(
                    {
                        "step": step,
                        "cmd": cmd,
                        "line": step_line,
                        "has_xdist": _pytest_cmd_has_xdist(cmd, step_addopts),
                        "is_cov": bool(
                            PYTEST_COV_RE.search(cmd)
                            or (step_addopts and PYTEST_COV_RE.search(step_addopts))
                        ),
                        "is_focused": _is_focused_or_serial_pytest_cmd(cmd),
                        "is_cov_append": bool(
                            re.search(r"(?:^|\s)--cov-append\b", cmd, re.I)
                        ),
                    }
                )
        if entries:
            job_records[job_id] = {
                "job": job,
                "label": job_label,
                "entries": entries,
                "has_any_xdist": any(e["has_xdist"] for e in entries),
                "has_parallel_cov": any(e["is_cov"] and e["has_xdist"] for e in entries),
            }

    xdist_jobs = [jid for jid, rec in job_records.items() if rec["has_any_xdist"]]
    if not xdist_jobs:
        return

    for job_id, rec in job_records.items():
        job = rec["job"]
        job_label = rec["label"]
        entries = rec["entries"]
        other_xdist = [j for j in xdist_jobs if j != job_id]
        xdist_preview = ", ".join(f"`{j}`" for j in (other_xdist or xdist_jobs)[:3])

        # 7a. serial-coverage-pytest: workflow uses pytest-xdist, yet coverage runs serially
        flagged_serial_cov = False
        if not rec["has_parallel_cov"]:
            serial_cov_entry = next(
                (
                    e
                    for e in entries
                    if e["is_cov"]
                    and not e["has_xdist"]
                    and not e["is_focused"]
                    and not e["is_cov_append"]
                ),
                None,
            )
            if serial_cov_entry is not None:
                flagged_serial_cov = True
                peer_desc = (
                    f"sibling job(s) ({xdist_preview})"
                    if other_xdist
                    else "other test step(s) in this job"
                )
                findings.append(
                    Finding(
                        rule="serial-coverage-pytest",
                        severity="medium",
                        file=wf.path,
                        line=serial_cov_entry["line"],
                        job=job_id,
                        message=(
                            f"Coverage job `{job_id}` runs pytest coverage serially on 1 core without `-n`/`--numprocesses` "
                            f"while {peer_desc} in the same workflow already use `pytest-xdist`."
                        ),
                        fix=(
                            "Run coverage in parallel with `pytest -n auto --cov=...` (or worker-isolated `.coverage` files "
                            "with `coverage run --parallel-mode` / `COVERAGE_FILE` + `coverage combine`, plus a separate "
                            "`--cov-append -m serial` step if needed) and verify identical passing test count, skip count, and coverage %."
                        ),
                    )
                )

        if flagged_serial_cov:
            continue

        if PYTEST_FOCUSED_JOB_RE.search(job_label):
            continue

        # 7b. asymmetric-os-xdist: cross-job or OS-conditional serial pytest when workflow uses xdist
        if not rec["has_any_xdist"] and other_xdist:
            serial_entry = next(
                (
                    e
                    for e in entries
                    if not e["has_xdist"] and not e["is_cov"] and not e["is_focused"]
                ),
                None,
            )
            if serial_entry is not None:
                is_win_or_mac = bool(
                    PYTEST_OS_WINDOWS_MACOS_RE.search(job.runs_on)
                    or PYTEST_OS_WINDOWS_MACOS_RE.search(job_label)
                )
                sev = "high" if is_win_or_mac else "medium"
                os_hint = job.runs_on or "serial runner"
                findings.append(
                    Finding(
                        rule="asymmetric-os-xdist",
                        severity=sev,
                        file=wf.path,
                        line=serial_entry["line"],
                        job=job_id,
                        message=(
                            f"Job `{job_id}` (`{os_hint}`) runs `pytest` serially without `-n`/`--numprocesses` "
                            f"while sibling job(s) ({xdist_preview}) in the same workflow already use `pytest-xdist`."
                        ),
                        fix=(
                            'Mirror the Linux parallel pattern on Windows/macOS: run `pytest -n auto -m "not serial"` '
                            "(or match the Linux `-n` worker count) followed by a dedicated `pytest -m serial` phase, "
                            "and verify exact test-ID partition equality (`parallel_ids ∪ serial_ids == full_ids`, "
                            "`parallel_ids ∩ serial_ids == ∅`) with identical passing/skip counts."
                        ),
                    )
                )
        elif rec["has_any_xdist"]:
            has_linux_xdist_step = any(
                e["has_xdist"]
                and e["step"].if_cond
                and PYTEST_OS_LINUX_RE.search(e["step"].if_cond)
                for e in entries
            )
            if has_linux_xdist_step:
                os_serial_entry = next(
                    (
                        e
                        for e in entries
                        if not e["has_xdist"]
                        and not e["is_cov"]
                        and not e["is_focused"]
                        and e["step"].if_cond
                        and (
                            PYTEST_OS_WINDOWS_MACOS_RE.search(e["step"].if_cond)
                            or re.search(
                                r"runner\.os\s*!=\s*['\"]Linux['\"]",
                                e["step"].if_cond,
                                re.I,
                            )
                        )
                    ),
                    None,
                )
                if os_serial_entry is not None:
                    findings.append(
                        Finding(
                            rule="asymmetric-os-xdist",
                            severity="high",
                            file=wf.path,
                            line=os_serial_entry["line"],
                            job=job_id,
                            message=(
                                f"Job `{job_id}` runs `pytest` serially on Windows/macOS (`if: {os_serial_entry['step'].if_cond}`) "
                                "while its Linux step already uses `pytest-xdist`."
                            ),
                            fix=(
                                'Mirror the Linux parallel pattern on Windows/macOS: run `pytest -n auto -m "not serial"` '
                                "(or match the Linux `-n` worker count) followed by a dedicated `pytest -m serial` phase, "
                                "and verify exact test-ID partition equality (`parallel_ids ∪ serial_ids == full_ids`, "
                                "`parallel_ids ∩ serial_ids == ∅`) with identical passing/skip counts."
                            ),
                        )
                    )


def _audit_job_caches_and_footguns(
    wf: WorkflowInfo,
    job: JobInfo,
    expanded_steps: list[StepInfo],
    all_runs: str,
    all_uses: list[str],
    has_any_cache: bool,
    non_ci: bool,
    findings: list[Finding],
) -> None:
    env_merged: dict[str, tuple[str, int]] = {}
    env_merged.update(wf.env_map)
    env_merged.update(job.env_map)
    for step in expanded_steps:
        env_merged.update(step.env_map)

    job_label = f"{job.job_id} {job.name}"
    is_release_job = non_ci or bool(GATE_OR_RELEASE_JOB_RE.search(job_label))

    # 5a. pip install without cache / uv
    pip_step = None
    for s in job.steps:
        active = _active_shell_lines(s.run)
        for line in active.splitlines():
            if re.search(r"\bpip3?\s+install\b", line) and not LOCAL_OR_BOOTSTRAP_PIP_RE.search(line):
                pip_step = s
                break
        if pip_step is not None:
            break

    if pip_step is not None and not is_release_job:
        setup_py = next(
            (s for s in expanded_steps if "actions/setup-python" in s.uses.lower()),
            None,
        )
        has_pip_cache = bool(
            (setup_py and setup_py.with_map.get("cache")) or has_any_cache
        )
        uses_uv = any("setup-uv" in u for u in all_uses) or bool(
            re.search(r"\buv\s+(?:pip|sync)\b", all_runs)
        )
        if not uses_uv:
            detail = (
                "without package caching or `uv`"
                if not has_pip_cache
                else "instead of `uv` (`uv sync --frozen`)"
            )
            findings.append(
                Finding(
                    rule="pip-without-uv-or-cache",
                    severity="high" if not has_pip_cache else "low",
                    file=wf.path,
                    line=pip_step.run_line or pip_step.line,
                    job=job.job_id,
                    message=f"Job `{job.job_id}` runs `pip install` {detail}.",
                    fix="Switch to `astral-sh/setup-uv@v7+` (e.g. `@v10`, caching enabled by default; set `prune-cache: false` on `@v5`/`@v6` for prebuilt ML/binary wheels and pass `cache-dependency-glob` if `uv.lock` is in a subdirectory) + `uv sync --frozen` (5x-20x faster installs), or enable `cache: pip` on `actions/setup-python@v7`.",
                )
            )

    # 5b. uv used without cache (v1..v4) & v5/v6 prune-cache wheel-stripping gotcha
    setup_uv = next(
        (s for s in expanded_steps if "setup-uv" in s.uses.lower()), None
    )
    if setup_uv is not None and not is_release_job and not wf.has_pull_request_target:
        uv_major = _extract_action_major(setup_uv.uses, setup_uv.uses_raw_line)
        ec = setup_uv.with_map.get("enable-cache", "").strip().lower()
        if uv_major is not None and uv_major <= 4 and ec not in {"true", "auto", "false"} and not has_any_cache:
            findings.append(
                Finding(
                    rule="missing-uv-cache",
                    severity="medium",
                    file=wf.path,
                    line=setup_uv.line,
                    job=job.job_id,
                    message=f"Job `{job.job_id}` uses legacy `setup-uv@v{uv_major}` where caching defaults to `false`.",
                    fix="Upgrade to `astral-sh/setup-uv@v10` (enables `enable-cache: auto` by default) or set `enable-cache: true`.",
                )
            )
        prune_val = setup_uv.with_map.get("prune-cache", "").strip().lower()
        if uv_major in {5, 6} and ec != "false" and prune_val != "false":
            joined_runs = re.sub(r"\\\s*\n\s*", " ", all_runs)
            matched_wheels: list[str] = []
            for rline in joined_runs.splitlines():
                if UV_INSTALL_LINE_RE.search(rline):
                    for wm in HEAVY_PY_WHEEL_RE.finditer(rline):
                        tok = wm.group(0).lower()
                        if tok not in matched_wheels:
                            matched_wheels.append(tok)
            if matched_wheels:
                wheels_preview = ", ".join(matched_wheels[:4])
                uv_line = setup_uv.line if setup_uv in job.steps else job.line
                findings.append(
                    Finding(
                        rule="uv-cache-prunes-wheels",
                        severity="medium",
                        file=wf.path,
                        line=uv_line,
                        job=job.job_id,
                        message=(
                            f"Job `{job.job_id}` uses `setup-uv@v{uv_major}` with default `prune-cache: true` "
                            f"while installing prebuilt binary/ML wheels ({wheels_preview}); `uv cache prune --ci` strips downloaded PyPI wheels before saving the cache."
                        ),
                        fix="Add `prune-cache: false` to `astral-sh/setup-uv` or upgrade to `astral-sh/setup-uv@v7+` (and set `cache-dependency-glob` if `uv.lock` is in a subdirectory).",
                    )
                )

    # 5c. Node / pnpm / bun missing cache
    setup_node = next(
        (s for s in expanded_steps if "actions/setup-node" in s.uses.lower()), None
    )
    node_installs = bool(
        re.search(r"\b(?:npm\s+(?:ci|install)|pnpm\s+install|yarn\s+install)\b", all_runs)
    )
    if setup_node is not None and node_installs and not is_release_job:
        if not setup_node.with_map.get("cache") and not has_any_cache:
            findings.append(
                Finding(
                    rule="missing-node-cache",
                    severity="medium",
                    file=wf.path,
                    line=setup_node.line,
                    job=job.job_id,
                    message=f"Job `{job.job_id}` installs Node packages without `actions/setup-node` `cache:`.",
                    fix="Add `cache: pnpm` (or `npm`/`yarn`) to `actions/setup-node@v7`.",
                )
            )

    setup_bun = next(
        (s for s in expanded_steps if "setup-bun" in s.uses.lower()), None
    )
    if setup_bun is not None and re.search(r"\bbun\s+install\b", all_runs) and not is_release_job:
        if not has_any_cache:
            findings.append(
                Finding(
                    rule="missing-bun-cache",
                    severity="low",
                    file=wf.path,
                    line=setup_bun.line,
                    job=job.job_id,
                    message=f"Job `{job.job_id}` runs `bun install` without caching `~/.bun/install/cache`.",
                    fix="Cache `~/.bun/install/cache` keyed on `hashFiles('**/bun.lock*')` via `actions/cache@v6`.",
                )
            )

    # 5d. Go cache disabled or global `go test -count=1`
    setup_go = next(
        (s for s in expanded_steps if "actions/setup-go" in s.uses.lower()), None
    )
    if (
        setup_go is not None
        and setup_go.with_map.get("cache", "").lower() == "false"
        and not has_any_cache
    ):
        findings.append(
            Finding(
                rule="go-cache-disabled",
                severity="medium",
                file=wf.path,
                line=setup_go.line,
                job=job.job_id,
                message=f"Job `{job.job_id}` explicitly disables Go module/build cache (`cache: false`).",
                fix="Check whether `cache: false` was set intentionally for supply-chain cache-poisoning isolation (e.g., release/publish binaries or images); if not, enable `actions/setup-go@v7` caching (or split immutable `GOMODCACHE` + rolling `GOCACHE`). If isolation is needed, keep release workflows uncached and restrict CI cache writes to `main` (`save-if: github.ref == 'refs/heads/main'`) or separate non-release cache keys.",
            )
        )
    elif re.search(r"\bgo\s+(?:test|build)\b", all_runs) and setup_go is None and not has_any_cache and not is_release_job:
        findings.append(
            Finding(
                rule="missing-go-cache",
                severity="medium",
                file=wf.path,
                line=job.line,
                job=job.job_id,
                message=f"Job `{job.job_id}` runs `go test/build` without `actions/setup-go` or caching.",
                fix="Use `actions/setup-go@v7` (caches `GOMODCACHE` + `GOCACHE` automatically).",
            )
        )

    for step in job.steps:
        if re.search(
            r"\bgo\s+test\b[^\n]*-count=1\b", _active_shell_lines(step.run)
        ):
            findings.append(
                Finding(
                    rule="go-test-count-1",
                    severity="high",
                    file=wf.path,
                    line=step.run_line or step.line,
                    job=job.job_id,
                    message=f"Job `{job.job_id}` passes `-count=1` to `go test`, busting `GOCACHE` on every package.",
                    fix="Drop global `-count=1` and pair with a rolling per-job `GOCACHE` key (`go-build-<os>-<job>-<go.sum>-${{ github.run_id }}` with `restore-keys:` falling back to prior runs) separate from immutable `GOMODCACHE` (`go-mod-<os>-<go.sum>`), since `actions/setup-go` keys both on immutable `go.sum` and won't persist new test cache entries otherwise. Reserve `-count=1` for targeted flake repros.",
                )
            )
            break

    # 5e. Rust cache, duplicate-rust-cache & CARGO_INCREMENTAL=1 + sccache footgun
    runs_cargo = bool(re.search(r"\bcargo\s+(?:test|nextest|build|check|clippy)\b", all_runs))
    uses_sccache = (
        any("sccache" in u for u in all_uses)
        or bool(re.search(r"\bsccache\b", all_runs))
        or any("sccache" in v.lower() for v, _ in env_merged.values())
    )
    setup_rust_toolchain_steps = [
        s
        for s in expanded_steps
        if "actions-rust-lang/setup-rust-toolchain" in s.uses.lower()
    ]
    setup_rust_toolchain_cached = next(
        (
            s
            for s in setup_rust_toolchain_steps
            if s.with_map.get("cache", "").strip().lower() not in {"false", "0", "off"}
        ),
        None,
    )
    swatinem_rust_cache_step = next(
        (s for s in expanded_steps if "swatinem/rust-cache" in s.uses.lower()),
        None,
    )
    if setup_rust_toolchain_cached is not None and swatinem_rust_cache_step is not None:
        dup_line = (
            swatinem_rust_cache_step.line
            if swatinem_rust_cache_step in job.steps
            else (
                setup_rust_toolchain_cached.line
                if setup_rust_toolchain_cached in job.steps
                else job.line
            )
        )
        findings.append(
            Finding(
                rule="duplicate-rust-cache",
                severity="medium",
                file=wf.path,
                line=dup_line,
                job=job.job_id,
                message=(
                    f"Job `{job.job_id}` uses both `actions-rust-lang/setup-rust-toolchain` "
                    "(which invokes `Swatinem/rust-cache` by default via `cache: true`) and an explicit `Swatinem/rust-cache` step, causing double cache restore/save overhead."
                ),
                fix="Add `cache: false` to `actions-rust-lang/setup-rust-toolchain` (or remove the redundant `Swatinem/rust-cache` step).",
            )
        )

    # Also respect Depot/self-hosted persistent runners, setup-rust-toolchain default cache, or any cache action/input
    has_rust_caching = (
        has_any_cache
        or uses_sccache
        or setup_rust_toolchain_cached is not None
        or "depot-" in job.runs_on.lower()
    )

    if runs_cargo and not has_rust_caching and not is_release_job:
        cargo_step = next(
            (
                s
                for s in job.steps
                if re.search(
                    r"\bcargo\s+(?:test|nextest|build|check|clippy)\b",
                    _active_shell_lines(s.run),
                )
            ),
            None,
        )
        if cargo_step is not None:
            findings.append(
                Finding(
                    rule="missing-rust-cache",
                    severity="high",
                    file=wf.path,
                    line=cargo_step.run_line or cargo_step.line,
                    job=job.job_id,
                    message=f"Rust job `{job.job_id}` runs `cargo` without `Swatinem/rust-cache`, `sccache`, or another cache action.",
                    fix="Add `Swatinem/rust-cache@v2` (and/or `mozilla-actions/sccache-action@v0.0.11` with `CARGO_INCREMENTAL: 0`).",
                )
            )

    if uses_sccache:
        inc_entry = env_merged.get("CARGO_INCREMENTAL")
        inc_in_run = re.search(r"\bCARGO_INCREMENTAL=1\b", all_runs)
        if (inc_entry and inc_entry[0].strip().lower() in {"1", "true"}) or inc_in_run:
            inc_line = inc_entry[1] if inc_entry else job.line
            findings.append(
                Finding(
                    rule="cargo-incremental-with-sccache",
                    severity="high",
                    file=wf.path,
                    line=inc_line,
                    job=job.job_id,
                    message=f"Job `{job.job_id}` sets `CARGO_INCREMENTAL=1` alongside `sccache`, which silently defeats compiler caching.",
                    fix="Set `CARGO_INCREMENTAL: 0` whenever `RUSTC_WRAPPER=sccache` is enabled.",
                )
            )

    # 5f. Postgres service container without tmpfs / fsync=off
    for svc_name, (svc_line, svc_body) in job.services.items():
        low_body = svc_body.lower()
        if "postgres" in svc_name.lower() or "image: postgres" in low_body or "pgvector" in low_body:
            if "tmpfs" not in low_body and "fsync=off" not in low_body:
                findings.append(
                    Finding(
                        rule="postgres-without-tmpfs",
                        severity="medium",
                        file=wf.path,
                        line=svc_line,
                        job=job.job_id,
                        message=f"Postgres service `{svc_name}` in job `{job.job_id}` is disk-backed without `tmpfs` or `fsync=off`.",
                        fix="Mount `--tmpfs /var/lib/postgresql/data:rw,size=1g` and pass `-c fsync=off -c synchronous_commit=off -c full_page_writes=off` in ephemeral CI service containers.",
                    )
                )

    # 5g. Vitest with low V8 heap cap in container runners
    if re.search(r"\bvitest\b", all_runs):
        node_opts = env_merged.get("NODE_OPTIONS")
        if node_opts:
            heap_match = re.search(r"--max-old-space-size=(\d+)", node_opts[0])
            if heap_match and int(heap_match.group(1)) <= 1536:
                findings.append(
                    Finding(
                        rule="vitest-low-heap-cap",
                        severity="medium",
                        file=wf.path,
                        line=node_opts[1],
                        job=job.job_id,
                        message=f"Job `{job.job_id}` caps `NODE_OPTIONS` heap at `--max-old-space-size={heap_match.group(1)}` while running `vitest`.",
                        fix="Drop the low `--max-old-space-size` cap and size Vitest `maxWorkers` to container RAM headroom instead.",
                    )
                )
        for step in job.steps:
            inline_heap = re.search(
                r"NODE_OPTIONS=[^\n]*--max-old-space-size=(\d+)",
                _active_shell_lines(step.run),
            )
            if inline_heap and int(inline_heap.group(1)) <= 1536:
                findings.append(
                    Finding(
                        rule="vitest-low-heap-cap",
                        severity="medium",
                        file=wf.path,
                        line=step.run_line or step.line,
                        job=job.job_id,
                        message=f"Job `{job.job_id}` sets inline `NODE_OPTIONS` heap cap `--max-old-space-size={inline_heap.group(1)}` for `vitest`.",
                        fix="Drop the tight `--max-old-space-size` cap and size Vitest `maxWorkers` to container RAM headroom instead.",
                    )
                )


# ---------------------------------------------------------------------------
# GitLab CI (`.gitlab-ci.yml`) Auditor — with recursive `include:` & `extends:`
# ---------------------------------------------------------------------------

_GITLAB_RESERVED = frozenset(
    {
        "default",
        "stages",
        "variables",
        "include",
        "workflow",
        "cache",
        "services",
        "image",
        "before_script",
        "after_script",
        "spec",
    }
)


def _extract_gitlab_includes(val: str, block_lines: list[str]) -> tuple[list[str], int]:
    """Return (local_include_paths, opaque_external_include_count)."""
    local_paths: list[str] = []
    opaque = 0

    if val:
        for item in _parse_inline_list(val):
            if item.startswith(("http://", "https://")):
                opaque += 1
            elif item:
                local_paths.append(item)
        return local_paths, opaque

    for raw in block_lines:
        s = _strip_comment(raw).strip()
        if not s:
            continue
        m_local = re.match(r"^(?:-\s+)?local\s*:\s*(.+)$", s)
        if m_local:
            local_paths.append(_unquote(m_local.group(1)))
            continue
        if re.match(r"^(?:-\s+)?(?:template|project|remote|component)\s*:", s):
            opaque += 1
            continue
        if s.startswith("- "):
            item = _unquote(s[2:].strip())
            if ":" in item:
                continue
            if item.startswith(("http://", "https://")):
                opaque += 1
            elif item:
                local_paths.append(item)
    return local_paths, opaque


def _parse_gitlab_extends(body: str) -> list[str]:
    """Extract `extends:` template names (string, inline list, or block list)."""
    lines = body.splitlines()
    for i, raw in enumerate(lines):
        cleaned = _strip_comment(raw).rstrip()
        m = re.match(r"^(\s*)extends\s*:\s*(.*)$", cleaned)
        if not m:
            continue
        base_ind = len(m.group(1))
        val = m.group(2).strip()
        if val:
            return _parse_inline_list(val)
        items: list[str] = []
        for j in range(i + 1, len(lines)):
            sc = _strip_comment(lines[j]).rstrip()
            if not sc.strip():
                continue
            if _indent(sc) <= base_ind:
                break
            st = sc.strip()
            if st.startswith("- "):
                items.append(_unquote(st[2:].strip()))
        return items
    return []


def audit_gitlab_ci(
    rel_path: str,
    text: str,
    *,
    repo_root: Path | None = None,
) -> tuple[list[Finding], list[str], int]:
    """Audit `.gitlab-ci.yml` recursively following local `include:` and `extends:` templates.

    Returns (findings, all_local_files_scanned, opaque_external_includes_count).
    """
    visited: set[str] = set()
    files_scanned: list[str] = []
    opaque_includes = 0

    stages: list[str] = []
    default_interruptible = False
    default_timeout = False
    global_cache = False
    global_vars: dict[str, tuple[str, int]] = {}
    templates: dict[str, dict[str, Any]] = {}
    jobs: dict[str, dict[str, Any]] = {}
    all_texts: list[str] = []

    def _load_file(cur_rel: str, cur_text: str) -> None:
        nonlocal default_interruptible, default_timeout, global_cache, opaque_includes
        norm = cur_rel.lstrip("/")
        if norm in visited:
            return
        visited.add(norm)
        files_scanned.append(norm)
        all_texts.append(cur_text)

        lines = cur_text.splitlines()
        n = len(lines)
        top_blocks: list[tuple[str, int, int, str]] = []
        for idx, raw in enumerate(lines):
            cleaned = _strip_comment(raw).rstrip()
            if not cleaned.strip():
                continue
            if _indent(cleaned) == 0:
                kv = _split_kv(cleaned)
                if kv:
                    top_blocks.append((kv[0], idx, -1, kv[1]))
        for i, (k, start, _, val) in enumerate(top_blocks):
            end = top_blocks[i + 1][1] if i + 1 < len(top_blocks) else n
            top_blocks[i] = (k, start, end, val)

        local_inc_paths: list[str] = []
        for key, start, end, val in top_blocks:
            chunk = lines[start + 1 : end]
            body = "\n".join(chunk)
            if key == "include":
                locs, opq = _extract_gitlab_includes(val, chunk)
                local_inc_paths.extend(locs)
                opaque_includes += opq
            elif key == "stages":
                for raw in chunk:
                    s = _strip_comment(raw).strip()
                    if s.startswith("- "):
                        st_name = _unquote(s[2:].strip())
                        if st_name not in stages:
                            stages.append(st_name)
            elif key == "default":
                if re.search(r"^\s*interruptible\s*:\s*true\b", body, re.M | re.I):
                    default_interruptible = True
                if re.search(r"^\s*timeout\s*:", body, re.M):
                    default_timeout = True
            elif key == "cache":
                global_cache = True
            elif key == "variables":
                for off, raw in enumerate(chunk, start=start + 2):
                    kv = _split_kv(_strip_comment(raw))
                    if kv:
                        global_vars[kv[0]] = (_unquote(kv[1]), off)
            elif key not in _GITLAB_RESERVED:
                entry = {
                    "file": norm,
                    "line": start + 1,
                    "body": body,
                    "lines": chunk,
                    "extends": _parse_gitlab_extends(body),
                }
                if key.startswith("."):
                    templates[key] = entry
                else:
                    jobs[key] = entry

        if repo_root is not None:
            for inc in local_inc_paths:
                rel_inc = inc.lstrip("/")
                if any(ch in rel_inc for ch in ("*", "?", "[")):
                    matches = sorted(glob.glob(str(repo_root / rel_inc), recursive=True))
                    for mp in matches:
                        p = Path(mp)
                        if p.is_file():
                            try:
                                r = p.resolve().relative_to(repo_root.resolve()).as_posix()
                            except ValueError:
                                continue
                            _load_file(r, p.read_text(encoding="utf-8", errors="ignore"))
                else:
                    p = (repo_root / rel_inc).resolve()
                    if p.is_file() and p.is_relative_to(repo_root.resolve()):
                        r = p.relative_to(repo_root.resolve()).as_posix()
                        _load_file(r, p.read_text(encoding="utf-8", errors="ignore"))

    _load_file(rel_path, text)

    findings: list[Finding] = []
    if not jobs:
        return findings, files_scanned, opaque_includes

    # Resolve `extends:` inheritance recursively (with cycle protection)
    def _effective_body(entry: dict[str, Any], stack: set[str] | None = None) -> str:
        seen = set(stack or ())
        parts: list[str] = []
        for parent_name in entry.get("extends", []):
            if parent_name in seen:
                continue
            parent = templates.get(parent_name) or jobs.get(parent_name)
            if parent is not None:
                seen.add(parent_name)
                parts.append(_effective_body(parent, seen))
        parts.append(entry["body"])
        return "\n".join(parts)

    resolved_bodies = {jname: _effective_body(jmeta) for jname, jmeta in jobs.items()}

    any_interruptible = default_interruptible or any(
        re.search(r"^\s*interruptible\s*:\s*true\b", b, re.M | re.I)
        for b in resolved_bodies.values()
    )
    if not any_interruptible:
        findings.append(
            Finding(
                rule="gitlab-missing-interruptible",
                severity="high",
                file=rel_path,
                line=1,
                job="(pipeline)",
                message="GitLab CI pipeline lacks `interruptible: true` (stale MR pipelines keep burning runners).",
                fix="Add `default: { interruptible: true }` and enable 'Auto-cancel redundant pipelines' in GitLab CI/CD settings.",
            )
        )

    stage_rank = {s: idx for idx, s in enumerate(stages)}
    frontend_build_stages: set[int] = set()
    has_rules_changes = any(re.search(r"^\s*changes\s*:", t, re.M) for t in all_texts)

    for jname, body in resolved_bodies.items():
        m_stage = re.search(r"^\s*stage\s*:\s*([^\s#]+)", body, re.M)
        jstage = _unquote(m_stage.group(1)) if m_stage else "test"
        if FRONTEND_BUILD_NAME_RE.search(jname) or (
            FRONTEND_BUILD_CMD_RE.search(body) and not BACKEND_CMD_RE.search(body)
        ):
            if jstage in stage_rank:
                frontend_build_stages.add(stage_rank[jstage])

    for jname, jmeta in jobs.items():
        body = resolved_bodies[jname]
        jfile = jmeta["file"]
        line = jmeta["line"]
        m_stage = re.search(r"^\s*stage\s*:\s*([^\s#]+)", body, re.M)
        jstage = _unquote(m_stage.group(1)) if m_stage else "test"
        has_needs = bool(re.search(r"^\s*needs\s*:", body, re.M))
        has_cache = global_cache or bool(re.search(r"^\s*cache\s*:", body, re.M))
        has_timeout = default_timeout or bool(re.search(r"^\s*timeout\s*:", body, re.M))
        has_parallel = bool(re.search(r"^\s*parallel\s*:", body, re.M))
        is_test_job = bool(TEST_CMD_RE.search(body))

        if (
            not has_needs
            and jstage in stage_rank
            and any(fs < stage_rank[jstage] for fs in frontend_build_stages)
            and (BACKEND_CMD_RE.search(body) or BACKEND_ONLY_NAME_RE.search(jname))
            and not WEB_OR_BROWSER_JOB_RE.search(jname)
            and not GATE_OR_RELEASE_JOB_RE.search(jname)
        ):
            findings.append(
                Finding(
                    rule="gitlab-serial-stage-blocks-core",
                    severity="high",
                    file=jfile,
                    line=line,
                    job=jname,
                    message=f"Core/backend job `{jname}` (stage `{jstage}`) waits on an earlier frontend build stage because it omits `needs:`.",
                    fix="Add `needs: []` so core/backend tests start immediately at t=0 in parallel with frontend builds.",
                )
            )

        if not has_cache and re.search(
            r"\b(?:pip3?\s+install|npm\s+(?:ci|install)|pnpm\s+install|yarn\s+install|cargo\s+(?:test|nextest|build)|go\s+test)\b",
            body,
        ):
            findings.append(
                Finding(
                    rule="gitlab-missing-cache",
                    severity="medium",
                    file=jfile,
                    line=line,
                    job=jname,
                    message=f"GitLab job `{jname}` installs dependencies or builds without `cache:` (directly or via `extends:`).",
                    fix="Add `cache: { key: { files: [<lockfile>] }, paths: [...] }` keyed on your lockfile hash.",
                )
            )

        if not has_timeout and (is_test_job or FRONTEND_BUILD_CMD_RE.search(body)):
            findings.append(
                Finding(
                    rule="gitlab-missing-timeout",
                    severity="low",
                    file=jfile,
                    line=line,
                    job=jname,
                    message=f"GitLab job `{jname}` omits `timeout:` (inherits project default, typically 60m).",
                    fix="Set `timeout: 15m` (or `default: { timeout: 15m }`) so hung jobs fail fast.",
                )
            )

        if re.search(r"\bplaywright\s+test\b", body) and not has_parallel and "--shard" not in body:
            findings.append(
                Finding(
                    rule="unsharded-playwright",
                    severity="medium",
                    file=jfile,
                    line=line,
                    job=jname,
                    message=f"Playwright job `{jname}` runs unsharded (no `parallel:` / `--shard`).",
                    fix="Set `parallel: 4` and run `npx playwright test --shard=$CI_NODE_INDEX/$CI_NODE_TOTAL`.",
                )
            )

        if is_test_job and re.search(r"^\s*allow_failure\s*:\s*true\b", body, re.M | re.I):
            findings.append(
                Finding(
                    rule="ci-masked-failure",
                    severity="high",
                    file=jfile,
                    line=line,
                    job=jname,
                    message=f"Test job `{jname}` sets `allow_failure: true`, masking test failures.",
                    fix="Remove `allow_failure: true` from test jobs; fix flaky tests instead of hiding failures.",
                )
            )
        for off, raw in enumerate(jmeta["lines"], start=line + 1):
            code = _strip_comment(raw)
            if TEST_CMD_RE.search(code) and MASKED_FAILURE_RE.search(code):
                findings.append(
                    Finding(
                        rule="ci-masked-failure",
                        severity="high",
                        file=jfile,
                        line=off,
                        job=jname,
                        message=f"Test command in `{jname}` swallows failure with `|| true` / `; true`.",
                        fix="Remove `|| true` so failing tests fail the pipeline.",
                    )
                )
                break

        if re.search(r"\bgo\s+test\b[^\n]*-count=1\b", body):
            findings.append(
                Finding(
                    rule="go-test-count-1",
                    severity="high",
                    file=jfile,
                    line=line,
                    job=jname,
                    message=f"Job `{jname}` passes `-count=1` to `go test`, busting `GOCACHE`.",
                    fix="Drop global `-count=1` so Go caches unchanged package test results.",
                )
            )
        if "sccache" in body.lower() or any("sccache" in v.lower() for v, _ in global_vars.values()):
            inc_val = global_vars.get("CARGO_INCREMENTAL", ("", 0))[0]
            if inc_val.strip().lower() in {"1", "true"} or re.search(r"CARGO_INCREMENTAL\s*[:=]\s*['\"]?1", body):
                findings.append(
                    Finding(
                        rule="cargo-incremental-with-sccache",
                        severity="high",
                        file=jfile,
                        line=line,
                        job=jname,
                        message=f"Job `{jname}` sets `CARGO_INCREMENTAL=1` alongside `sccache`.",
                        fix="Set `CARGO_INCREMENTAL: '0'` whenever `sccache` is enabled.",
                    )
                )

    if len(jobs) >= 3 and not has_rules_changes:
        findings.append(
            Finding(
                rule="missing-paths-filter",
                severity="medium",
                file=rel_path,
                line=1,
                job="(pipeline)",
                message=f"Multi-job GitLab pipeline ({len(jobs)} jobs) has no `rules:changes:` path filter.",
                fix="Add `rules: - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH` and `- changes: [...]` so docs/single-surface MRs skip unrelated jobs.",
            )
        )

    return findings, files_scanned, opaque_includes


# ---------------------------------------------------------------------------
# Dockerfile Layer Order & BuildKit Cache Auditor
# ---------------------------------------------------------------------------

_DOCKER_BROAD_COPY_RE = re.compile(
    r"^(?:COPY|ADD)\s+(?:--[^\s]+\s+)*(?:\.(?:/|\s)|\./\s)", re.I
)
_DOCKER_DEPS_INSTALL_RE = re.compile(
    r"\b(?:pip3?\s+install|uv\s+(?:sync|pip\s+install)|npm\s+(?:ci|install)|pnpm\s+install|yarn\s+install|bun\s+install|go\s+mod\s+download|cargo\s+(?:fetch|build)|apt-get\s+install|apk\s+add|bundle\s+install|composer\s+install)\b",
    re.I,
)
_DOCKER_CACHEABLE_INSTALL_RE = re.compile(
    r"\b(?:pip3?\s+install|uv\s+(?:sync|pip\s+install)|npm\s+(?:ci|install)|pnpm\s+install|yarn\s+install|bun\s+install|go\s+mod\s+download|cargo\s+build|apt-get\s+install)\b",
    re.I,
)


def _join_dockerfile_continuations(text: str) -> list[tuple[int, str]]:
    out: list[tuple[int, str]] = []
    buf: list[str] = []
    start_ln = 0
    for idx, raw in enumerate(text.splitlines(), start=1):
        stripped = raw.strip()
        if not buf:
            if not stripped or stripped.startswith("#"):
                continue
            start_ln = idx
        if stripped.startswith("#"):
            continue
        if stripped.endswith("\\"):
            buf.append(stripped[:-1].rstrip())
        else:
            buf.append(stripped)
            out.append((start_ln, " ".join(buf)))
            buf = []
    if buf:
        out.append((start_ln, " ".join(buf)))
    return out


def audit_dockerfile(rel_path: str, text: str, *, has_dockerignore: bool) -> list[Finding]:
    findings: list[Finding] = []
    instructions = _join_dockerfile_continuations(text)
    if not instructions:
        return findings

    broad_copy_line: int | None = None
    any_broad_copy = False
    reported_copy_before_deps = False
    reported_missing_mount = False

    for lineno, inst in instructions:
        upper_head = inst.split(None, 1)[0].upper() if inst.split() else ""
        if upper_head == "FROM":
            broad_copy_line = None
            reported_copy_before_deps = False
            continue

        if upper_head in {"COPY", "ADD"}:
            if "--from=" not in inst.lower() and _DOCKER_BROAD_COPY_RE.match(inst):
                any_broad_copy = True
                if broad_copy_line is None:
                    broad_copy_line = lineno
            continue

        if upper_head == "RUN":
            if (
                broad_copy_line is not None
                and not reported_copy_before_deps
                and _DOCKER_DEPS_INSTALL_RE.search(inst)
                and not re.search(r"\b(?:pip3?|uv)\s+install\b[^\n]*\s(?:-e\s+)?\.(?:\s|$)", inst)
            ):
                reported_copy_before_deps = True
                findings.append(
                    Finding(
                        rule="dockerfile-copy-before-deps",
                        severity="high",
                        file=rel_path,
                        line=broad_copy_line,
                        job="(dockerfile)",
                        message=f"`COPY . .` (line {broad_copy_line}) runs before dependency install (line {lineno}), busting Docker layer cache on every source edit.",
                        fix="Copy only manifest/lockfiles (`pyproject.toml`/`uv.lock`, `package.json`/`pnpm-lock.yaml`, `go.mod`/`go.sum`, `Cargo.toml`/`Cargo.lock`) first, install dependencies, and `COPY . .` afterward.",
                    )
                )

            if (
                not reported_missing_mount
                and _DOCKER_CACHEABLE_INSTALL_RE.search(inst)
                and "--mount=type=cache" not in inst
            ):
                reported_missing_mount = True
                findings.append(
                    Finding(
                        rule="dockerfile-missing-cache-mount",
                        severity="low",
                        file=rel_path,
                        line=lineno,
                        job="(dockerfile)",
                        message="Dependency install `RUN` layer lacks a BuildKit `--mount=type=cache` mount.",
                        fix=(
                            "Add a service-scoped BuildKit cache mount such as "
                            "`RUN --mount=type=cache,id=<service>-<pkg>,target=/root/.cache/uv` "
                            "(or `/root/.cache/pip`, `/root/.local/share/pnpm/store`, `/go/pkg/mod`, `/var/cache/apt`) "
                            "for fast incremental Docker builds. Note: many PaaS and multi-service deploy environments "
                            "require unique per-service `id=` values to avoid cross-service cache collisions or rejected mounts."
                        ),
                    )
                )

    if any_broad_copy and not has_dockerignore:
        findings.append(
            Finding(
                rule="dockerfile-missing-dockerignore",
                severity="medium",
                file=rel_path,
                line=1,
                job="(dockerfile)",
                message="Dockerfile runs `COPY .` without a `.dockerignore` file (sends `.git/`, `node_modules/`, `.venv/`, `target/` into build context).",
                fix="Add a `.dockerignore` excluding `.git`, `node_modules`, `.venv`, `target`, `dist`, and test artifacts.",
            )
        )

    return findings


def _discover_dockerfiles(root: Path) -> list[Path]:
    found: list[Path] = []
    root_parts = len(root.parts)
    for dirpath, dirnames, filenames in os.walk(root):
        cur = Path(dirpath)
        depth = len(cur.parts) - root_parts
        dirnames[:] = sorted(d for d in dirnames if d not in IGNORE_DIRS and depth < 2)
        for fname in sorted(filenames):
            low = fname.lower()
            if low == "dockerfile" or low.startswith("dockerfile.") or low.endswith(".dockerfile"):
                found.append(cur / fname)
    return found


# ---------------------------------------------------------------------------
# Repository Audit Entrypoint
# ---------------------------------------------------------------------------

def audit_repo(root: Path) -> dict[str, Any]:
    started = time.perf_counter()
    root = root.resolve()
    workflows_dir = root / ".github" / "workflows"

    workflow_files: list[Path] = []
    if workflows_dir.is_dir():
        workflow_files = sorted(
            p
            for p in workflows_dir.iterdir()
            if p.is_file() and p.suffix.lower() in {".yml", ".yaml"}
        )

    composite_actions = _load_composite_actions(root)
    parsed_workflows: dict[str, WorkflowInfo] = {}
    scanned: list[str] = []
    for wf_path in workflow_files:
        rel = wf_path.relative_to(root).as_posix()
        scanned.append(rel)
        text = wf_path.read_text(encoding="utf-8", errors="ignore")
        parsed_workflows[rel] = parse_workflow(rel, text)

    findings: list[Finding] = []
    for rel, wf_info in parsed_workflows.items():
        findings.extend(
            audit_workflow(
                wf_info,
                all_workflows=parsed_workflows,
                composite_actions=composite_actions,
            )
        )

    # GitLab CI support (recursively follows local `include:` and `extends:`)
    gitlab_scanned: list[str] = []
    gitlab_opaque_includes = 0
    for gl_name in (".gitlab-ci.yml", ".gitlab-ci.yaml"):
        gl_path = root / gl_name
        if gl_path.is_file():
            rel = gl_path.relative_to(root).as_posix()
            gl_findings, gl_files, opq = audit_gitlab_ci(
                rel,
                gl_path.read_text(encoding="utf-8", errors="ignore"),
                repo_root=root,
            )
            findings.extend(gl_findings)
            gitlab_scanned.extend(gl_files)
            gitlab_opaque_includes += opq
            scanned.extend(gl_files)

    # Dockerfile support
    dockerfiles_scanned: list[str] = []
    has_root_dockerignore = (root / ".dockerignore").is_file()
    for df_path in _discover_dockerfiles(root):
        rel = df_path.relative_to(root).as_posix()
        dockerfiles_scanned.append(rel)
        local_ignore = has_root_dockerignore or (df_path.parent / ".dockerignore").is_file()
        findings.extend(
            audit_dockerfile(
                rel,
                df_path.read_text(encoding="utf-8", errors="ignore"),
                has_dockerignore=local_ignore,
            )
        )

    severity_rank = {"high": 0, "medium": 1, "low": 2}
    findings.sort(key=lambda f: (severity_rank.get(f.severity, 9), f.file, f.line, f.rule))

    elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)
    return {
        "root": str(root),
        "workflows_scanned": scanned,
        "composite_actions_resolved": sorted(composite_actions.keys()),
        "gitlab_ci_scanned": gitlab_scanned,
        "gitlab_opaque_includes": gitlab_opaque_includes,
        "dockerfiles_scanned": dockerfiles_scanned,
        "finding_count": len(findings),
        "findings": [asdict(f) for f in findings],
        "elapsed_ms": elapsed_ms,
    }


def format_report(data: dict[str, Any]) -> str:
    lines: list[str] = []
    lines.append(f"Greenlight CI Audit ({data['elapsed_ms']}ms)")
    lines.append(f"Target: {data['root']}")
    scanned = data["workflows_scanned"]
    dockerfiles = data.get("dockerfiles_scanned", [])
    if not scanned and not dockerfiles:
        lines.append("No GitHub Actions workflows, GitLab CI configs, or Dockerfiles found.")
        return "\n".join(lines)

    if scanned:
        lines.append(f"Workflows scanned: {len(scanned)} ({', '.join(scanned[:8])}{'...' if len(scanned) > 8 else ''})")
    if data.get("gitlab_opaque_includes", 0) > 0:
        lines.append(
            f"Note: {data['gitlab_opaque_includes']} external/remote GitLab `include:` entries could not be resolved locally."
        )
    if dockerfiles:
        lines.append(f"Dockerfiles scanned: {len(dockerfiles)} ({', '.join(dockerfiles)})")
    findings = data["findings"]
    if not findings:
        lines.append("PASS: 0 CI bottlenecks found.")
        return "\n".join(lines)

    lines.append(f"Findings: {len(findings)}")
    lines.append("")
    for f in findings:
        lines.append(
            f"[{f['severity'].upper()}] [{f['rule']}] {f['file']}:{f['line']} (job: {f['job']})"
        )
        lines.append(f"  Issue: {f['message']}")
        lines.append(f"  Fix:   {f['fix']}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Audit GitHub Actions, GitLab CI, and Dockerfiles for high-signal CI bottlenecks."
    )
    parser.add_argument(
        "path",
        nargs="?",
        default=".",
        help="Target repository directory (default: current directory).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON output.",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit with code 1 if any findings are reported.",
    )
    args = parser.parse_args(argv)

    target = Path(args.path)
    if not target.is_dir():
        print(f"error: target directory not found: {target}", file=sys.stderr)
        return 2

    data = audit_repo(target)
    if args.json:
        print(json.dumps(data, indent=2))
    else:
        print(format_report(data))

    if args.strict and data["finding_count"] > 0:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
