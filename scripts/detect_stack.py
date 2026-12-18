#!/usr/bin/env python3
"""Zero-dependency stack, toolchain, CI & affected-test detector for Greenlight.

Usage:
    python scripts/detect_stack.py [path] [--json]
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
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
        "target",
        "dist",
        "build",
        "out",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".next",
        ".nuxt",
        ".turbo",
        ".tox",
        ".nox",
        ".gradle",
        "vendor",
        ".idea",
        ".vscode",
        "coverage",
        "htmlcov",
    }
)

MAX_DEPTH = 4
MAX_READ_BYTES = 512 * 1024

STACK_ORDER = (
    "python",
    "typescript-js",
    "playwright",
    "go",
    "rust",
    "jvm-spring",
)

PYTHON_FILES = frozenset(
    {
        "pyproject.toml",
        "pytest.ini",
        "setup.py",
        "setup.cfg",
        "requirements.txt",
        "requirements-dev.txt",
        "pipfile",
        "uv.lock",
        "poetry.lock",
        "conftest.py",
        "tox.ini",
    }
)

TS_JS_EXACT = frozenset(
    {
        "package.json",
        "tsconfig.json",
        "bun.lock",
        "bun.lockb",
        "bunfig.toml",
        "pnpm-lock.yaml",
        "pnpm-workspace.yaml",
        "yarn.lock",
        "package-lock.json",
        "turbo.json",
        "nx.json",
        ".oxlintrc.json",
    }
)

TS_JS_PREFIXES = (
    "vitest.config.",
    "vite.config.",
    "jest.config.",
    "next.config.",
)

PLAYWRIGHT_PREFIX = "playwright.config."

GO_FILES = frozenset({"go.mod", "go.work"})

RUST_FILES = frozenset({"cargo.toml"})

JVM_FILES = frozenset(
    {
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
        "settings.gradle",
        "settings.gradle.kts",
    }
)

COMPOSE_RE = re.compile(r"^(?:docker-)?compose(?:\.[a-z0-9_-]+)?\.ya?ml$", re.I)
JS_TS_TEST_FILE_RE = re.compile(
    r"(?:(?:\.(?:test|spec)|[-_]test)\.(?:[cm]?[tj]sx?)$|^test(?:[-_].+)?\.(?:[cm]?[tj]sx?)$)",
    re.I,
)
JS_TS_EXTS = frozenset({".js", ".mjs", ".cjs", ".ts", ".mts", ".cts"})
NODE_TEST_IMPORT_RE = re.compile(
    r"""(?:\bfrom\s+['"]node:test['"]|\brequire\s*\(\s*['"]node:test['"]\s*\)|\bimport\s*\(\s*['"]node:test['"]\s*\))"""
)
NODE_TEST_CLI_RE = re.compile(r"\bnode\b[^\"'\n;|&]*\s--test\b")

TEXT_INSPECT_EXACT = frozenset(
    {
        "pyproject.toml",
        "pytest.ini",
        "setup.cfg",
        "requirements.txt",
        "requirements-dev.txt",
        "package.json",
        "go.mod",
        "cargo.toml",
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
        "ruff.toml",
        ".ruff.toml",
        "nextest.toml",
        "bunfig.toml",
    }
)


def _rel(root: Path, path: Path) -> str:
    return path.relative_to(root).as_posix()


def _safe_read(path: Path) -> str:
    try:
        if path.stat().st_size > MAX_READ_BYTES:
            return ""
        return path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ""


def _add_unique(bucket: list[str], value: str) -> None:
    if value not in bucket:
        bucket.append(value)


def detect_repo(root: Path) -> dict[str, Any]:
    started = time.perf_counter()
    root = root.resolve()

    stack_evidence: dict[str, list[str]] = {name: [] for name in STACK_ORDER}
    db_evidence: dict[str, list[str]] = {}
    runner_evidence: dict[str, list[str]] = {}
    ci_workflows: list[str] = []
    gitlab_ci_files: list[str] = []
    dockerfiles: list[str] = []

    def add_db(kind: str, rel_path: str) -> None:
        db_evidence.setdefault(kind, [])
        _add_unique(db_evidence[kind], rel_path)

    def add_runner(kind: str, rel_path: str) -> None:
        runner_evidence.setdefault(kind, [])
        _add_unique(runner_evidence[kind], rel_path)

    # Scan GitHub Actions workflows explicitly
    workflows_dir = root / ".github" / "workflows"
    workflow_texts: list[tuple[str, str]] = []
    if workflows_dir.is_dir():
        for wf in sorted(workflows_dir.iterdir()):
            if wf.is_file() and wf.suffix.lower() in {".yml", ".yaml"}:
                rel_wf = _rel(root, wf)
                ci_workflows.append(rel_wf)
                workflow_texts.append((rel_wf, _safe_read(wf)))

    # Scan GitLab CI explicitly
    for gl_name in (".gitlab-ci.yml", ".gitlab-ci.yaml"):
        gl_path = root / gl_name
        if gl_path.is_file():
            rel_gl = _rel(root, gl_path)
            gitlab_ci_files.append(rel_gl)
            ci_workflows.append(rel_gl)
            workflow_texts.append((rel_gl, _safe_read(gl_path)))

    # Check .config/nextest.toml explicitly
    nextest_cfg = root / ".config" / "nextest.toml"
    if nextest_cfg.is_file():
        add_runner("nextest", _rel(root, nextest_cfg))
        _add_unique(stack_evidence["rust"], _rel(root, nextest_cfg))

    # Walk repository with bounded depth and ignored directories
    root_parts = len(root.parts)
    node_test_files_checked = 0
    for dirpath, dirnames, filenames in os.walk(root):
        current = Path(dirpath)
        depth = len(current.parts) - root_parts
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d not in IGNORE_DIRS and (depth < MAX_DEPTH)
        )
        in_test_dir = any(
            part.lower() in {"test", "tests"}
            for part in current.relative_to(root).parts
        )

        for fname in sorted(filenames):
            lower = fname.lower()
            fpath = current / fname
            rel_path = _rel(root, fpath)

            if lower == "dockerfile" or lower.startswith("dockerfile.") or lower.endswith(".dockerfile"):
                if depth <= 2:
                    _add_unique(dockerfiles, rel_path)
                    add_db("docker", rel_path)

            if lower in PYTHON_FILES:
                _add_unique(stack_evidence["python"], rel_path)
                if lower == "uv.lock":
                    add_runner("uv", rel_path)
                elif lower in {"pytest.ini", "conftest.py"}:
                    add_runner("pytest", rel_path)

            if lower in TS_JS_EXACT or lower.startswith(TS_JS_PREFIXES):
                _add_unique(stack_evidence["typescript-js"], rel_path)
                if lower.startswith("vitest.config."):
                    add_runner("vitest", rel_path)
                elif lower in {"bun.lock", "bun.lockb", "bunfig.toml"}:
                    add_runner("bun", rel_path)
                elif lower == ".oxlintrc.json":
                    add_runner("oxlint", rel_path)
                elif lower == "turbo.json":
                    add_runner("turbo", rel_path)
                elif lower == "nx.json":
                    add_runner("nx", rel_path)
                elif lower in {"pnpm-lock.yaml", "pnpm-workspace.yaml"}:
                    add_runner("pnpm", rel_path)
                elif lower.startswith("jest.config."):
                    add_runner("jest", rel_path)

            if lower.startswith(PLAYWRIGHT_PREFIX):
                _add_unique(stack_evidence["playwright"], rel_path)

            if lower in GO_FILES:
                _add_unique(stack_evidence["go"], rel_path)

            if lower in RUST_FILES:
                _add_unique(stack_evidence["rust"], rel_path)

            if lower in JVM_FILES:
                _add_unique(stack_evidence["jvm-spring"], rel_path)

            if lower in {"ruff.toml", ".ruff.toml"}:
                _add_unique(stack_evidence["python"], rel_path)
                add_runner("ruff", rel_path)

            if lower in {".golangci.yml", ".golangci.yaml"}:
                _add_unique(stack_evidence["go"], rel_path)
                add_runner("golangci-lint", rel_path)

            if COMPOSE_RE.match(fname):
                add_db("docker-compose", rel_path)
                _inspect_text(
                    rel_path,
                    _safe_read(fpath),
                    stack_evidence,
                    add_db,
                    add_runner,
                    is_compose=True,
                )
                continue

            if lower in TEXT_INSPECT_EXACT or (
                lower.startswith("requirements") and lower.endswith(".txt")
            ):
                _inspect_text(
                    rel_path,
                    _safe_read(fpath),
                    stack_evidence,
                    add_db,
                    add_runner,
                    is_compose=False,
                )
            elif (
                node_test_files_checked < 40
                and len(runner_evidence.get("node_test", [])) < 6
                and (
                    JS_TS_TEST_FILE_RE.search(fname) is not None
                    or (in_test_dir and fpath.suffix.lower() in JS_TS_EXTS)
                )
            ):
                node_test_files_checked += 1
                test_text = _safe_read(fpath)
                if test_text and NODE_TEST_IMPORT_RE.search(test_text):
                    add_runner("node_test", rel_path)
                    _add_unique(stack_evidence["typescript-js"], rel_path)

    for rel_wf, text in workflow_texts:
        _inspect_workflow_text(rel_wf, text, add_db, add_runner, stack_evidence)

    detected_stacks = {
        name: files for name, files in stack_evidence.items() if files
    }

    references = _build_references(detected_stacks, ci_workflows, gitlab_ci_files)
    baseline_commands = _build_baseline_commands(
        detected_stacks, runner_evidence, stack_evidence
    )

    elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)
    return {
        "root": str(root),
        "stacks": detected_stacks,
        "db_and_containers": dict(sorted(db_evidence.items())),
        "runners": dict(sorted(runner_evidence.items())),
        "ci_workflows": ci_workflows,
        "gitlab_ci": gitlab_ci_files,
        "dockerfiles": dockerfiles,
        "references_to_load": references,
        "baseline_commands": baseline_commands,
        "elapsed_ms": elapsed_ms,
    }


_TOML_DESCRIPTION_RE = re.compile(
    r'''(?ms)^[ \t]*description[ \t]*=[ \t]*(?:"""[\s\S]*?"""|\'\'\'[\s\S]*?\'\'\'|"(?:\\.|[^"\\\n])*"|'[^'\n]*')'''
)
_TOML_KEYWORDS_RE = re.compile(
    r"""(?ms)^[ \t]*keywords[ \t]*=[ \t]*\[(?:[ \t\r\n,]|"(?:\\.|[^"\\\n])*"|'[^'\n]*'|#[^\n]*)*\]"""
)
_JSON_KEYWORDS_RE = re.compile(
    r"""(?s)"keywords"\s*:\s*\[(?:[\s,]|"(?:\\.|[^"\\])*")*\]"""
)
_JSON_DESCRIPTION_RE = re.compile(r'"description"\s*:\s*"(?:\\.|[^"\\])*"')


def _strip_manifest_metadata(rel_path: str, text: str) -> str:
    lower_path = rel_path.lower()
    if lower_path.endswith(".toml"):
        # Strip description first (including multi-line """...""") before keywords array
        text = _TOML_DESCRIPTION_RE.sub("", text)
        text = _TOML_KEYWORDS_RE.sub("", text)
    elif lower_path.endswith("package.json"):
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict):
                parsed.pop("description", None)
                parsed.pop("keywords", None)
                return json.dumps(parsed)
        except ValueError:
            pass
        text = _JSON_DESCRIPTION_RE.sub("", text)
        text = _JSON_KEYWORDS_RE.sub("", text)
    return text


def _inspect_text(
    rel_path: str,
    text: str,
    stack_evidence: dict[str, list[str]],
    add_db: Any,
    add_runner: Any,
    *,
    is_compose: bool,
) -> None:
    if not text:
        return
    if not is_compose:
        text = _strip_manifest_metadata(rel_path, text)
    low = text.lower()

    if re.search(r"\b(?:postgres(?:ql)?|psycopg2?|asyncpg|pgx|pg-pool)\b", low):
        add_db("postgres", rel_path)
    if re.search(r"\bduckdb\b", low):
        add_db("duckdb", rel_path)
    if re.search(r"\b(?:sqlite3?|aiosqlite|better-sqlite3|rusqlite)\b", low):
        add_db("sqlite", rel_path)
    if re.search(r"\btestcontainers\b", low):
        add_db("testcontainers", rel_path)

    if is_compose:
        return

    if re.search(r"(?:@playwright/test|pytest-playwright|\bplaywright\b)", low):
        _add_unique(stack_evidence["playwright"], rel_path)

    if re.search(r"(?:\[tool\.uv\]|\buv\b)", low) and rel_path.endswith(
        ("pyproject.toml", "requirements.txt", "requirements-dev.txt")
    ):
        if "[tool.uv]" in low or re.search(r"(?m)^\s*uv(?:[=<>!~\s]|$)", low):
            add_runner("uv", rel_path)
    if re.search(r"\bpytest-testmon\b", low):
        add_runner("pytest-testmon", rel_path)
    if re.search(r"(?:\[tool\.ruff\]|\"ruff\"|'ruff'|\bruff\b)", low) and (
        rel_path.endswith(("pyproject.toml", "ruff.toml", ".ruff.toml"))
        or "requirements" in rel_path.lower()
    ):
        add_runner("ruff", rel_path)
    if re.search(r"(?:\[tool\.pytest|\bpytest\b)", low) and (
        rel_path.endswith(("pyproject.toml", "pytest.ini", "setup.cfg"))
        or "requirements" in rel_path.lower()
    ):
        add_runner("pytest", rel_path)
    if re.search(r"\boxlint\b", low):
        add_runner("oxlint", rel_path)
    if re.search(r"(?:@typescript/native-preview|\btsgo\b)", low):
        add_runner("tsgo", rel_path)
    if re.search(r"\bvitest\b", low) and rel_path.endswith("package.json"):
        add_runner("vitest", rel_path)
    if re.search(r"\bjest\b", low) and rel_path.endswith("package.json"):
        add_runner("jest", rel_path)
    if NODE_TEST_CLI_RE.search(low) and rel_path.endswith("package.json"):
        add_runner("node_test", rel_path)
    if re.search(r"\bnextest\b", low):
        add_runner("nextest", rel_path)
    if re.search(r"\bgotestsum\b", low):
        add_runner("gotestsum", rel_path)


def _inspect_workflow_text(
    rel_wf: str,
    text: str,
    add_db: Any,
    add_runner: Any,
    stack_evidence: dict[str, list[str]],
) -> None:
    if not text:
        return
    low = text.lower()
    if "setup-uv" in low or re.search(r"\buv\s+(?:sync|run|pip)\b", low):
        add_runner("uv", rel_wf)
    if re.search(r"\bruff\b", low):
        add_runner("ruff", rel_wf)
    if re.search(r"\boxlint\b", low):
        add_runner("oxlint", rel_wf)
    if re.search(r"\btsgo\b", low):
        add_runner("tsgo", rel_wf)
    if re.search(r"\bcargo[\s-]+nextest\b|\binstall-nextest\b", low):
        add_runner("nextest", rel_wf)
    if re.search(r"\bgotestsum\b", low):
        add_runner("gotestsum", rel_wf)
    if re.search(r"\bgolangci-lint\b", low):
        add_runner("golangci-lint", rel_wf)
    if re.search(r"\bnode\b[^\n;|&]*\s--test\b", low):
        add_runner("node_test", rel_wf)
    if re.search(r"\bplaywright\s+(?:install|test)\b", low):
        _add_unique(stack_evidence["playwright"], rel_wf)
    if re.search(r"\bpostgres(?::\d+|\b)", low):
        add_db("postgres", rel_wf)
    if re.search(r"\btestcontainers\b", low):
        add_db("testcontainers", rel_wf)


def _build_references(
    detected_stacks: dict[str, list[str]],
    ci_workflows: list[str],
    gitlab_ci_files: list[str],
) -> list[str]:
    refs: list[str] = []
    stack_map = {
        "python": "skills/test-speed-audit/references/stacks/python-pytest-db.md",
        "typescript-js": "skills/test-speed-audit/references/stacks/js-vitest-bun.md",
        "playwright": "skills/test-speed-audit/references/stacks/playwright-e2e.md",
        "go": "skills/test-speed-audit/references/stacks/go-test.md",
        "rust": "skills/test-speed-audit/references/stacks/rust-nextest.md",
        "jvm-spring": "skills/ci-turbo/SKILL.md (JVM/Spring Boot Cheat Sheet)",
    }
    for stack in STACK_ORDER:
        if stack in detected_stacks:
            _add_unique(refs, stack_map[stack])
    if detected_stacks:
        _add_unique(
            refs, "skills/test-speed-audit/references/pitfalls-and-guardrails.md"
        )
    has_gha = any(w.startswith(".github/workflows/") for w in ci_workflows)
    if has_gha:
        _add_unique(refs, "skills/ci-turbo/references/github-actions-patterns.md")
    if gitlab_ci_files:
        _add_unique(refs, "skills/ci-turbo/references/gitlab-ci-patterns.md")
    if "jvm-spring" in detected_stacks or ci_workflows:
        _add_unique(refs, "skills/ci-turbo/references/runtimes-bun-uv-runners.md")
    return refs


def _build_baseline_commands(
    detected_stacks: dict[str, list[str]],
    runners: dict[str, list[str]],
    stack_evidence: dict[str, list[str]],
) -> dict[str, dict[str, str]]:
    cmds: dict[str, dict[str, str]] = {}

    if "python" in detected_stacks:
        prefix = "uv run " if "uv" in runners else ""
        cmds["python"] = {
            "baseline": f"{prefix}pytest --durations=25 --durations-min=0.5",
            "deep_profile": f"{prefix}python -m cProfile -s cumtime -m pytest -n0 <slow_file>",
            "affected_pr": f"{prefix}pytest --testmon",
        }

    if "typescript-js" in detected_stacks:
        if "turbo" in runners:
            affected = "npx turbo run test --affected"
        elif "nx" in runners:
            affected = "npx nx affected -t test"
        elif "jest" in runners and "vitest" not in runners:
            affected = "npx jest --changedSince=origin/main"
        else:
            affected = "npx vitest run --changed=origin/main"

        if "bun" in runners and "vitest" not in runners:
            cmds["typescript-js"] = {
                "baseline": "bun test",
                "deep_profile": "bun test --timeout 10000 <slow_file>",
                "affected_pr": affected,
            }
        elif (
            "node_test" in runners
            and "vitest" not in runners
            and "jest" not in runners
        ):
            node_affected = (
                affected
                if ("turbo" in runners or "nx" in runners)
                else "node --test <changed_test_files>"
            )
            cmds["typescript-js"] = {
                "baseline": "node --test --test-reporter=spec",
                "deep_profile": "node --cpu-prof --test <slow_file>",
                "affected_pr": node_affected,
            }
        else:
            cmds["typescript-js"] = {
                "baseline": "npx vitest run --reporter=verbose",
                "deep_profile": "npx vitest run --cpu-prof",
                "affected_pr": affected,
            }

    if "playwright" in detected_stacks:
        has_pw_config = any(
            Path(p).name.lower().startswith(PLAYWRIGHT_PREFIX)
            for p in stack_evidence.get("playwright", [])
        )
        if "python" in detected_stacks and not has_pw_config:
            prefix = "uv run " if "uv" in runners else ""
            cmds["playwright"] = {
                "baseline": f"{prefix}pytest -m web --durations=20",
                "deep_profile": f"{prefix}pytest -m web --tracing=on -n0 <slow_test>",
                "affected_pr": f"{prefix}pytest -m web --testmon",
            }
        else:
            cmds["playwright"] = {
                "baseline": "npx playwright test --reporter=list",
                "deep_profile": "npx playwright test --trace=on",
                "affected_pr": "npx playwright test --only-changed=origin/main",
            }

    if "go" in detected_stacks:
        base = (
            "gotestsum --format testname -- -v ./..."
            if "gotestsum" in runners
            else "go test -json ./..."
        )
        cmds["go"] = {
            "baseline": base,
            "deep_profile": "go test -cpuprofile=cpu.out -memprofile=mem.out ./...",
            "affected_pr": "go test ./...  # with GOCACHE warm (drop -count=1) to skip unchanged packages",
        }

    if "rust" in detected_stacks:
        base = (
            "cargo nextest run --status-level=slow"
            if "nextest" in runners
            else "cargo test -- --report-time"
        )
        cmds["rust"] = {
            "baseline": base,
            "deep_profile": "cargo build --tests --timings",
            "affected_pr": "cargo nextest run -E 'rdeps(package(<changed_crate>))'",
        }

    if "jvm-spring" in detected_stacks:
        jvm_files = [Path(p).name.lower() for p in detected_stacks["jvm-spring"]]
        is_gradle = any("gradle" in name for name in jvm_files)
        cmds["jvm-spring"] = {
            "baseline": "./gradlew test --info --profile"
            if is_gradle
            else "./mvnw test",
            "deep_profile": (
                "./gradlew test -Dlogging.level.org.springframework.test.context.cache=DEBUG"
                if is_gradle
                else "./mvnw test -Dlogging.level.org.springframework.test.context.cache=DEBUG"
            ),
            "affected_pr": "./gradlew test --build-cache --parallel"
            if is_gradle
            else "./mvnw test -pl <changed-module> -amd",
        }

    return cmds


def format_report(data: dict[str, Any]) -> str:
    lines: list[str] = []
    lines.append(f"Greenlight Stack Detection ({data['elapsed_ms']}ms)")
    lines.append(f"Target: {data['root']}")
    lines.append("")

    stacks = data["stacks"]
    if stacks:
        lines.append("Detected Stacks:")
        for name, files in stacks.items():
            sample = ", ".join(files[:6])
            more = f" (+{len(files) - 6} more)" if len(files) > 6 else ""
            lines.append(f"  - {name}: {sample}{more}")
    else:
        lines.append("Detected Stacks: none (no recognized manifest files found)")

    dbs = data["db_and_containers"]
    if dbs:
        lines.append("")
        lines.append("DB / Container Clues:")
        for name, files in dbs.items():
            lines.append(f"  - {name}: {', '.join(files[:4])}")

    runners = data["runners"]
    if runners:
        lines.append("")
        lines.append("Detected Runners & Toolchains:")
        for name, files in runners.items():
            lines.append(f"  - {name}: {', '.join(files[:4])}")

    workflows = data["ci_workflows"]
    if workflows:
        lines.append("")
        lines.append(f"CI Workflows ({len(workflows)}):")
        for wf in workflows:
            lines.append(f"  - {wf}")
        lines.append("  -> Next: run `python scripts/audit_ci.py <path>` & `python scripts/ci_history.py <path>`")

    if data["baseline_commands"]:
        lines.append("")
        lines.append("Baseline, Deep Profile & Affected-Only Commands:")
        for stack, cmd_map in data["baseline_commands"].items():
            lines.append(f"  - {stack}:")
            lines.append(f"      baseline:     {cmd_map['baseline']}")
            lines.append(f"      deep profile: {cmd_map['deep_profile']}")
            if "affected_pr" in cmd_map:
                lines.append(f"      affected PR:  {cmd_map['affected_pr']}")

    if data["references_to_load"]:
        lines.append("")
        lines.append("Playbook References to Load:")
        for ref in data["references_to_load"]:
            lines.append(f"  - {ref}")

    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Detect stacks, DBs, runners, CI workflows, and profiling/affected commands for a repo."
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
    args = parser.parse_args(argv)

    target = Path(args.path)
    if not target.is_dir():
        print(f"error: target directory not found: {target}", file=sys.stderr)
        return 2

    data = detect_repo(target)
    if args.json:
        print(json.dumps(data, indent=2))
    else:
        print(format_report(data))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
