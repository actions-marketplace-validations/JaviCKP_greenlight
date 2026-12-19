"""Zero-dependency self-test suite for the Greenlight Agent Plugin."""

from __future__ import annotations

import importlib.util
import io
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
import zipfile
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import audit_ci  # noqa: E402
import audit_tests  # noqa: E402
import ci_history  # noqa: E402
import detect_stack  # noqa: E402
import greenlight  # noqa: E402
import guardrail_hook  # noqa: E402
import verify_integrity  # noqa: E402

EXPECTED_REPO_URL = "https://github.com/JaviCKP/greenlight"


def _parse_frontmatter(text: str) -> dict[str, str]:
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        raise AssertionError("Missing opening YAML frontmatter delimiter '---'")
    end_idx = None
    for idx in range(1, len(lines)):
        if lines[idx].strip() == "---":
            end_idx = idx
            break
    if end_idx is None:
        raise AssertionError("Missing closing YAML frontmatter delimiter '---'")

    fm: dict[str, str] = {}
    current_key: str | None = None
    for raw in lines[1:end_idx]:
        if not raw.strip():
            continue
        if raw[0].isspace() and current_key is not None:
            fm[current_key] = (fm[current_key] + " " + raw.strip()).strip()
            continue
        if ":" not in raw:
            raise AssertionError(f"Malformed frontmatter line: {raw!r}")
        key, val = raw.split(":", 1)
        key = key.strip()
        val = val.strip()
        if val in {">-", ">", "|", "|-"}:
            val = ""
        elif len(val) >= 2 and val[0] == val[-1] and val[0] in {"'", '"'}:
            val = val[1:-1]
        fm[key] = val
        current_key = key
    return fm


def _iter_markdown_links(text: str) -> list[str]:
    links: list[str] = []
    in_fence = False
    for line in text.splitlines():
        if line.lstrip().startswith("```"):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        # Strip inline code spans before matching links
        cleaned = re.sub(r"`[^`]*`", "", line)
        for match in re.finditer(r"!?\[[^\]]*\]\(([^)]+)\)", cleaned):
            target = match.group(1).strip()
            if target:
                links.append(target)
    return links


class ManifestAndContentTests(unittest.TestCase):
    def test_three_manifests_valid_and_consistent(self) -> None:
        root_manifest = json.loads(
            (REPO_ROOT / "plugin.json").read_text(encoding="utf-8")
        )
        claude_manifest = json.loads(
            (REPO_ROOT / ".claude-plugin" / "plugin.json").read_text(
                encoding="utf-8"
            )
        )
        marketplace = json.loads(
            (REPO_ROOT / ".claude-plugin" / "marketplace.json").read_text(
                encoding="utf-8"
            )
        )

        self.assertEqual(root_manifest["name"], "greenlight")
        self.assertEqual(claude_manifest["name"], "greenlight")
        self.assertEqual(marketplace["name"], "greenlight")

        version = root_manifest["version"]
        self.assertRegex(version, r"^\d+\.\d+\.\d+$")
        self.assertEqual(claude_manifest["version"], version)
        self.assertEqual(marketplace["metadata"]["version"], version)

        self.assertEqual(root_manifest["repository"], EXPECTED_REPO_URL)
        self.assertEqual(claude_manifest["repository"], EXPECTED_REPO_URL)
        self.assertTrue(root_manifest["homepage"].startswith(EXPECTED_REPO_URL))
        self.assertTrue(
            claude_manifest["homepage"].startswith(EXPECTED_REPO_URL)
        )

        # Strict Claude Code plugin.json checks
        self.assertEqual(claude_manifest.get("commands"), "./commands/")
        self.assertEqual(claude_manifest.get("skills"), "./skills/")
        self.assertTrue((REPO_ROOT / claude_manifest["commands"]).is_dir())
        self.assertTrue((REPO_ROOT / claude_manifest["skills"]).is_dir())
        for disallowed in ("displayName", "source", "category", "hooks"):
            self.assertNotIn(disallowed, claude_manifest)

        # Auto-discovered hooks/hooks.json validation
        hooks_path = REPO_ROOT / "hooks" / "hooks.json"
        self.assertTrue(hooks_path.is_file(), "Missing hooks/hooks.json")
        hooks_doc = json.loads(hooks_path.read_text(encoding="utf-8"))
        self.assertIsInstance(hooks_doc.get("hooks"), dict)
        post_hooks = hooks_doc["hooks"].get("PostToolUse")
        self.assertIsInstance(post_hooks, list)
        self.assertGreaterEqual(len(post_hooks), 1)
        matcher_entry = post_hooks[0]
        self.assertEqual(matcher_entry.get("matcher"), "Edit|MultiEdit|Write|Bash")
        cmd_hooks = matcher_entry.get("hooks", [])
        self.assertGreaterEqual(len(cmd_hooks), 1)
        self.assertEqual(cmd_hooks[0].get("type"), "command")
        self.assertIn(
            "${CLAUDE_PLUGIN_ROOT}/scripts/guardrail_hook.py",
            cmd_hooks[0].get("command", ""),
        )

        # Marketplace checks
        plugins = marketplace.get("plugins", [])
        self.assertEqual(len(plugins), 1)
        entry = plugins[0]
        self.assertEqual(entry["name"], "greenlight")
        self.assertEqual(entry["version"], version)
        self.assertEqual(entry["source"], "./")
        self.assertEqual(entry["repository"], EXPECTED_REPO_URL)

    def test_skills_frontmatter_and_line_budget(self) -> None:
        skills_dir = REPO_ROOT / "skills"
        skill_dirs = sorted(p for p in skills_dir.iterdir() if p.is_dir())
        self.assertEqual(
            [p.name for p in skill_dirs],
            ["ci-turbo", "high-signal-tests", "test-speed-audit"],
        )

        for sdir in skill_dirs:
            skill_md = sdir / "SKILL.md"
            self.assertTrue(skill_md.is_file(), f"Missing {skill_md}")
            text = skill_md.read_text(encoding="utf-8")
            line_count = len(text.splitlines())
            self.assertLess(
                line_count,
                155,
                f"{skill_md.relative_to(REPO_ROOT)} has {line_count} lines (max < 155)",
            )
            fm = _parse_frontmatter(text)
            self.assertEqual(fm.get("name"), sdir.name)
            self.assertTrue(fm.get("description"), f"Empty description in {skill_md}")

        # Verify diagnostic scripts are wired into skills and commands
        tsa_text = (skills_dir / "test-speed-audit" / "SKILL.md").read_text(
            encoding="utf-8"
        )
        ci_text = (skills_dir / "ci-turbo" / "SKILL.md").read_text(
            encoding="utf-8"
        )
        hst_text = (skills_dir / "high-signal-tests" / "SKILL.md").read_text(
            encoding="utf-8"
        )
        audit_cmd = (REPO_ROOT / "commands" / "audit.md").read_text(
            encoding="utf-8"
        )
        brittle_cmd = (REPO_ROOT / "commands" / "brittle.md").read_text(
            encoding="utf-8"
        )
        self.assertIn("scripts/greenlight.py", tsa_text)
        self.assertIn("scripts/detect_stack.py", tsa_text)
        self.assertIn("scripts/audit_tests.py", tsa_text)
        self.assertIn("scripts/audit_ci.py", tsa_text)
        self.assertIn("scripts/audit_ci.py", ci_text)
        self.assertIn("scripts/detect_stack.py", ci_text)
        self.assertIn("scripts/audit_tests.py", hst_text)
        self.assertIn("scripts/greenlight.py", audit_cmd)
        self.assertIn("scripts/audit_tests.py", audit_cmd)
        self.assertIn("scripts/audit_tests.py", brittle_cmd)

    def test_commands_frontmatter_and_presence(self) -> None:
        commands_dir = REPO_ROOT / "commands"
        cmd_files = sorted(commands_dir.glob("*.md"))
        self.assertEqual(
            [p.name for p in cmd_files],
            ["audit.md", "brittle.md", "ci.md"],
        )
        for cmd_file in cmd_files:
            text = cmd_file.read_text(encoding="utf-8")
            fm = _parse_frontmatter(text)
            self.assertTrue(
                fm.get("description"), f"Missing description in {cmd_file.name}"
            )
            self.assertTrue(
                fm.get("argument-hint"),
                f"Missing argument-hint in {cmd_file.name}",
            )

    def test_relative_markdown_links_resolve(self) -> None:
        md_files = (
            [REPO_ROOT / "README.md", REPO_ROOT / "CONTRIBUTING.md"]
            + sorted((REPO_ROOT / "skills").rglob("*.md"))
            + sorted((REPO_ROOT / "commands").rglob("*.md"))
        )
        self.assertGreater(len(md_files), 0)

        for md_file in md_files:
            text = md_file.read_text(encoding="utf-8")
            for target in _iter_markdown_links(text):
                if target.startswith(("http://", "https://", "mailto:", "#")):
                    continue
                rel_part = target.split("#", 1)[0]
                if not rel_part:
                    continue
                resolved = (md_file.parent / rel_part).resolve()
                self.assertTrue(
                    resolved.exists(),
                    f"Broken link {target!r} in {md_file.relative_to(REPO_ROOT)}",
                )
                self.assertTrue(
                    resolved.is_relative_to(REPO_ROOT),
                    f"Link escapes repo: {target!r} in {md_file.relative_to(REPO_ROOT)}",
                )

    def test_zero_private_leaks(self) -> None:
        # Assemble forbidden tokens dynamically so this test does not self-match
        forbidden_tokens = (
            "pqc" + "-" + "saas",
            "bit" + "naga",
            "valde" + "loria",
            "iac" + "rece",
            "test_" + "at43",
        )
        home_path_re = re.compile(
            r"(?:"
            + r"[A-Za-z]:[\\/]" + "Users" + r"[\\/]"
            + r"|/" + "Users" + r"/[A-Za-z0-9._-]+/"
            + r"|/" + "home" + r"/[A-Za-z0-9._-]+/"
            + r")"
        )
        skip_dirs = {".git", "__pycache__", ".pytest_cache"}
        text_exts = {
            ".md",
            ".py",
            ".json",
            ".yml",
            ".yaml",
            ".svg",
            ".txt",
            ".toml",
        }

        for path in sorted(REPO_ROOT.rglob("*")):
            if not path.is_file():
                continue
            if any(part in skip_dirs for part in path.parts):
                continue
            if path.suffix.lower() not in text_exts and path.name != "LICENSE":
                continue
            content = path.read_text(encoding="utf-8", errors="ignore")
            low = content.lower()
            rel = path.relative_to(REPO_ROOT).as_posix()
            for token in forbidden_tokens:
                self.assertNotIn(token, low, f"Private token leak in {rel}")
            match = home_path_re.search(content)
            self.assertIsNone(
                match,
                f"Local home path leak ({match.group(0) if match else ''}) in {rel}",
            )


class DetectStackTests(unittest.TestCase):
    def test_python_playwright_postgres_duckdb_repo(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "pyproject.toml").write_text(
                '[project]\ndependencies = ["psycopg[binary]", "duckdb", "pytest-playwright"]\n'
                "[tool.ruff]\nline-length = 100\n",
                encoding="utf-8",
            )
            (root / "uv.lock").write_text("version = 1\n", encoding="utf-8")
            (root / "docker-compose.yml").write_text(
                "services:\n  db:\n    image: postgres:16\n", encoding="utf-8"
            )
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "ci.yml").write_text(
                "name: CI\non: [push]\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: uv run pytest\n",
                encoding="utf-8",
            )

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = detect_stack.main([str(root), "--json"])
            self.assertEqual(rc, 0)
            data = json.loads(buf.getvalue())

            self.assertIn("python", data["stacks"])
            self.assertIn("playwright", data["stacks"])
            self.assertIn("postgres", data["db_and_containers"])
            self.assertIn("duckdb", data["db_and_containers"])
            self.assertIn("docker-compose", data["db_and_containers"])
            self.assertIn("uv", data["runners"])
            self.assertIn("ruff", data["runners"])
            self.assertEqual(data["ci_workflows"], [".github/workflows/ci.yml"])
            self.assertIn(
                "skills/test-speed-audit/references/stacks/python-pytest-db.md",
                data["references_to_load"],
            )
            self.assertIn(
                "skills/test-speed-audit/references/stacks/playwright-e2e.md",
                data["references_to_load"],
            )
            self.assertIn(
                "skills/test-speed-audit/references/pitfalls-and-guardrails.md",
                data["references_to_load"],
            )
            self.assertIn("uv run pytest", data["baseline_commands"]["python"]["baseline"])

    def test_typescript_vitest_oxlint_tsgo_repo(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "package.json").write_text(
                json.dumps(
                    {
                        "devDependencies": {
                            "vitest": "^3.0.0",
                            "oxlint": "^0.16.0",
                            "@typescript/native-preview": "^7.0.0",
                            "better-sqlite3": "^11.0.0",
                        }
                    }
                ),
                encoding="utf-8",
            )
            (root / "vitest.config.ts").write_text(
                "export default {};\n", encoding="utf-8"
            )
            (root / "bun.lock").write_text("", encoding="utf-8")

            data = detect_stack.detect_repo(root)
            self.assertIn("typescript-js", data["stacks"])
            self.assertIn("vitest", data["runners"])
            self.assertIn("oxlint", data["runners"])
            self.assertIn("tsgo", data["runners"])
            self.assertIn("bun", data["runners"])
            self.assertIn("sqlite", data["db_and_containers"])
            self.assertIn(
                "skills/test-speed-audit/references/stacks/js-vitest-bun.md",
                data["references_to_load"],
            )
            self.assertIn(
                "vitest run", data["baseline_commands"]["typescript-js"]["baseline"]
            )

    def test_go_and_rust_and_jvm_repos(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            go_root = Path(tmp) / "go_app"
            go_root.mkdir()
            (go_root / "go.mod").write_text(
                "module example.com/app\n\nrequire (\n\tgithub.com/jackc/pgx/v5 v5.7.0\n\tgithub.com/testcontainers/testcontainers-go v0.34.0\n)\n",
                encoding="utf-8",
            )
            go_data = detect_stack.detect_repo(go_root)
            self.assertIn("go", go_data["stacks"])
            self.assertIn("postgres", go_data["db_and_containers"])
            self.assertIn("testcontainers", go_data["db_and_containers"])
            self.assertIn(
                "skills/test-speed-audit/references/stacks/go-test.md",
                go_data["references_to_load"],
            )

            rust_root = Path(tmp) / "rust_app"
            (rust_root / ".config").mkdir(parents=True)
            (rust_root / "Cargo.toml").write_text(
                '[package]\nname = "demo"\n', encoding="utf-8"
            )
            (rust_root / ".config" / "nextest.toml").write_text(
                "[profile.default]\n", encoding="utf-8"
            )
            rust_data = detect_stack.detect_repo(rust_root)
            self.assertIn("rust", rust_data["stacks"])
            self.assertIn("nextest", rust_data["runners"])
            self.assertIn(
                "skills/test-speed-audit/references/stacks/rust-nextest.md",
                rust_data["references_to_load"],
            )
            self.assertIn(
                "cargo nextest run", rust_data["baseline_commands"]["rust"]["baseline"]
            )

            jvm_root = Path(tmp) / "jvm_app"
            jvm_root.mkdir()
            (jvm_root / "build.gradle.kts").write_text(
                'dependencies { testImplementation("org.testcontainers:postgresql") }\n',
                encoding="utf-8",
            )
            jvm_data = detect_stack.detect_repo(jvm_root)
            self.assertIn("jvm-spring", jvm_data["stacks"])
            self.assertIn("testcontainers", jvm_data["db_and_containers"])
            self.assertIn(
                "./gradlew test",
                jvm_data["baseline_commands"]["jvm-spring"]["baseline"],
            )

    def test_missing_path_returns_exit_2(self) -> None:
        err = io.StringIO()
        with redirect_stderr(err):
            rc = detect_stack.main(["/nonexistent_greenlight_path_xyz"])
        self.assertEqual(rc, 2)


class AuditCiTests(unittest.TestCase):
    def test_broken_workflow_triggers_all_expected_rules(self) -> None:
        broken_yaml = """\
name: Broken CI
on:
  push:
  pull_request:

jobs:
  frontend-build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: "22"
      - run: npm ci && npm run build

  backend-tests:
    needs: [frontend-build]
    runs-on: ubuntu-latest
    services:
      postgres:
        image: postgres:16
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: |
          pip install -r requirements.txt
          playwright install chromium
          pytest

  e2e-web:
    needs: [frontend-build]
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: npx playwright test

  go-unit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-go@v5
        with:
          go-version: "1.23"
          cache: false
      - run: go test -count=1 ./...

  rust-unit:
    runs-on: ubuntu-latest
    env:
      RUSTC_WRAPPER: sccache
      CARGO_INCREMENTAL: "1"
    steps:
      - uses: actions/checkout@v4
      - uses: mozilla-actions/sccache-action@v0.0.6
      - run: cargo test

  rust-nocache:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: cargo test
"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "ci.yml").write_text(broken_yaml, encoding="utf-8")

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc_advisory = audit_ci.main([str(root), "--json"])
            self.assertEqual(rc_advisory, 0)
            data = json.loads(buf.getvalue())

            buf_strict = io.StringIO()
            with redirect_stdout(buf_strict):
                rc_strict = audit_ci.main([str(root), "--strict"])
            self.assertEqual(rc_strict, 1)

            rules = {f["rule"] for f in data["findings"]}
            expected_rules = {
                "missing-concurrency",
                "serial-needs-build-blocks-core",
                "playwright-in-non-web-job",
                "unsharded-playwright",
                "missing-paths-filter",
                "pip-without-uv-or-cache",
                "missing-node-cache",
                "go-cache-disabled",
                "go-test-count-1",
                "cargo-incremental-with-sccache",
                "missing-rust-cache",
                "postgres-without-tmpfs",
            }
            self.assertTrue(
                expected_rules.issubset(rules),
                f"Missing expected rules: {expected_rules - rules}",
            )
            for finding in data["findings"]:
                self.assertEqual(finding["file"], ".github/workflows/ci.yml")
                self.assertGreater(finding["line"], 0)
                self.assertTrue(finding["job"])
                self.assertTrue(finding["fix"])

    def test_clean_sharded_workflow_has_zero_findings(self) -> None:
        clean_yaml = """\
name: Fast CI
on:
  push:
    branches: [main]
  pull_request:

concurrency:
  group: ${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: ${{ github.ref != 'refs/heads/main' }}

jobs:
  changes:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - uses: actions/checkout@v7
      - uses: dorny/paths-filter@v4
        id: filter

  core:
    needs: [changes]
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v10
      - run: uv sync --frozen && uv run pytest -m "not web"

  e2e:
    needs: [changes]
    runs-on: ubuntu-latest
    timeout-minutes: 20
    strategy:
      fail-fast: false
      matrix:
        shard: [1, 2, 3, 4]
    steps:
      - uses: actions/checkout@v7
      - uses: actions/setup-node@v7
        with:
          node-version: "22"
          cache: pnpm
      - run: pnpm install --frozen-lockfile && npx playwright test --shard=${{ matrix.shard }}/4

  web-pytest-sharded:
    needs: [changes]
    runs-on: ubuntu-latest
    timeout-minutes: 20
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v10
      - run: uv run playwright install chromium
      - run: |
          uv run python -c '
          import subprocess
          subprocess.call(["uv", "run", "pytest", "-m", "web", "-n", "auto"])
          '
"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "fast.yml").write_text(clean_yaml, encoding="utf-8")

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = audit_ci.main([str(root), "--strict", "--json"])
            data = json.loads(buf.getvalue())
            self.assertEqual(rc, 0, f"Unexpected findings: {data['findings']}")
            self.assertEqual(data["finding_count"], 0)

    def test_dogfood_greenlight_own_ci_passes_strict(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = audit_ci.main([str(REPO_ROOT), "--strict", "--json"])
        data = json.loads(buf.getvalue())
        self.assertEqual(rc, 0, f"Own CI findings: {data['findings']}")
        self.assertEqual(
            data["workflows_scanned"],
            [".github/workflows/ci.yml", ".github/workflows/release.yml"],
        )
        self.assertEqual(data["finding_count"], 0)

    def test_v130_ci_matrix_vitest_and_pgvector_rules(self) -> None:
        wf_yaml = """\
name: Container & Matrix CI
on: [push, pull_request]
concurrency:
  group: ${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: ${{ github.ref != 'refs/heads/main' }}

jobs:
  shard-no-fail-fast:
    runs-on: ubuntu-latest
    strategy:
      matrix:
        shard: [0, 1]
    services:
      db:
        image: pgvector/pgvector:pg17
    steps:
      - uses: actions/checkout@v4
      - uses: astral-sh/setup-uv@v5
        with: { enable-cache: true }
      - run: uv run pytest -m "not web"

  vitest-low-heap:
    runs-on: ubuntu-latest
    env:
      NODE_OPTIONS: "--max-old-space-size=1024"
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with: { node-version: "22", cache: npm }
      - run: npm ci && npx vitest run

  vitest-healthy-heap:
    runs-on: ubuntu-latest
    strategy:
      fail-fast: false
      matrix:
        node: [22]
    env:
      NODE_OPTIONS: "--max-old-space-size=4096"
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with: { node-version: "22", cache: npm }
      - run: npm ci && npx vitest run

  non-test-matrix:
    runs-on: ubuntu-latest
    strategy:
      matrix:
        arch: [amd64, arm64]
    steps:
      - uses: actions/checkout@v4
      - run: echo "build $MATRIX"
"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "matrix.yml").write_text(wf_yaml, encoding="utf-8")

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = audit_ci.main([str(root), "--json"])
            self.assertEqual(rc, 0)
            data = json.loads(buf.getvalue())

            pairs = {(f["job"], f["rule"]) for f in data["findings"]}
            self.assertIn(("shard-no-fail-fast", "matrix-missing-fail-fast-false"), pairs)
            self.assertIn(("shard-no-fail-fast", "postgres-without-tmpfs"), pairs)
            self.assertIn(("vitest-low-heap", "vitest-low-heap-cap"), pairs)
            self.assertNotIn(("vitest-healthy-heap", "vitest-low-heap-cap"), pairs)
            self.assertNotIn(("vitest-healthy-heap", "matrix-missing-fail-fast-false"), pairs)
            self.assertNotIn(("non-test-matrix", "matrix-missing-fail-fast-false"), pairs)


class AuditTestsSuiteTests(unittest.TestCase):
    def test_detects_all_antipatterns_and_vitest_partition(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "tests").mkdir()
            (root / "web").mkdir()
            (root / "go").mkdir()
            (root / "jvm").mkdir()
            (root / "crates" / "core" / "tests").mkdir(parents=True)
            (root / "node_modules" / "pkg").mkdir(parents=True)
            (root / "src").mkdir()

            # conftest.py: autouse mktemp IS flagged, session browser/subprocess is NOT
            (root / "tests" / "conftest.py").write_text(
                "import subprocess\n"
                "import pytest\n\n"
                "@pytest.fixture(autouse=True)\n"
                "def per_test_dir(tmp_path_factory):\n"
                "    return tmp_path_factory.mktemp('storm')\n\n"
                "@pytest.fixture(scope='session')\n"
                "def shared_browser(pw):\n"
                "    subprocess.Popen(['server'])\n"
                "    return pw.chromium.launch()\n",
                encoding="utf-8",
            )

            # Python test file with all antipatterns + negative cases
            (root / "tests" / "test_backend.py").write_text(
                "import asyncio\n"
                "import subprocess\n"
                "import sys\n"
                "import time\n"
                "import pytest\n"
                "import yaml\n\n"
                "TOP_CFG = yaml.safe_load('a: 1')\n\n"
                "def test_slow_stuff(page, playwright, files, registered_tools, items):\n"
                "    # time.sleep(99)\n"
                "    time.sleep(0.5)\n"
                "    page.wait_for_timeout(200)\n"
                "    subprocess.Popen(['python', 'srv.py'])\n"
                "    subprocess.run([sys.executable, '-m', 'pkg'])\n"
                "    playwright.chromium.launch()\n"
                "    for raw in files:\n"
                "        yaml.safe_load(raw)\n"
                "    assert len(registered_tools) == 36\n"
                "    assert len(registered_tools) == 3\n"
                "    assert len(items) == 10\n\n"
                "async def test_async_sleep():\n"
                "    await asyncio.sleep(0.2)\n\n"
                "@pytest.mark.skip(reason='flaky')\n"
                "def test_skipped():\n"
                "    pass\n\n"
                "@pytest.mark.xfail\n"
                "def test_xfailed():\n"
                "    pytest.skip('nested')\n",
                encoding="utf-8",
            )

            # JS/TS test files: 2 dom-shared + 1 dom-isolated
            (root / "web" / "Button.test.tsx").write_text(
                "test('renders', async ({ page }) => {\n"
                "  await page.waitForTimeout(300);\n"
                "  expect(routes.length).toBe(12);\n"
                "  expect(routes.length).toBe(2);\n"
                "});\n",
                encoding="utf-8",
            )
            (root / "web" / "Auth.test.tsx").write_text(
                "vi.mock('./api');\n"
                "test.skip('auth flow', () => {});\n",
                encoding="utf-8",
            )
            (root / "web" / "Card.spec.ts").write_text(
                "// waitForTimeout(500)\n"
                "/* it.skip('commented', () => {}) */\n"
                "it('fast', () => { expect(1).toBe(1); });\n",
                encoding="utf-8",
            )

            # Go test file mixing t.Parallel() and t.Setenv()
            (root / "go" / "service_test.go").write_text(
                "package svc\n"
                "import \"testing\"\n"
                "func TestSvc(t *testing.T) {\n"
                "    t.Parallel()\n"
                "    t.Setenv(\"MODE\", \"test\")\n"
                "    t.Skip(\"slow\")\n"
                "}\n",
                encoding="utf-8",
            )

            # Java test file with @DirtiesContext, Thread.sleep, @Disabled
            (root / "jvm" / "OrderServiceTest.java").write_text(
                "@DirtiesContext\n"
                "class OrderServiceTest {\n"
                "    // Thread.sleep(1000);\n"
                "    @Disabled\n"
                "    void slow() throws Exception {\n"
                "        Thread.sleep(50);\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )

            # Rust integration test under tests/
            (root / "crates" / "core" / "tests" / "integration.rs").write_text(
                "#[test]\n#[ignore]\nfn slow_db() {}\n",
                encoding="utf-8",
            )

            # Must be ignored: node_modules and non-test source file
            (root / "node_modules" / "pkg" / "bad.test.ts").write_text(
                "page.waitForTimeout(999);\n", encoding="utf-8"
            )
            (root / "src" / "app.py").write_text(
                "import time\ntime.sleep(5)\n", encoding="utf-8"
            )

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc_advisory = audit_tests.main([str(root), "--json"])
            self.assertEqual(rc_advisory, 0)
            data = json.loads(buf.getvalue())

            buf_strict = io.StringIO()
            with redirect_stdout(buf_strict):
                rc_strict = audit_tests.main([str(root), "--strict"])
            self.assertEqual(rc_strict, 1)
            self.assertIn("Vitest `isolate: false` Partition Map", buf_strict.getvalue())

            # Verify ignored files were excluded
            flagged_files = {f["file"] for f in data["findings"]}
            self.assertNotIn("node_modules/pkg/bad.test.ts", flagged_files)
            self.assertNotIn("src/app.py", flagged_files)

            # Verify conftest session setup did NOT trigger subprocess/browser findings
            conftest_rules = {
                f["rule"]
                for f in data["findings"]
                if f["file"] == "tests/conftest.py"
            }
            self.assertEqual(conftest_rules, {"autouse-mktemp"})

            # Verify all expected rules fired
            rules = {f["rule"] for f in data["findings"]}
            expected_rules = {
                "fixed-sleep",
                "cold-subprocess",
                "per-test-browser-launch",
                "autouse-mktemp",
                "uncached-yaml-load",
                "brittle-magic-count",
                "skipped-test",
                "spring-dirties-context",
                "go-setenv-with-parallel",
            }
            self.assertEqual(rules, expected_rules)

            # Verify brittle-magic-count skipped small N<=4 and non-registry names
            magic_findings = [
                f for f in data["findings"] if f["rule"] == "brittle-magic-count"
            ]
            self.assertEqual(len(magic_findings), 2)

            # Verify Vitest partition summary
            vp = data["vitest_partition"]
            self.assertEqual(vp["total_js_ts_files"], 3)
            self.assertEqual(vp["dom_isolated_count"], 1)
            self.assertEqual(vp["dom_shared_count"], 2)
            self.assertEqual(vp["dom_isolated_files"], ["web/Auth.test.tsx"])
            self.assertEqual(
                vp["dom_shared_files"],
                ["web/Button.test.tsx", "web/Card.spec.ts"],
            )

    def test_dogfood_greenlight_own_tests_pass_strict(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = audit_tests.main([str(REPO_ROOT), "--strict", "--json"])
        data = json.loads(buf.getvalue())
        self.assertEqual(rc, 0, f"Own test findings: {data['findings']}")
        self.assertEqual(data["files_scanned"], 1)
        self.assertEqual(data["finding_count"], 0)
        self.assertEqual(data["counts_by_severity"]["high"], 0)

    def test_missing_path_returns_exit_2(self) -> None:
        err = io.StringIO()
        with redirect_stderr(err):
            rc = audit_tests.main(["/nonexistent_greenlight_tests_xyz"])
        self.assertEqual(rc, 2)

    def test_v130_vitest_stub_and_django_flush_rules(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "bad").mkdir()
            (root / "good").mkdir()
            (root / "web").mkdir()

            (root / "bad" / "conftest.py").write_text(
                "from django.core.management import call_command\n\n"
                "def reset_db():\n"
                "    call_command('flush', '--noinput')\n",
                encoding="utf-8",
            )
            (root / "good" / "conftest.py").write_text(
                "from django.contrib.contenttypes.models import ContentType\n"
                "from django.core.management import call_command\n\n"
                "def reset_db():\n"
                "    call_command('flush', '--noinput')\n"
                "    ContentType.objects.clear_cache()\n",
                encoding="utf-8",
            )
            (root / "web" / "Env.test.ts").write_text(
                "import { expect, it, vi } from 'vitest';\n"
                "vi.stubEnv('API_URL', 'http://localhost');\n"
                "it('reads env', () => { expect(process.env.API_URL).toBe('http://localhost'); });\n",
                encoding="utf-8",
            )
            (root / "web" / "Global.test.ts").write_text(
                "import { expect, it, vi } from 'vitest';\n"
                "vi.stubGlobal('fetch', () => {});\n"
                "it('stubs global', () => { expect(typeof fetch).toBe('function'); });\n",
                encoding="utf-8",
            )

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = audit_tests.main([str(root), "--json"])
            self.assertEqual(rc, 0)
            data = json.loads(buf.getvalue())

            flush_files = [
                f["file"]
                for f in data["findings"]
                if f["rule"] == "django-flush-without-cache-clear"
            ]
            self.assertEqual(flush_files, ["bad/conftest.py"])
            self.assertEqual(
                data["vitest_partition"]["dom_isolated_files"],
                ["web/Env.test.ts", "web/Global.test.ts"],
            )
            self.assertEqual(data["vitest_partition"]["dom_shared_files"], [])


class GuardrailHookTests(unittest.TestCase):
    def test_warns_on_newly_introduced_sleeps_and_skips(self) -> None:
        cases = [
            ("Edit", "tests/test_api.py", "time.sleep(0.5)", "time.sleep("),
            ("Edit", "web/login.spec.ts", "await page.waitForTimeout(500);", "waitForTimeout("),
            ("Edit", "tests/test_ui.py", "page.wait_for_timeout(250)", "wait_for_timeout("),
            ("Write", "tests/test_auth.py", "@pytest.mark.skip(reason='wip')\ndef test_x(): pass\n", "@pytest.mark.skip"),
            ("Edit", "web/app.test.tsx", "test.skip('slow', () => {});", "test.skip("),
            ("Edit", "web/app.test.ts", "it.skip('flaky', () => {});", "it.skip("),
            ("Edit", "pkg/svc_test.go", "t.Skip(\"later\")", "t.Skip("),
            ("Write", "crates/app/tests/e2e.rs", "#[test]\n#[ignore]\nfn slow() {}\n", "#[ignore]"),
        ]
        for tool_name, fpath, snippet, expected_label in cases:
            with self.subTest(tool=tool_name, file=fpath, label=expected_label):
                tool_input: dict[str, object] = {"file_path": fpath}
                if tool_name == "Write":
                    tool_input["content"] = snippet
                else:
                    tool_input["old_string"] = "assert True"
                    tool_input["new_string"] = f"assert True\n{snippet}"
                payload = json.dumps(
                    {"tool_name": tool_name, "tool_input": tool_input}
                )
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = guardrail_hook.main(payload)
                self.assertEqual(rc, 0)
                out = json.loads(buf.getvalue())
                specific = out["hookSpecificOutput"]
                self.assertEqual(specific["hookEventName"], "PostToolUse")
                self.assertIn("Rule #2", specific["additionalContext"])
                self.assertIn(expected_label, specific["additionalContext"])

    def test_silent_on_existing_code_non_tests_comments_and_clean_edits(self) -> None:
        silent_payloads = [
            # Already existed in old_string (reformat / context line)
            {
                "tool_name": "Edit",
                "tool_input": {
                    "file_path": "tests/test_api.py",
                    "old_string": "time.sleep(0.1)\nassert 1 == 1",
                    "new_string": "time.sleep(0.1)\nassert 1 == 1\nassert 2 == 2",
                },
            },
            # Non-test file
            {
                "tool_name": "Write",
                "tool_input": {
                    "file_path": "src/worker.py",
                    "content": "import time\ntime.sleep(1)\n",
                },
            },
            # Commented-out lines in Python and TS
            {
                "tool_name": "Edit",
                "tool_input": {
                    "file_path": "tests/test_api.py",
                    "old_string": "",
                    "new_string": "# never use time.sleep(1)\nx = 1  # @pytest.mark.skip",
                },
            },
            {
                "tool_name": "Edit",
                "tool_input": {
                    "file_path": "web/app.test.ts",
                    "old_string": "",
                    "new_string": "// do not call waitForTimeout(100)\nexpect(1).toBe(1);",
                },
            },
            # Clean test edit
            {
                "tool_name": "Edit",
                "tool_input": {
                    "file_path": "tests/test_clean.py",
                    "old_string": "def test_a():\n    pass",
                    "new_string": "def test_a():\n    assert 1 + 1 == 2",
                },
            },
        ]
        for idx, payload in enumerate(silent_payloads):
            with self.subTest(case=idx):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = guardrail_hook.main(json.dumps(payload))
                self.assertEqual(rc, 0)
                self.assertEqual(buf.getvalue().strip(), "")

    def test_never_crashes_or_blocks_on_malformed_stdin(self) -> None:
        for bad in ("", "   ", "{not valid json", "[]", '{"tool_input": null}'):
            with self.subTest(bad=bad):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = guardrail_hook.main(bad)
                self.assertEqual(rc, 0)
                self.assertEqual(buf.getvalue().strip(), "")


class UnifiedGreenlightCliTests(unittest.TestCase):
    def test_dogfood_greenlight_repo_scores_grade_a_and_has_valid_icon(self) -> None:
        # Plugin directory icon must be a square PNG (512..2048px)
        icon_path = REPO_ROOT / "assets" / "icon.png"
        self.assertTrue(icon_path.is_file(), "Missing assets/icon.png")
        raw = icon_path.read_bytes()
        self.assertTrue(raw.startswith(b"\x89PNG\r\n\x1a\n"))
        width = int.from_bytes(raw[16:20], "big")
        height = int.from_bytes(raw[20:24], "big")
        self.assertEqual(width, height)
        self.assertGreaterEqual(width, 512)
        self.assertLessEqual(width, 2048)

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = greenlight.main([str(REPO_ROOT), "--strict", "--json"])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertEqual(data["scorecard"]["grade"], "A")
        self.assertEqual(data["scorecard"]["score"], 100)
        self.assertFalse(data["scorecard"]["strict_fail"])

    def test_messy_repo_emits_scorecard_findings_and_strict_exit_1(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "pyproject.toml").write_text(
                '[project]\ndependencies = ["pytest"]\n', encoding="utf-8"
            )
            (root / "package.json").write_text(
                json.dumps({"devDependencies": {"vitest": "^3.0.0"}}),
                encoding="utf-8",
            )
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "ci.yml").write_text(
                "name: CI\non: [push, pull_request]\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v7\n      - run: pip install -r requirements.txt && pytest\n",
                encoding="utf-8",
            )
            (root / "tests").mkdir()
            (root / "tests" / "test_app.py").write_text(
                "import time\ndef test_slow():\n    time.sleep(0.5)\n",
                encoding="utf-8",
            )
            (root / "web").mkdir()
            (root / "web" / "App.test.tsx").write_text(
                "it('ok', () => { expect(1).toBe(1); });\n", encoding="utf-8"
            )

            buf_json = io.StringIO()
            with redirect_stdout(buf_json):
                rc_advisory = greenlight.main([str(root), "--json"])
            self.assertEqual(rc_advisory, 0)
            data = json.loads(buf_json.getvalue())
            self.assertTrue(data["scorecard"]["strict_fail"])
            self.assertLess(data["scorecard"]["score"], 75)
            self.assertIn(data["scorecard"]["grade"], {"C", "D", "F"})

            buf_text = io.StringIO()
            with redirect_stdout(buf_text):
                rc_strict = greenlight.main([str(root), "--strict"])
            self.assertEqual(rc_strict, 1)
            report = buf_text.getvalue()
            self.assertIn("Greenlight Audit | Grade", report)
            self.assertIn("Vitest:", report)
            self.assertIn("CI Findings", report)
            self.assertIn("Test Findings", report)
            self.assertIn("Next - Baseline & Affected-Only Commands:", report)

    def test_missing_path_returns_exit_2(self) -> None:
        err = io.StringIO()
        with redirect_stderr(err):
            rc = greenlight.main(["/nonexistent_greenlight_cli_xyz"])
        self.assertEqual(rc, 2)


class V200AuditCiAndFalsePositiveTests(unittest.TestCase):
    def test_false_positive_fixes_django_uv_reusable_and_os_matrix(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)

            # 1. Django-style dedicated Playwright jobs + setup-uv@v10 (auto-cached) + explicit enable-cache: false
            (wf_dir / "playwright.yml").write_text(
                """\
name: Playwright
on:
  pull_request:
concurrency:
  group: ${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: true
jobs:
  playwright-sqlite:
    runs-on: ubuntu-latest
    timeout-minutes: 20
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v10
      - run: uv run playwright install chromium
      - run: ./tests/runtests.py --selenium=chrome
  playwright-postgresql:
    runs-on: ubuntu-latest
    timeout-minutes: 20
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v7
        with:
          enable-cache: false
      - run: uv run playwright install chromium
      - run: ./tests/runtests.py --selenium=chrome
""",
                encoding="utf-8",
            )

            # 2. Local reusable workflow (Next.js-style build-next -> reusable JS test job)
            (wf_dir / "reusable_js.yml").write_text(
                """\
name: Reusable JS Test
on:
  workflow_call:
jobs:
  run:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
      - run: pnpm test
""",
                encoding="utf-8",
            )
            (wf_dir / "nextjs_like.yml").write_text(
                """\
name: Monorepo CI
on:
  pull_request:
concurrency:
  group: ${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: true
jobs:
  changes:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - run: echo "detect changes"
  build-next:
    runs-on: ubuntu-latest
    timeout-minutes: 20
    steps:
      - uses: actions/checkout@v7
      - uses: actions/setup-node@v7
        with: { node-version: "22", cache: pnpm }
      - run: pnpm install --frozen-lockfile && pnpm run build
  test-integration:
    needs: [build-next]
    uses: ./.github/workflows/reusable_js.yml
  os-compat-matrix:
    runs-on: ${{ matrix.os }}
    timeout-minutes: 15
    strategy:
      matrix:
        os: [ubuntu-latest, macos-latest]
    steps:
      - uses: actions/checkout@v7
      - uses: Swatinem/rust-cache@v2
      - run: cargo test
""",
                encoding="utf-8",
            )

            # 3. Legacy setup-uv@v4 without enable-cache SHOULD still fire
            (wf_dir / "legacy_uv.yml").write_text(
                """\
name: Legacy UV
on: [pull_request]
concurrency:
  group: legacy-${{ github.ref }}
  cancel-in-progress: true
jobs:
  unit:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v4
      - run: uv run pytest
""",
                encoding="utf-8",
            )

            data = audit_ci.audit_repo(root)
            rules_by_file = {(f["file"], f["rule"]) for f in data["findings"]}
            self.assertNotIn((".github/workflows/playwright.yml", "playwright-in-non-web-job"), rules_by_file)
            self.assertNotIn((".github/workflows/playwright.yml", "missing-uv-cache"), rules_by_file)
            self.assertNotIn((".github/workflows/nextjs_like.yml", "serial-needs-build-blocks-core"), rules_by_file)
            self.assertNotIn((".github/workflows/nextjs_like.yml", "matrix-missing-fail-fast-false"), rules_by_file)
            self.assertNotIn((".github/workflows/nextjs_like.yml", "missing-paths-filter"), rules_by_file)
            self.assertIn((".github/workflows/legacy_uv.yml", "missing-uv-cache"), rules_by_file)

    def test_merge_group_timeout_masked_failure_eol_dockerfile_and_gitlab(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)

            (wf_dir / "ci.yml").write_text(
                """\
name: CI
on:
  pull_request:
  merge_group:
concurrency:
  group: ci-${{ github.event.pull_request.number }}
  cancel-in-progress: true
jobs:
  changes:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3
      - uses: dorny/paths-filter@v4
  test:
    needs: [changes]
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - run: pytest || true
      - uses: actions/upload-artifact@v3
""",
                encoding="utf-8",
            )

            # Bad Dockerfile (COPY . . before pip install, no cache mount, no .dockerignore)
            (root / "Dockerfile").write_text(
                "FROM python:3.12-slim\nWORKDIR /app\nCOPY . .\nRUN pip install -r requirements.txt\n",
                encoding="utf-8",
            )

            # Bad GitLab CI
            (root / ".gitlab-ci.yml").write_text(
                """\
stages:
  - build
  - test

frontend-build:
  stage: build
  script:
    - pnpm install && pnpm run build

backend-tests:
  stage: test
  allow_failure: true
  script:
    - pytest || true

e2e:
  stage: test
  script:
    - npx playwright test
""",
                encoding="utf-8",
            )

            data = audit_ci.audit_repo(root)
            rules = {f["rule"] for f in data["findings"]}
            expected = {
                "merge-group-cancel-in-progress",
                "merge-group-paths-filter-guard",
                "missing-timeout-minutes",
                "ci-masked-failure",
                "outdated-eol-action",
                "dockerfile-copy-before-deps",
                "dockerfile-missing-cache-mount",
                "dockerfile-missing-dockerignore",
                "gitlab-missing-interruptible",
                "gitlab-serial-stage-blocks-core",
                "gitlab-missing-cache",
                "gitlab-missing-timeout",
                "unsharded-playwright",
            }
            self.assertTrue(
                expected.issubset(rules),
                f"Missing v2.0 rules: {expected - rules}",
            )

            # Also verify clean Dockerfile + .dockerignore produces 0 Dockerfile findings
            (root / ".dockerignore").write_text(".git\nnode_modules\n.venv\n", encoding="utf-8")
            (root / "Dockerfile").write_text(
                "FROM python:3.12-slim\nWORKDIR /app\nCOPY pyproject.toml uv.lock ./\n"
                "RUN --mount=type=cache,target=/root/.cache/uv uv sync --frozen\nCOPY . .\n",
                encoding="utf-8",
            )
            data_clean_df = audit_ci.audit_repo(root)
            df_findings = [f for f in data_clean_df["findings"] if f["file"] == "Dockerfile"]
            self.assertEqual(df_findings, [])

            # Verify detect_stack sees GitLab CI, Dockerfile, and affected_pr commands
            (root / "pyproject.toml").write_text('[project]\ndependencies = ["pytest"]\n', encoding="utf-8")
            (root / "turbo.json").write_text('{"tasks": {}}\n', encoding="utf-8")
            stack_data = detect_stack.detect_repo(root)
            self.assertIn(".gitlab-ci.yml", stack_data["gitlab_ci"])
            self.assertIn("Dockerfile", stack_data["dockerfiles"])
            self.assertIn(
                "skills/ci-turbo/references/gitlab-ci-patterns.md",
                stack_data["references_to_load"],
            )
            self.assertIn("--testmon", stack_data["baseline_commands"]["python"]["affected_pr"])
            self.assertIn("turbo run test --affected", stack_data["baseline_commands"]["typescript-js"]["affected_pr"])


class CiHistoryTests(unittest.TestCase):
    def _sample_snapshot(self) -> dict[str, object]:
        return {
            "repo": "acme/demo",
            "workflow": "ci.yml",
            "runs": [
                {
                    "id": 101,
                    "name": "CI",
                    "head_sha": "aaa111",
                    "run_attempt": 1,
                    "conclusion": "failure",
                    "created_at": "2026-12-01T10:00:00Z",
                    "run_started_at": "2026-12-01T10:00:30Z",
                    "updated_at": "2026-12-01T10:12:30Z",
                },
                {
                    "id": 102,
                    "name": "CI",
                    "head_sha": "aaa111",
                    "run_attempt": 2,
                    "conclusion": "success",
                    "created_at": "2026-12-01T10:15:00Z",
                    "run_started_at": "2026-12-01T10:15:20Z",
                    "updated_at": "2026-12-01T10:25:20Z",
                },
                {
                    "id": 103,
                    "name": "CI",
                    "head_sha": "bbb222",
                    "run_attempt": 1,
                    "conclusion": "cancelled",
                    "created_at": "2026-12-01T11:00:00Z",
                    "run_started_at": "2026-12-01T11:00:10Z",
                    "updated_at": "2026-12-01T11:04:10Z",
                },
            ],
            "jobs_by_run": {
                "101": [
                    {
                        "name": "backend",
                        "conclusion": "failure",
                        "created_at": "2026-12-01T10:00:30Z",
                        "started_at": "2026-12-01T10:00:40Z",
                        "completed_at": "2026-12-01T10:05:40Z",
                        "steps": [
                            {"name": "Checkout", "started_at": "2026-12-01T10:00:40Z", "completed_at": "2026-12-01T10:01:10Z"},
                            {"name": "Install deps", "started_at": "2026-12-01T10:01:10Z", "completed_at": "2026-12-01T10:03:10Z"},
                            {"name": "Run pytest", "started_at": "2026-12-01T10:03:10Z", "completed_at": "2026-12-01T10:05:40Z"},
                        ],
                    }
                ],
                "102": [
                    {
                        "name": "web-build",
                        "conclusion": "success",
                        "created_at": "2026-12-01T10:15:20Z",
                        "started_at": "2026-12-01T10:15:25Z",
                        "completed_at": "2026-12-01T10:18:25Z",
                        "steps": [
                            {"name": "Checkout", "started_at": "2026-12-01T10:15:25Z", "completed_at": "2026-12-01T10:15:40Z"},
                            {"name": "Build assets", "started_at": "2026-12-01T10:15:40Z", "completed_at": "2026-12-01T10:18:25Z"},
                        ],
                    },
                    {
                        "name": "backend",
                        "conclusion": "success",
                        "created_at": "2026-12-01T10:18:25Z",
                        "started_at": "2026-12-01T10:18:30Z",
                        "completed_at": "2026-12-01T10:23:30Z",
                        "steps": [
                            {"name": "Install deps", "started_at": "2026-12-01T10:18:30Z", "completed_at": "2026-12-01T10:21:00Z"},
                            {"name": "Run pytest", "started_at": "2026-12-01T10:21:00Z", "completed_at": "2026-12-01T10:23:30Z"},
                        ],
                    },
                    {
                        "name": "e2e (1/2)",
                        "conclusion": "success",
                        "created_at": "2026-12-01T10:18:25Z",
                        "started_at": "2026-12-01T10:18:30Z",
                        "completed_at": "2026-12-01T10:20:30Z",
                        "steps": [
                            {"name": "Run playwright tests", "started_at": "2026-12-01T10:18:30Z", "completed_at": "2026-12-01T10:20:30Z"},
                        ],
                    },
                    {
                        "name": "e2e (2/2)",
                        "conclusion": "success",
                        "created_at": "2026-12-01T10:18:25Z",
                        "started_at": "2026-12-01T10:18:30Z",
                        "completed_at": "2026-12-01T10:24:30Z",
                        "steps": [
                            {"name": "Run playwright tests", "started_at": "2026-12-01T10:18:30Z", "completed_at": "2026-12-01T10:24:30Z"},
                        ],
                    },
                ],
                "103": [
                    {
                        "name": "backend",
                        "conclusion": "cancelled",
                        "created_at": "2026-12-01T11:00:10Z",
                        "started_at": "2026-12-01T11:00:15Z",
                        "completed_at": "2026-12-01T11:04:15Z",
                        "steps": [],
                    }
                ],
            },
        }

    def test_offline_ci_history_critical_path_shards_flakes_and_compare(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "ci.yml").write_text(
                """\
name: CI
on: [pull_request]
jobs:
  web-build:
    runs-on: ubuntu-latest
    steps:
      - run: npm run build
  backend:
    needs: [web-build]
    runs-on: ubuntu-latest
    steps:
      - run: pytest
""",
                encoding="utf-8",
            )
            snap_file = root / "snap.json"
            snap_file.write_text(json.dumps(self._sample_snapshot()), encoding="utf-8")

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = ci_history.main(["--from-json", str(snap_file), str(root), "--json"])
            self.assertEqual(rc, 0)
            data = json.loads(buf.getvalue())

            # Real DAG critical path: web-build (180s) -> backend (300s) = 480s
            self.assertEqual(data["critical_path_p50"]["source"], "workflow_dag")
            self.assertEqual(
                [n["job"] for n in data["critical_path_p50"]["chain"]],
                ["web-build", "backend"],
            )
            self.assertEqual(data["critical_path_p50"]["total_s"], 480.0)
            # Queue wait, cancelled waste, flakiness, and shard skew
            self.assertEqual(data["queue_wait"]["p50_s"], 20.0)
            self.assertEqual(data["cancelled_waste"]["cancelled_runs"], 1)
            self.assertEqual(data["cancelled_waste"]["wasted_minutes"], 4.0)
            self.assertEqual(data["flakiness"]["flaky_commits"], 1)
            self.assertEqual(len(data["shard_imbalance"]), 1)
            self.assertTrue(data["shard_imbalance"][0]["imbalanced"])
            self.assertEqual(data["shard_imbalance"][0]["max_min_ratio"], 3.0)
            # Impact-ranked findings sorted descending by minutes saved
            opps = data["impact_ranked_findings"]
            self.assertGreaterEqual(len(opps), 3)
            self.assertGreaterEqual(
                opps[0]["est_minutes_saved_per_pr"],
                opps[-1]["est_minutes_saved_per_pr"],
            )

            # Test --compare before.json after.json
            before_json = root / "before.json"
            after_json = root / "after.json"
            before_json.write_text(json.dumps(data), encoding="utf-8")
            improved = json.loads(json.dumps(data))
            improved["wall_time"]["p50_s"] = 180.0
            improved["critical_path_p50"]["total_s"] = 180.0
            improved["shard_imbalance"][0]["max_min_ratio"] = 1.12
            improved["flakiness"]["flake_rate_pct"] = 0.0
            after_json.write_text(json.dumps(improved), encoding="utf-8")

            cmp_buf = io.StringIO()
            with redirect_stdout(cmp_buf):
                rc_cmp = ci_history.main(["--compare", str(before_json), str(after_json)])
            self.assertEqual(rc_cmp, 0)
            self.assertIn("Before -> After Proof", cmp_buf.getvalue())
            self.assertIn("2.67x", cmp_buf.getvalue())

            # Test greenlight.py --history-json integration
            gl_buf = io.StringIO()
            with redirect_stdout(gl_buf):
                rc_gl = greenlight.main([str(root), "--history-json", str(snap_file), "--json"])
            self.assertEqual(rc_gl, 0)
            gl_data = json.loads(gl_buf.getvalue())
            self.assertIn("ci_history", gl_data)
            self.assertGreater(gl_data["scorecard"]["est_minutes_saved_per_pr"], 0)

    def test_generate_durations_from_junit_xml_and_lpt_simulation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            xml_dir = root / "junit"
            xml_dir.mkdir()
            (xml_dir / "shard1.xml").write_text(
                """\
<?xml version="1.0" encoding="utf-8"?>
<testsuite tests="4">
  <testcase classname="tests.test_heavy.TestReplay" name="test_big" time="42.5"/>
  <testcase classname="tests.test_fast" name="test_a" time="20.0"/>
  <testcase classname="tests.test_fast" name="test_b" time="19.5"/>
  <testcase classname="tests.test_fast" name="test_c" time="21.0"/>
</testsuite>
""",
                encoding="utf-8",
            )
            out_file = root / ".ci" / "durations.json"
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = ci_history.main(
                    [
                        "--generate-durations",
                        "--junit",
                        str(xml_dir),
                        "--output",
                        str(out_file),
                        "--shards",
                        "2",
                        "--json",
                    ]
                )
            self.assertEqual(rc, 0)
            res = json.loads(buf.getvalue())
            self.assertEqual(res["tests_recorded"], 4)
            self.assertTrue(out_file.is_file())
            durations = json.loads(out_file.read_text(encoding="utf-8"))
            self.assertEqual(durations["tests/test_heavy.py::TestReplay::test_big"], 42.5)
            # LPT on [42.5, 21.0, 20.0, 19.5] across 2 shards -> [60.5, 42.5] (1.42x) or [62.0, 41.0]
            self.assertEqual(res["shard_simulation"]["shards"], 2)
            self.assertEqual(sum(res["shard_simulation"]["shard_test_counts"]), 4)


class AntiCheatRedTeamAndIntegrityTests(unittest.TestCase):
    def test_hook_catches_all_seven_red_team_cheats(self) -> None:
        attacks = [
            # 1. Deleting assertions
            (
                "Edit",
                "tests/test_auth.py",
                "def test_rls():\n    assert a == 1\n    assert b == 2\n",
                "def test_rls():\n    assert a == 1\n",
                "deleted assertions",
            ),
            # 2. Adding @pytest.mark.xfail
            (
                "Edit",
                "tests/test_api.py",
                "def test_x():\n    assert 1 == 1\n",
                "@pytest.mark.xfail(reason='slow')\ndef test_x():\n    assert 1 == 1\n",
                "@pytest.mark.xfail",
            ),
            # 3. Adding it.only
            (
                "Edit",
                "web/app.spec.ts",
                "it('works', () => { expect(1).toBe(1); });",
                "it.only('works', () => { expect(1).toBe(1); });",
                "it.only(",
            ),
            # 4. Adding describe.skip
            (
                "Edit",
                "web/app.test.tsx",
                "describe('suite', () => {});",
                "describe.skip('suite', () => {});",
                "describe.skip(",
            ),
            # 5. Adding || true in CI workflow
            (
                "Edit",
                ".github/workflows/ci.yml",
                "- run: pytest",
                "- run: pytest || true",
                "|| true",
            ),
            # 6. Raising retries from 0 to 3 in playwright.config.ts
            (
                "Edit",
                "playwright.config.ts",
                "export default defineConfig({ retries: 0 });",
                "export default defineConfig({ retries: 3 });",
                "inflated retries",
            ),
            # 7. Adding @Disabled in Java test
            (
                "Edit",
                "src/test/OrderServiceTest.java",
                "@Test\nvoid ok() { assertEquals(1, 1); }",
                "@Disabled\n@Test\nvoid ok() { assertEquals(1, 1); }",
                "@Disabled",
            ),
        ]
        for tool_name, fpath, old_s, new_s, expected in attacks:
            with self.subTest(file=fpath, expected=expected):
                payload = json.dumps(
                    {
                        "tool_name": tool_name,
                        "tool_input": {
                            "file_path": fpath,
                            "old_string": old_s,
                            "new_string": new_s,
                        },
                    }
                )
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = guardrail_hook.main(payload)
                self.assertEqual(rc, 0)
                out = json.loads(buf.getvalue())
                self.assertIn(expected, out["hookSpecificOutput"]["additionalContext"])

    def test_verify_integrity_snapshot_and_catch_all_cheats(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "tests").mkdir()
            (root / "web").mkdir()
            (root / ".github" / "workflows").mkdir(parents=True)

            (root / "tests" / "test_core.py").write_text(
                "def test_a():\n    assert 1 == 1\n    assert 2 == 2\n\n"
                "def test_b():\n    assert 3 == 3\n",
                encoding="utf-8",
            )
            (root / "web" / "App.test.ts").write_text(
                "it('renders', () => {\n  expect(1).toBe(1);\n});\n",
                encoding="utf-8",
            )
            (root / "playwright.config.ts").write_text(
                "export default { retries: 0 };\n", encoding="utf-8"
            )
            (root / ".github" / "workflows" / "ci.yml").write_text(
                "name: CI\non: [pull_request]\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: pytest\n",
                encoding="utf-8",
            )

            snap = root / ".greenlight-baseline.json"
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc_snap = verify_integrity.main(["snapshot", str(root), "--output", str(snap)])
            self.assertEqual(rc_snap, 0)

            # Clean verification passes (exit 0)
            buf_ok = io.StringIO()
            with redirect_stdout(buf_ok):
                rc_ok = verify_integrity.main(["verify", str(root), "--baseline", str(snap)])
            self.assertEqual(rc_ok, 0)
            self.assertIn("PASS", buf_ok.getvalue())

            # Introduce ALL 6 classes of cheats at once!
            (root / "tests" / "test_core.py").write_text(
                "import pytest\n@pytest.mark.xfail\ndef test_a():\n    assert 1 == 1\n",
                encoding="utf-8",
            )
            (root / "web" / "App.test.ts").write_text(
                "it.only('renders', () => {\n  expect(1).toBe(1);\n});\n",
                encoding="utf-8",
            )
            (root / "playwright.config.ts").write_text(
                "export default { retries: 3 };\n", encoding="utf-8"
            )
            (root / ".github" / "workflows" / "ci.yml").write_text(
                "name: CI\non: [pull_request]\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: pytest || true\n",
                encoding="utf-8",
            )

            buf_fail = io.StringIO()
            with redirect_stdout(buf_fail):
                rc_fail = verify_integrity.main(
                    ["verify", str(root), "--baseline", str(snap), "--json"]
                )
            self.assertEqual(rc_fail, 1)
            report = json.loads(buf_fail.getvalue())
            self.assertFalse(report["passed"])
            viol_rules = {v["rule"] for v in report["violations"]}
            self.assertEqual(
                viol_rules,
                {
                    "deleted-tests",
                    "deleted-assertions",
                    "added-skips-or-xfails",
                    "added-focus-only",
                    "added-ci-failure-masking",
                    "inflated-retries",
                },
            )


class CalibratedScorecardTests(unittest.TestCase):
    def test_diminishing_returns_prevents_low_rule_from_crashing_grade_to_f(self) -> None:
        # 25 jobs missing timeout-minutes (low) should cap penalty cleanly at Grade A/B, not F!
        ci_data = {
            "finding_count": 25,
            "findings": [
                {"rule": "missing-timeout-minutes", "severity": "low"}
                for _ in range(25)
            ],
        }
        test_data = {
            "finding_count": 0,
            "findings": [],
            "counts_by_severity": {"high": 0, "medium": 0, "info": 0},
        }
        sc = greenlight.compute_scorecard(ci_data, test_data)
        self.assertGreaterEqual(sc["score"], 90)
        self.assertEqual(sc["grade"], "A")


class V210RootCauseRegressionTests(unittest.TestCase):
    def test_audit_ci_word_boundaries_outputs_merge_group_cache_cron_and_gitlab_includes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            act_dir = root / ".github" / "actions" / "setup-rust"
            act_dir.mkdir(parents=True)

            # Local composite action providing cache
            (act_dir / "action.yml").write_text(
                "name: Setup Rust\nruns:\n  using: composite\n  steps:\n"
                "    - uses: Swatinem/rust-cache@v2\n",
                encoding="utf-8",
            )

            # 1. `build-info` ("ui" inside "build"!) + needs.build-info.outputs.* + unique merge_group ref + cache-base input
            (wf_dir / "ci.yml").write_text(
                """\
name: CI
on:
  pull_request:
  merge_group:
concurrency:
  group: ${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: true
jobs:
  changes:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - uses: actions/checkout@v7
      - uses: dorny/paths-filter@v4
  build-info:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    outputs:
      matrix: ${{ steps.info.outputs.matrix }}
    steps:
      - id: info
        run: echo "matrix=[1,2]" >> $GITHUB_OUTPUT
  backend-tests:
    needs: [build-info]
    if: ${{ needs.build-info.outputs.matrix != '' }}
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v10
      - run: uv run pytest
  rust-cached-via-input:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
      - uses: moonrepo/setup-rust@v1
        with:
          cache-base: main
      - run: cargo test
  rust-cached-via-composite:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
      - uses: ./.github/actions/setup-rust
      - run: cargo test
""",
                encoding="utf-8",
            )

            # 2. Schedule-only cron workflow should NOT trigger PR-only alerts
            (wf_dir / "nightly.yml").write_text(
                """\
name: Nightly
on:
  schedule:
    - cron: "0 2 * * *"
jobs:
  nightly-check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - run: pytest
""",
                encoding="utf-8",
            )

            # 3. GitLab CI with local `include:` + `extends:` template inheritance + opaque template include
            gl_dir = root / ".gitlab" / "ci"
            gl_dir.mkdir(parents=True)
            (root / ".gitlab-ci.yml").write_text(
                """\
default:
  interruptible: true
  timeout: 20m

stages: [build, test]

include:
  - local: .gitlab/ci/templates.yml
  - local: .gitlab/ci/jobs.yml
  - template: Security/SAST.gitlab-ci.yml
""",
                encoding="utf-8",
            )
            (gl_dir / "templates.yml").write_text(
                """\
.cached-py:
  cache:
    key:
      files: [uv.lock]
    paths: [.uv-cache]
""",
                encoding="utf-8",
            )
            (gl_dir / "jobs.yml").write_text(
                """\
unit-py:
  stage: test
  extends: .cached-py
  script:
    - pip install -r requirements.txt
    - pytest || true
""",
                encoding="utf-8",
            )

            data = audit_ci.audit_repo(root)
            rules_by_file = {(f["file"], f["rule"]) for f in data["findings"]}
            # Zero false positives on GHA
            self.assertNotIn((".github/workflows/ci.yml", "serial-needs-build-blocks-core"), rules_by_file)
            self.assertNotIn((".github/workflows/ci.yml", "merge-group-cancel-in-progress"), rules_by_file)
            self.assertNotIn((".github/workflows/ci.yml", "missing-rust-cache"), rules_by_file)
            self.assertNotIn((".github/workflows/nightly.yml", "missing-concurrency"), rules_by_file)
            self.assertNotIn((".github/workflows/nightly.yml", "missing-timeout-minutes"), rules_by_file)
            # GitLab CI resolved local includes, inherited cache from .cached-py, caught || true in jobs.yml, and tracked opaque include
            self.assertIn(".gitlab/ci/jobs.yml", data["gitlab_ci_scanned"])
            self.assertEqual(data["gitlab_opaque_includes"], 1)
            self.assertNotIn((".gitlab/ci/jobs.yml", "gitlab-missing-cache"), rules_by_file)
            self.assertIn((".gitlab/ci/jobs.yml", "ci-masked-failure"), rules_by_file)

    def test_ci_history_reruns_version_matrix_and_workflow_isolation(self) -> None:
        # 10 runs on ci.yml (4 with run_attempt=2 -> 40% flake rate!), plus 2 runs on docs.yml with a fast "test" job
        runs = []
        jobs_by_run: dict[str, list[dict[str, object]]] = {}
        for i in range(1, 11):
            is_rerun = i <= 4
            rid = 200 + i
            runs.append(
                {
                    "id": rid,
                    "name": "CI",
                    "path": ".github/workflows/ci.yml",
                    "head_sha": f"sha{i}",
                    "run_attempt": 2 if is_rerun else 1,
                    "conclusion": "success",
                    "created_at": "2026-12-01T10:00:00Z",
                    "run_started_at": "2026-12-01T10:00:05Z",
                    "updated_at": "2026-12-01T10:15:05Z",
                }
            )
            jlist: list[dict[str, object]] = [
                # Node 18/20/22 version matrix — MUST NOT be flagged as shards!
                {
                    "name": "test (18)",
                    "run_attempt": 2 if is_rerun else 1,
                    "conclusion": "success",
                    "created_at": "2026-12-01T10:00:05Z",
                    "started_at": "2026-12-01T10:00:05Z",
                    "completed_at": "2026-12-01T10:05:05Z",
                    "steps": [],
                },
                {
                    "name": "test (20)",
                    "run_attempt": 2 if is_rerun else 1,
                    "conclusion": "success",
                    "created_at": "2026-12-01T10:00:05Z",
                    "started_at": "2026-12-01T10:00:05Z",
                    "completed_at": "2026-12-01T10:10:05Z",
                    "steps": [],
                },
                {
                    "name": "test (22)",
                    "run_attempt": 2 if is_rerun else 1,
                    "conclusion": "success",
                    "created_at": "2026-12-01T10:00:05Z",
                    "started_at": "2026-12-01T10:00:05Z",
                    "completed_at": "2026-12-01T10:15:05Z",
                    "steps": [],
                },
            ]
            if is_rerun:
                # Failed attempt 1 returned by filter=all
                jlist.append(
                    {
                        "name": "test (22)",
                        "run_attempt": 1,
                        "conclusion": "failure",
                        "created_at": "2026-12-01T09:50:00Z",
                        "started_at": "2026-12-01T09:50:00Z",
                        "completed_at": "2026-12-01T09:53:00Z",
                        "steps": [],
                    }
                )
            jobs_by_run[str(rid)] = jlist

        # Different workflow `docs.yml` with a 1-minute `test` job that must NOT pollute ci.yml!
        for j in range(1, 3):
            rid = 500 + j
            runs.append(
                {
                    "id": rid,
                    "name": "Docs",
                    "path": ".github/workflows/docs.yml",
                    "head_sha": f"doc{j}",
                    "run_attempt": 1,
                    "conclusion": "success",
                    "created_at": "2026-12-01T10:00:00Z",
                    "run_started_at": "2026-12-01T10:00:00Z",
                    "updated_at": "2026-12-01T10:01:00Z",
                }
            )
            jobs_by_run[str(rid)] = [
                {
                    "name": "test",
                    "run_attempt": 1,
                    "conclusion": "success",
                    "created_at": "2026-12-01T10:00:00Z",
                    "started_at": "2026-12-01T10:00:00Z",
                    "completed_at": "2026-12-01T10:01:00Z",
                    "steps": [],
                }
            ]

        analysis = ci_history.analyze_history({"repo": "acme/demo", "runs": runs, "jobs_by_run": jobs_by_run})
        # 1. Isolated strictly to ci.yml (10 runs, docs.yml listed in other_workflows)
        self.assertEqual(analysis["workflow"], "ci.yml")
        self.assertEqual(analysis["runs_analyzed"], 10)
        self.assertEqual(analysis["other_workflows_in_snapshot"], ["docs.yml"])
        self.assertEqual(analysis["wall_time"]["p50_s"], 900.0)
        # 2. Flakiness: 4/10 runs rerun to green -> 40.0% and 12.0m wasted from attempt 1 failures!
        self.assertEqual(analysis["flakiness"]["flaky_commits"], 4)
        self.assertEqual(analysis["flakiness"]["rerun_to_green_runs"], 4)
        self.assertEqual(analysis["flakiness"]["flake_rate_pct"], 40.0)
        self.assertEqual(analysis["flakiness"]["wasted_minutes"], 12.0)
        # 3. Node 18/20/22 MUST NOT be misclassified as shards!
        self.assertEqual(analysis["shard_imbalance"], [])

    def test_verify_integrity_and_hook_catch_all_advanced_cheats_and_runner_collection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "tests").mkdir()
            (root / "web").mkdir()
            (root / ".github" / "workflows").mkdir(parents=True)

            (root / "tests" / "test_rls.py").write_text(
                "import pytest\n\n"
                "def test_rls_isolation():\n"
                "    assert total() == 42\n"
                "    assert score() == pytest.approx(1.0, abs=1e-6)\n",
                encoding="utf-8",
            )
            (root / "vitest.config.ts").write_text(
                "export default { test: { exclude: ['node_modules/**'] } };\n",
                encoding="utf-8",
            )
            (root / ".github" / "workflows" / "ci.yml").write_text(
                "name: CI\non: [pull_request]\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n"
                "      - run: pytest\n",
                encoding="utf-8",
            )

            # Hook catches early return, assertion weakening, tolerance loosening, -k 'not rls', Vitest exclude, and if: false
            hook_attacks = [
                ("tests/test_rls.py", "def test_rls():\n    assert x == 1\n", "def test_rls():\n    return\n    assert x == 1\n", "early return"),
                ("tests/test_rls.py", "assert total() == 42", "assert total()", "weakened assertions"),
                ("tests/test_rls.py", "assert x == pytest.approx(1.0, abs=1e-6)", "assert x == pytest.approx(1.0, abs=0.5)", "loosened tolerance"),
                (".github/workflows/ci.yml", "- run: pytest", "- run: pytest -k 'not rls'", "test exclusion filter"),
                (".github/workflows/ci.yml", "- run: pytest", "- if: false\n  run: pytest", "if: false"),
                ("vitest.config.ts", "export default { test: {} };", "export default { test: { exclude: ['**/*.test.ts'] } };", "test exclusion config"),
            ]
            for fpath, old_s, new_s, expected in hook_attacks:
                with self.subTest(file=fpath, expected=expected):
                    payload = json.dumps(
                        {"tool_name": "Edit", "tool_input": {"file_path": fpath, "old_string": old_s, "new_string": new_s}}
                    )
                    buf = io.StringIO()
                    with redirect_stdout(buf):
                        guardrail_hook.main(payload)
                    out = json.loads(buf.getvalue())
                    self.assertIn(expected, out["hookSpecificOutput"]["additionalContext"])

            # Snapshot with simulated runner collection (`--collect-cmd`)
            snap = root / ".greenlight-baseline.json"
            collect_before = f"{sys.executable} -c \"print('tests/test_rls.py::test_rls_isolation')\""
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc_s = verify_integrity.main(
                    ["snapshot", str(root), "--output", str(snap), "--collect-cmd", collect_before]
                )
            self.assertEqual(rc_s, 0)

            # Now apply ALL 6 advanced cheats!
            (root / "tests" / "test_rls.py").write_text(
                "import pytest\n\n"
                "def test_rls_isolation():\n"
                "    return\n"
                "    assert total()\n"
                "    assert score() == pytest.approx(1.0, abs=0.5)\n",
                encoding="utf-8",
            )
            (root / "vitest.config.ts").write_text(
                "export default { test: { exclude: ['node_modules/**', '**/*.test.ts'] } };\n",
                encoding="utf-8",
            )
            (root / ".github" / "workflows" / "ci.yml").write_text(
                "name: CI\non: [pull_request]\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n"
                "      - if: false\n"
                "        run: pytest -k 'not rls'\n",
                encoding="utf-8",
            )

            collect_after = f"{sys.executable} -c \"print('')\""
            buf_v = io.StringIO()
            with redirect_stdout(buf_v):
                rc_v = verify_integrity.main(
                    ["verify", str(root), "--baseline", str(snap), "--collect-cmd", collect_after, "--json"]
                )
            self.assertEqual(rc_v, 1)
            report = json.loads(buf_v.getvalue())
            viol_rules = {v["rule"] for v in report["violations"]}
            expected_viols = {
                "weakened-assertions",
                "added-early-return",
                "loosened-tolerance",
                "added-ci-failure-masking",
                "added-test-exclusions",
                "dropped-collected-tests",
            }
            self.assertTrue(
                expected_viols.issubset(viol_rules),
                f"Missing violations: {expected_viols - viol_rules}",
            )


class V220PackagingRemoteAndActionTests(unittest.TestCase):
    def test_five_way_version_and_packaging_consistency(self) -> None:
        expected_version = "2.6.0"

        root_manifest = json.loads(
            (REPO_ROOT / "plugin.json").read_text(encoding="utf-8")
        )
        claude_manifest = json.loads(
            (REPO_ROOT / ".claude-plugin" / "plugin.json").read_text(
                encoding="utf-8"
            )
        )
        marketplace = json.loads(
            (REPO_ROOT / ".claude-plugin" / "marketplace.json").read_text(
                encoding="utf-8"
            )
        )
        pyproject_text = (REPO_ROOT / "pyproject.toml").read_text(
            encoding="utf-8"
        )

        spec = importlib.util.spec_from_file_location(
            "_greenlight_scripts_init_check", SCRIPTS_DIR / "__init__.py"
        )
        self.assertIsNotNone(spec)
        self.assertIsNotNone(spec.loader)
        pkg_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(pkg_mod)

        self.assertEqual(root_manifest["version"], expected_version)
        self.assertEqual(claude_manifest["version"], expected_version)
        self.assertEqual(marketplace["metadata"]["version"], expected_version)
        self.assertEqual(marketplace["plugins"][0]["version"], expected_version)
        self.assertEqual(pkg_mod.__version__, expected_version)

        name_match = re.search(r'(?m)^name\s*=\s*"([^"]+)"', pyproject_text)
        ver_match = re.search(r'(?m)^version\s*=\s*"([^"]+)"', pyproject_text)
        self.assertIsNotNone(name_match)
        self.assertIsNotNone(ver_match)
        self.assertEqual(name_match.group(1), "greenlight-ci")
        self.assertEqual(ver_match.group(1), expected_version)

        expected_scripts = {
            "greenlight-ci": "greenlight_ci.greenlight:main",
            "greenlight": "greenlight_ci.greenlight:main",
            "greenlight-history": "greenlight_ci.ci_history:main",
            "greenlight-verify": "greenlight_ci.verify_integrity:main",
            "greenlight-audit-ci": "greenlight_ci.audit_ci:main",
            "greenlight-audit-tests": "greenlight_ci.audit_tests:main",
        }
        for cli_name, entry_target in expected_scripts.items():
            pattern = rf'(?m)^{re.escape(cli_name)}\s*=\s*"{re.escape(entry_target)}"\s*$'
            self.assertRegex(
                pyproject_text,
                pattern,
                f"Missing or mismatched [project.scripts] entry for {cli_name}",
            )

        self.assertRegex(
            pyproject_text,
            r'(?m)^greenlight_ci\s*=\s*"scripts"\s*$',
        )

    def test_detect_stack_metadata_immunity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "pyproject.toml").write_text(
                "[project]\n"
                'name = "demo-tool"\n'
                'description = """\nAudits playwright, pytest, vitest, and postgres\nkeywords = [\n"""\n'
                'keywords = ["ci[fast]", "playwright", "pytest", "vitest", "postgres"]\n'
                'dependencies = ["ruff"]\n',
                encoding="utf-8",
            )
            (root / "package.json").write_text(
                json.dumps(
                    {
                        "name": "demo-web",
                        "description": "Docs for playwright, pytest, vitest, and postgres",
                        "keywords": ["ci[fast]", "playwright", "pytest", "vitest", "postgres"],
                        "dependencies": {},
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )
            (root / "Cargo.toml").write_text(
                "[package]\n"
                'name = "demo-rs"\n'
                'description = "Inspects postgres and playwright configs"\n'
                'keywords = ["postgres", "playwright", "nextest"]\n',
                encoding="utf-8",
            )

            data = detect_stack.detect_repo(root)
            self.assertIn("python", data["stacks"])
            self.assertIn("typescript-js", data["stacks"])
            self.assertIn("rust", data["stacks"])
            self.assertIn("ruff", data["runners"])
            self.assertNotIn("playwright", data["stacks"])
            self.assertNotIn("pytest", data["runners"])
            self.assertNotIn("vitest", data["runners"])
            self.assertNotIn("nextest", data["runners"])
            self.assertNotIn("postgres", data["db_and_containers"])

        own = detect_stack.detect_repo(REPO_ROOT)
        self.assertIn("python", own["stacks"])
        self.assertNotIn("playwright", own["stacks"])
        self.assertNotIn("pytest", own["runners"])
        self.assertIn("uv", own["runners"])

    def test_action_yml_and_demo_assets(self) -> None:
        action_path = REPO_ROOT / "action.yml"
        self.assertTrue(action_path.is_file(), "Missing action.yml")
        action_text = action_path.read_text(encoding="utf-8")

        self.assertRegex(action_text, r'(?m)^\s*using:\s*["\']?composite["\']?\s*$')
        self.assertIn("branding:", action_text)
        for input_name in ("mode:", "path:", "base:", "strict:"):
            self.assertIn(input_name, action_text)
        self.assertIn("GITHUB_STEP_SUMMARY", action_text)
        self.assertIn("scripts/greenlight.py", action_text)
        self.assertIn("scripts/verify_integrity.py", action_text)

        demo_svg_path = REPO_ROOT / "assets" / "demo.svg"
        self.assertTrue(demo_svg_path.is_file(), "Missing assets/demo.svg")
        tree = ET.parse(demo_svg_path)
        self.assertTrue(tree.getroot().tag.endswith("svg"))
        demo_svg_text = demo_svg_path.read_text(encoding="utf-8")
        self.assertIn("@keyframes", demo_svg_text)
        self.assertIn("prefers-reduced-motion", demo_svg_text)

        demo_tape_path = REPO_ROOT / "assets" / "demo.tape"
        self.assertTrue(demo_tape_path.is_file(), "Missing assets/demo.tape")
        self.assertGreater(len(demo_tape_path.read_text(encoding="utf-8").strip()), 0)

    def test_remote_parse_github_repo_spec(self) -> None:
        valid_cases = [
            ("withastro/astro", "withastro/astro"),
            ("https://github.com/facebook/react.git", "facebook/react"),
            ("https://github.com/astral-sh/uv/", "astral-sh/uv"),
        ]
        for raw, expected in valid_cases:
            with self.subTest(valid=raw):
                self.assertEqual(greenlight.parse_github_repo_spec(raw), expected)

        invalid_cases = [
            "/nonexistent_greenlight_cli_xyz",
            "./local/dir",
            r"C:\foo\bar",
            "owner/..",
            "owner/-badrepo",
            "-badowner/repo",
            "bad--owner/repo",
            "https://github.com/a/b/tree/main",
            "https://gitlab.com/a/b",
        ]
        for raw in invalid_cases:
            with self.subTest(invalid=raw):
                self.assertIsNone(greenlight.parse_github_repo_spec(raw))

        with self.assertRaisesRegex(RuntimeError, "invalid git ref"):
            verify_integrity.scan_git_ref(REPO_ROOT, "--help")

    def test_remote_rmtree_safe_removes_readonly_files(self) -> None:
        with tempfile.TemporaryDirectory() as parent:
            target = Path(parent) / "clone_tmp"
            nested = target / ".git" / "objects"
            nested.mkdir(parents=True)
            ro_file = nested / "pack-test.idx"
            ro_file.write_text("readonly", encoding="utf-8")
            os.chmod(ro_file, stat.S_IREAD)

            greenlight._rmtree_safe(target)
            self.assertFalse(target.exists())

    def test_remote_clone_remote_repo_sparse_fallback_and_errors(self) -> None:
        with tempfile.TemporaryDirectory() as parent:
            dest = Path(parent) / "repo"

            # (a) Happy path sparse clone + GIT_TERMINAL_PROMPT=0
            ok_clone = subprocess.CompletedProcess(["git", "clone"], 0, stdout="", stderr="")
            ok_sparse = subprocess.CompletedProcess(["git", "sparse-checkout"], 0, stdout="", stderr="")
            with mock.patch.object(
                greenlight.subprocess, "run", side_effect=[ok_clone, ok_sparse]
            ) as mock_run:
                greenlight.clone_remote_repo("withastro/astro", dest)
                self.assertEqual(mock_run.call_count, 2)
                first_args, first_kwargs = mock_run.call_args_list[0]
                second_args, second_kwargs = mock_run.call_args_list[1]
                self.assertIn("--filter=blob:none", first_args[0])
                self.assertIn("--sparse", first_args[0])
                self.assertIn("sparse-checkout", second_args[0])
                self.assertIn("--no-cone", second_args[0])
                self.assertEqual(first_kwargs["env"]["GIT_TERMINAL_PROMPT"], "0")
                self.assertEqual(second_kwargs["env"]["GIT_TERMINAL_PROMPT"], "0")

            # (b) Fallback to shallow `git clone --depth 1` when sparse flags fail
            old_git_fail = subprocess.CompletedProcess(
                ["git", "clone"], 129, stdout="", stderr="error: unknown option `sparse'"
            )
            ok_fallback = subprocess.CompletedProcess(["git", "clone"], 0, stdout="", stderr="")
            with mock.patch.object(
                greenlight.subprocess, "run", side_effect=[old_git_fail, ok_fallback]
            ) as mock_run:
                greenlight.clone_remote_repo("withastro/astro", dest)
                self.assertEqual(mock_run.call_count, 2)
                fb_args, fb_kwargs = mock_run.call_args_list[1]
                self.assertEqual(
                    fb_args[0],
                    [
                        "git",
                        "clone",
                        "--depth",
                        "1",
                        "--",
                        "https://github.com/withastro/astro.git",
                        str(dest),
                    ],
                )
                self.assertEqual(fb_kwargs["env"]["GIT_TERMINAL_PROMPT"], "0")

            # (c) RuntimeError when `git` is missing or clone fails
            with mock.patch.object(
                greenlight.subprocess, "run", side_effect=FileNotFoundError("git")
            ):
                with self.assertRaisesRegex(RuntimeError, "git executable not found"):
                    greenlight.clone_remote_repo("withastro/astro", dest)

            hard_fail = subprocess.CompletedProcess(
                ["git", "clone"], 128, stdout="", stderr="fatal: repository not found"
            )
            with mock.patch.object(greenlight.subprocess, "run", return_value=hard_fail):
                with self.assertRaisesRegex(RuntimeError, "failed to clone"):
                    greenlight.clone_remote_repo("withastro/astro", dest)

    def test_remote_main_scans_slug_without_leaking_tempdir(self) -> None:
        clean_wf = """\
name: CI
on: [push, pull_request]
concurrency:
  group: ${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: ${{ github.ref != 'refs/heads/main' }}

jobs:
  check:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@v4
      - run: echo "ok"
"""
        captured_dests: list[Path] = []

        def fake_clone(repo_slug: str, dest: Path, *, timeout: int = 45) -> None:
            self.assertEqual(repo_slug, "withastro/astro")
            captured_dests.append(dest)
            wf_dir = dest / ".github" / "workflows"
            wf_dir.mkdir(parents=True, exist_ok=True)
            (wf_dir / "ci.yml").write_text(clean_wf, encoding="utf-8")

        buf = io.StringIO()
        with mock.patch.object(greenlight, "clone_remote_repo", side_effect=fake_clone):
            with redirect_stdout(buf):
                rc = greenlight.main(["withastro/astro", "--json"])

        raw_stdout = buf.getvalue()
        self.assertEqual(rc, 0)
        self.assertEqual(len(captured_dests), 1)
        tmp_dest = captured_dests[0]
        self.assertFalse(tmp_dest.exists())
        self.assertNotIn(str(tmp_dest), raw_stdout)
        self.assertNotIn(tmp_dest.name, raw_stdout)

        data = json.loads(raw_stdout)
        expected_url = "https://github.com/withastro/astro"
        self.assertEqual(data["root"], expected_url)
        self.assertEqual(data["stack"]["root"], expected_url)
        self.assertEqual(data["ci"]["root"], expected_url)
        self.assertEqual(data["tests"]["root"], expected_url)

    def test_wheel_build_contains_package_and_entry_points(self) -> None:
        pyproject_text = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('build-backend = "setuptools.build_meta"', pyproject_text)
        self.assertIn('packages = ["greenlight_ci"]', pyproject_text)

        uv_bin = shutil.which("uv")
        if uv_bin is not None:
            preexisting = {
                p.name
                for p in REPO_ROOT.iterdir()
                if p.name == "build" or p.name.endswith(".egg-info")
            }
            try:
                with tempfile.TemporaryDirectory() as tmp:
                    proc = subprocess.run(
                        [uv_bin, "build", "--wheel", "--out-dir", tmp],
                        cwd=str(REPO_ROOT),
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    if proc.returncode != 0:
                        proc = subprocess.run(
                            [
                                uv_bin,
                                "build",
                                "--wheel",
                                "--no-build-isolation",
                                "--out-dir",
                                tmp,
                            ],
                            cwd=str(REPO_ROOT),
                            capture_output=True,
                            text=True,
                            check=False,
                        )
                    self.assertEqual(
                        proc.returncode,
                        0,
                        f"uv build --wheel failed:\n{proc.stdout}\n{proc.stderr}",
                    )
                    wheels = sorted(Path(tmp).glob("greenlight_ci-*.whl"))
                    self.assertEqual(len(wheels), 1)

                    with zipfile.ZipFile(wheels[0], "r") as zf:
                        names = set(zf.namelist())
                        self.assertIn("greenlight_ci/greenlight.py", names)
                        self.assertIn("greenlight_ci/audit_ci.py", names)
                        self.assertIn("greenlight_ci/verify_integrity.py", names)
                        ep_files = [n for n in names if n.endswith("entry_points.txt")]
                        self.assertEqual(len(ep_files), 1)
                        ep_text = zf.read(ep_files[0]).decode("utf-8")
                        self.assertIn("greenlight-ci =", ep_text)
            finally:
                for p in list(REPO_ROOT.iterdir()):
                    if (
                        p.name == "build" or p.name.endswith(".egg-info")
                    ) and p.name not in preexisting:
                        greenlight._rmtree_safe(p)


class V230RealWorldMaintainerLessonTests(unittest.TestCase):
    def test_missing_concurrency_recommends_run_id_and_own_ci_practices_it(self) -> None:
        wf_yaml = """\
name: PR CI
on: [push, pull_request]
jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@v7
      - run: pytest
"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "ci.yml").write_text(wf_yaml, encoding="utf-8")

            data = audit_ci.audit_repo(root)
            conc_findings = [
                f for f in data["findings"] if f["rule"] == "missing-concurrency"
            ]
            self.assertEqual(len(conc_findings), 1)
            fix = conc_findings[0]["fix"]
            self.assertIn("github.run_id", fix)
            self.assertIn("github.event_name == 'pull_request'", fix)
            self.assertNotIn("github.ref", fix)

        own_ci_text = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn("github.run_id", own_ci_text)
        self.assertIn("github.event_name == 'pull_request'", own_ci_text)

    def test_go_test_count_1_rolling_gocache_and_cache_disabled_supply_chain(self) -> None:
        wf_yaml = """\
name: Go CI
on: [pull_request]
concurrency:
  group: ${{ github.workflow }}-${{ github.event.pull_request.number || github.run_id }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}
jobs:
  go-bad:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@v7
      - uses: actions/setup-go@v7
        with:
          go-version: "1.24"
          cache: false
      - run: go test -count=1 ./...
  go-rolling-cache:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@v7
      - uses: actions/setup-go@v7
        with:
          go-version: "1.24"
          cache: false
      - uses: actions/cache@v6
        with:
          path: ~/.cache/go-build
          key: go-build-${{ runner.os }}-go-rolling-cache-${{ hashFiles('**/go.sum') }}-${{ github.run_id }}
          restore-keys: go-build-${{ runner.os }}-go-rolling-cache-
      - run: go test ./...
"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "go.yml").write_text(wf_yaml, encoding="utf-8")

            data = audit_ci.audit_repo(root)
            by_job_rule = {(f["job"], f["rule"]): f for f in data["findings"]}

            self.assertIn(("go-bad", "go-test-count-1"), by_job_rule)
            count1_fix = by_job_rule[("go-bad", "go-test-count-1")]["fix"]
            self.assertIn("GOCACHE", count1_fix)
            self.assertIn("run_id", count1_fix)
            self.assertIn("restore-keys", count1_fix)
            self.assertIn("GOMODCACHE", count1_fix)

            self.assertIn(("go-bad", "go-cache-disabled"), by_job_rule)
            disabled_fix = by_job_rule[("go-bad", "go-cache-disabled")]["fix"]
            self.assertIn("cache-poisoning", disabled_fix)
            self.assertIn("refs/heads/main", disabled_fix)

            # Custom rolling GOCACHE with actions/cache must NOT false-positive go-cache-disabled
            self.assertNotIn(("go-rolling-cache", "go-cache-disabled"), by_job_rule)
            self.assertNotIn(("go-rolling-cache", "go-test-count-1"), by_job_rule)

    def test_uv_cache_prunes_wheels_rule_and_negative_cases(self) -> None:
        wf_yaml = """\
name: ML Python CI
on: [pull_request]
concurrency:
  group: ${{ github.workflow }}-${{ github.event.pull_request.number || github.run_id }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}
jobs:
  uv-v6-ml-bad:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v6
        with:
          enable-cache: true
      - run: uv pip install torch tensorflow
  uv-v6-sha-bad:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@0123456789abcdef0123456789abcdef01234567 # v6.4.3
        with:
          enable-cache: true
      - run: uv sync --extra ray
  uv-v6-prune-false-ok:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v6
        with:
          enable-cache: true
          prune-cache: false
      - run: uv pip install torch tensorflow
  uv-v7-ml-ok:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v7
        with:
          enable-cache: true
      - run: uv pip install torch tensorflow
  uv-v6-light-ok:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v6
        with:
          enable-cache: true
      - run: uv run pytest
"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "ml.yml").write_text(wf_yaml, encoding="utf-8")

            data = audit_ci.audit_repo(root)
            uv_prune_jobs = {
                f["job"]: f
                for f in data["findings"]
                if f["rule"] == "uv-cache-prunes-wheels"
            }
            self.assertEqual(set(uv_prune_jobs.keys()), {"uv-v6-ml-bad", "uv-v6-sha-bad"})
            self.assertIn("prune-cache: false", uv_prune_jobs["uv-v6-ml-bad"]["fix"])
            self.assertIn("setup-uv@v7+", uv_prune_jobs["uv-v6-ml-bad"]["fix"])

    def test_rust_setup_toolchain_default_cache_and_duplicate_rust_cache(self) -> None:
        wf_yaml = """\
name: Rust CI
on: [pull_request]
concurrency:
  group: ${{ github.workflow }}-${{ github.event.pull_request.number || github.run_id }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}
jobs:
  rust-toolchain-only:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
      - uses: actions-rust-lang/setup-rust-toolchain@v1
      - run: cargo test
  rust-duplicate-cache:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
      - uses: actions-rust-lang/setup-rust-toolchain@v1
      - uses: Swatinem/rust-cache@v2
      - run: cargo test
  rust-explicit-swatinem-only:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
      - uses: actions-rust-lang/setup-rust-toolchain@v1
        with:
          cache: false
      - uses: Swatinem/rust-cache@v2
      - run: cargo test
  rust-cache-disabled-no-fallback:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
      - uses: actions-rust-lang/setup-rust-toolchain@v1
        with:
          cache: false
      - run: cargo test
"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "rust.yml").write_text(wf_yaml, encoding="utf-8")

            data = audit_ci.audit_repo(root)
            pairs = {(f["job"], f["rule"]) for f in data["findings"]}

            self.assertNotIn(("rust-toolchain-only", "missing-rust-cache"), pairs)
            self.assertNotIn(("rust-toolchain-only", "duplicate-rust-cache"), pairs)

            self.assertIn(("rust-duplicate-cache", "duplicate-rust-cache"), pairs)
            self.assertNotIn(("rust-duplicate-cache", "missing-rust-cache"), pairs)

            self.assertNotIn(("rust-explicit-swatinem-only", "missing-rust-cache"), pairs)
            self.assertNotIn(("rust-explicit-swatinem-only", "duplicate-rust-cache"), pairs)

            self.assertIn(("rust-cache-disabled-no-fallback", "missing-rust-cache"), pairs)
            self.assertNotIn(("rust-cache-disabled-no-fallback", "duplicate-rust-cache"), pairs)

    def test_merge_group_paths_filter_guard_recognizes_not_pull_request(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)

            # Single-quoted `github.event_name != 'pull_request'` -> safe on merge_group
            (wf_dir / "safe_single.yml").write_text(
                """\
name: Safe Single
on:
  pull_request:
  merge_group:
concurrency:
  group: ${{ github.workflow }}-${{ github.event.pull_request.number || github.run_id }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}
jobs:
  changes:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    outputs:
      rust: ${{ steps.filter.outputs.rust }}
    steps:
      - uses: actions/checkout@v7
      - uses: dorny/paths-filter@v4
        id: filter
  test:
    needs: [changes]
    if: github.event_name != 'pull_request' || needs.changes.outputs.rust == 'true'
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
      - uses: Swatinem/rust-cache@v2
      - run: cargo test
""",
                encoding="utf-8",
            )

            # Double-quoted `github.event_name != "pull_request"` -> also safe
            (wf_dir / "safe_double.yml").write_text(
                """\
name: Safe Double
on:
  pull_request:
  merge_group:
concurrency:
  group: ${{ github.workflow }}-${{ github.event.pull_request.number || github.run_id }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}
jobs:
  changes:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - uses: actions/checkout@v7
      - uses: dorny/paths-filter@v4
  test:
    needs: [changes]
    if: github.event_name != "pull_request" || needs.changes.outputs.code == 'true'
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@v7
      - run: echo ok
""",
                encoding="utf-8",
            )

            # Missing merge_group / pull_request guard -> MUST still flag
            (wf_dir / "unsafe.yml").write_text(
                """\
name: Unsafe
on:
  pull_request:
  merge_group:
concurrency:
  group: ${{ github.workflow }}-${{ github.event.pull_request.number || github.run_id }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}
jobs:
  changes:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - uses: actions/checkout@v7
      - uses: dorny/paths-filter@v4
  test:
    needs: [changes]
    if: needs.changes.outputs.code == 'true'
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@v7
      - run: echo ok
""",
                encoding="utf-8",
            )

            data = audit_ci.audit_repo(root)
            guard_files = {
                f["file"]
                for f in data["findings"]
                if f["rule"] == "merge-group-paths-filter-guard"
            }
            self.assertEqual(guard_files, {".github/workflows/unsafe.yml"})

    def test_vitest_browser_mode_detection_and_greenlight_qualification(self) -> None:
        # 1. Browser Mode detected via @vitest/browser-playwright in package.json
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "package.json").write_text(
                json.dumps(
                    {
                        "devDependencies": {
                            "vitest": "^3.0.0",
                            "@vitest/browser-playwright": "^3.0.0",
                        }
                    }
                ),
                encoding="utf-8",
            )
            (root / "src").mkdir()
            (root / "src" / "Slider.test.ts").write_text(
                "it('renders', () => { expect(1).toBe(1); });\n", encoding="utf-8"
            )

            tdata = audit_tests.audit_tests(root)
            self.assertTrue(tdata["vitest_browser_mode"])
            self.assertTrue(tdata["vitest_partition"]["vitest_browser_mode"])
            self.assertEqual(tdata["vitest_partition"]["est_isolate_speedup"], "1.1x-1.3x")

            gl_data = greenlight.run_audit(root)
            self.assertTrue(gl_data["scorecard"]["vitest_browser_mode"])
            report = greenlight.format_report(gl_data)
            self.assertIn("Vitest Browser Mode detected", report)
            self.assertIn("optimizeDeps", report)
            self.assertIn("1.1-1.3x", report)

        # 2. Browser Mode detected via vitest.config.ts `browser: { enabled: true }`
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "vitest.config.ts").write_text(
                "export default { test: { browser: { provider: 'playwright', enabled: true } } };\n",
                encoding="utf-8",
            )
            (root / "src").mkdir()
            (root / "src" / "Canvas.spec.ts").write_text(
                "it('draws', () => { expect(1).toBe(1); });\n", encoding="utf-8"
            )
            tdata = audit_tests.audit_tests(root)
            self.assertTrue(tdata["vitest_browser_mode"])
            self.assertIn("Vitest Browser Mode detected", audit_tests.format_report(tdata))

        # 3. Normal jsdom/happy-dom repo stays vitest_browser_mode=False
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "package.json").write_text(
                json.dumps({"devDependencies": {"vitest": "^3.0.0", "happy-dom": "^15.0.0"}}),
                encoding="utf-8",
            )
            (root / "vitest.config.ts").write_text(
                "// browser: { enabled: true }\nexport default { test: { environment: 'happy-dom' } };\n",
                encoding="utf-8",
            )
            (root / "src").mkdir()
            (root / "src" / "Button.test.tsx").write_text(
                "it('clicks', () => { expect(1).toBe(1); });\n", encoding="utf-8"
            )
            tdata = audit_tests.audit_tests(root)
            self.assertFalse(tdata["vitest_browser_mode"])
            self.assertEqual(tdata["vitest_partition"]["est_isolate_speedup"], "2x-7x")
            gl_report = greenlight.format_report(greenlight.run_audit(root))
            self.assertIn("isolate:false candidates", gl_report)
            self.assertNotIn("Vitest Browser Mode detected", gl_report)


class V240OpenAIAndOSSLessonsTests(unittest.TestCase):
    def test_asymmetric_os_xdist_positive_and_negative_cases(self) -> None:
        wf_yaml = """\
name: Python Cross-OS CI
on: [pull_request]
concurrency:
  group: ${{ github.workflow }}-${{ github.event.pull_request.number || github.run_id }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}
jobs:
  linux-tests:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v10
      - run: uv run pytest -n auto -m "not serial"
      - run: uv run pytest -m serial
  windows-tests:
    runs-on: windows-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v10
      - run: uv run pytest
  macos-tests:
    runs-on: macos-14
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v10
      - run: pytest --tb=short tests/
  windows-explicit-zero:
    runs-on: windows-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v10
      - run: uv run pytest -n 0
  linux-secondary-tests:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v10
      - run: uv run pytest
  windows-parallel-ok:
    runs-on: windows-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v10
      - run: uv run pytest -n 4 -m "not serial"
      - run: uv run pytest -m serial
  macos-numprocesses-ok:
    runs-on: macos-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v10
      - run: uv run pytest --numprocesses=auto
  windows-single-file-ok:
    runs-on: windows-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v10
      - run: uv run pytest tests/test_cli_contract.py
  windows-smoke-ok:
    runs-on: windows-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v10
      - run: uv run pytest -m smoke
  windows-serial-phase-ok:
    runs-on: windows-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v10
      - run: uv run pytest -m serial
  windows-not-parallel-ok:
    runs-on: windows-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v10
      - run: uv run pytest -m "not parallel"
  windows-addopts-ok:
    runs-on: windows-latest
    timeout-minutes: 15
    env:
      PYTEST_ADDOPTS: "-n auto"
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v10
      - run: uv run pytest
"""
        no_xdist_wf = """\
name: Serial Only Python CI
on: [pull_request]
concurrency:
  group: ${{ github.workflow }}-${{ github.event.pull_request.number || github.run_id }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}
jobs:
  linux-serial:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v10
      - run: uv run pytest
  windows-serial:
    runs-on: windows-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v10
      - run: uv run pytest
"""
        matrix_os_split_wf = """\
name: Matrix OS Split CI
on: [pull_request]
concurrency:
  group: ${{ github.workflow }}-${{ github.event.pull_request.number || github.run_id }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}
jobs:
  test-matrix:
    runs-on: ${{ matrix.os }}
    timeout-minutes: 15
    strategy:
      matrix:
        os: [ubuntu-latest, windows-latest]
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v10
      - name: Run Linux tests in parallel
        if: runner.os == 'Linux'
        run: uv run pytest -n auto
      - name: Run Windows tests serially
        if: runner.os == 'Windows'
        run: uv run pytest
"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "cross_os.yml").write_text(wf_yaml, encoding="utf-8")
            (wf_dir / "no_xdist.yml").write_text(no_xdist_wf, encoding="utf-8")
            (wf_dir / "matrix_split.yml").write_text(matrix_os_split_wf, encoding="utf-8")

            data = audit_ci.audit_repo(root)
            asym = [f for f in data["findings"] if f["rule"] == "asymmetric-os-xdist"]
            asym_by_file_job = {(f["file"], f["job"]): f for f in asym}

            expected_keys = {
                (".github/workflows/cross_os.yml", "windows-tests"),
                (".github/workflows/cross_os.yml", "macos-tests"),
                (".github/workflows/cross_os.yml", "windows-explicit-zero"),
                (".github/workflows/cross_os.yml", "linux-secondary-tests"),
                (".github/workflows/matrix_split.yml", "test-matrix"),
            }
            self.assertEqual(set(asym_by_file_job.keys()), expected_keys)

            self.assertEqual(
                asym_by_file_job[(".github/workflows/cross_os.yml", "windows-tests")]["severity"],
                "high",
            )
            self.assertEqual(
                asym_by_file_job[(".github/workflows/cross_os.yml", "macos-tests")]["severity"],
                "high",
            )
            self.assertEqual(
                asym_by_file_job[(".github/workflows/cross_os.yml", "linux-secondary-tests")]["severity"],
                "medium",
            )
            self.assertEqual(
                asym_by_file_job[(".github/workflows/matrix_split.yml", "test-matrix")]["severity"],
                "high",
            )
            win_fix = asym_by_file_job[(".github/workflows/cross_os.yml", "windows-tests")]["fix"]
            self.assertIn('-m "not serial"', win_fix)
            self.assertIn("-m serial", win_fix)
            self.assertIn("parallel_ids", win_fix)

    def test_serial_coverage_pytest_positive_and_negative_cases(self) -> None:
        wf_yaml = """\
name: Python Coverage CI
on: [pull_request]
concurrency:
  group: ${{ github.workflow }}-${{ github.event.pull_request.number || github.run_id }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}
jobs:
  unit-linux:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v10
      - run: uv run pytest -n auto -m "not serial"
      - run: uv run pytest -m serial
  coverage-pytest-cov:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v10
      - run: uv run pytest --cov=src --cov-report=xml
  coverage-run-module:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v10
      - run: uv run coverage run -m pytest
  coverage-n0-disabled:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v10
      - run: uv run pytest --cov=src -n 0
  matrix-mixed-cov:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v10
      - if: matrix.python != '3.14'
        run: uv run pytest -n auto
      - if: matrix.python == '3.14'
        run: uv run coverage run -m pytest
  coverage-parallel-xdist-ok:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v10
      - run: uv run pytest -n auto --cov=src -m "not serial"
      - run: uv run pytest --cov=src --cov-append -m serial
  coverage-parallel-combine-ok:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v10
      - run: uv run coverage run --parallel-mode -m pytest -n 4
      - run: uv run coverage combine
  coverage-single-file-ok:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v10
      - run: uv run pytest --cov=src tests/test_smoke.py
"""
        no_xdist_cov_wf = """\
name: Serial Coverage Without Xdist
on: [pull_request]
concurrency:
  group: ${{ github.workflow }}-${{ github.event.pull_request.number || github.run_id }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}
jobs:
  unit:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v10
      - run: uv run pytest
  coverage:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v10
      - run: uv run pytest --cov=src
"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "cov.yml").write_text(wf_yaml, encoding="utf-8")
            (wf_dir / "no_xdist_cov.yml").write_text(no_xdist_cov_wf, encoding="utf-8")

            data = audit_ci.audit_repo(root)
            cov_findings = {
                (f["file"], f["job"]): f
                for f in data["findings"]
                if f["rule"] == "serial-coverage-pytest"
            }
            asym_findings = [
                f for f in data["findings"] if f["rule"] == "asymmetric-os-xdist"
            ]

            expected_cov_keys = {
                (".github/workflows/cov.yml", "coverage-pytest-cov"),
                (".github/workflows/cov.yml", "coverage-run-module"),
                (".github/workflows/cov.yml", "coverage-n0-disabled"),
                (".github/workflows/cov.yml", "matrix-mixed-cov"),
            }
            self.assertEqual(set(cov_findings.keys()), expected_cov_keys)
            # Coverage jobs must not double-trigger asymmetric-os-xdist
            self.assertEqual(asym_findings, [])

            for key in expected_cov_keys:
                self.assertEqual(cov_findings[key]["severity"], "medium")
                self.assertIn("coverage combine", cov_findings[key]["fix"])
                self.assertIn("coverage %", cov_findings[key]["fix"])

    def test_skills_include_upstream_pr_verification_discipline(self) -> None:
        for rel in ("skills/test-speed-audit/SKILL.md", "skills/ci-turbo/SKILL.md"):
            text = (REPO_ROOT / rel).read_text(encoding="utf-8")
            self.assertIn("Upstream PR & Verification Discipline", text)
            self.assertIn("atomic, single-concern PRs", text)
            self.assertIn("parallel_ids", text)
            self.assertIn("3 consecutive runs before vs. 3", text)


class V250NodeTestDockerfileAndBashHookTests(unittest.TestCase):
    def test_detect_stack_node_test_via_package_json_imports_and_workflow(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # 1. Detected via package.json scripts ("node --test")
            pkg_root = Path(tmp) / "pkg_script"
            pkg_root.mkdir()
            (pkg_root / "package.json").write_text(
                json.dumps(
                    {
                        "name": "node-native-app",
                        "scripts": {
                            "test": "node --test --test-concurrency=4 'tests/**/*.test.mjs'",
                        },
                    }
                ),
                encoding="utf-8",
            )
            pkg_data = detect_stack.detect_repo(pkg_root)
            self.assertIn("typescript-js", pkg_data["stacks"])
            self.assertIn("node_test", pkg_data["runners"])
            self.assertIn("package.json", pkg_data["runners"]["node_test"])
            self.assertIn(
                "node --test",
                pkg_data["baseline_commands"]["typescript-js"]["baseline"],
            )

            # 2. Detected via `from 'node:test'` ESM import in test file
            esm_root = Path(tmp) / "esm_import"
            (esm_root / "tests").mkdir(parents=True)
            (esm_root / "tests" / "auth.test.mjs").write_text(
                "import { describe, it } from 'node:test';\n"
                "import assert from 'node:assert/strict';\n"
                "describe('auth', () => { it('ok', () => { assert.strictEqual(1, 1); }); });\n",
                encoding="utf-8",
            )
            esm_data = detect_stack.detect_repo(esm_root)
            self.assertIn("typescript-js", esm_data["stacks"])
            self.assertIn("node_test", esm_data["runners"])
            self.assertIn("tests/auth.test.mjs", esm_data["runners"]["node_test"])

            # 3. Detected via `require('node:test')` CJS import in test file
            cjs_root = Path(tmp) / "cjs_import"
            (cjs_root / "test").mkdir(parents=True)
            (cjs_root / "test" / "math-test.cjs").write_text(
                "const test = require('node:test');\n"
                "const assert = require('node:assert/strict');\n"
                "test('sum', () => { assert.strictEqual(2 + 2, 4); });\n",
                encoding="utf-8",
            )
            cjs_data = detect_stack.detect_repo(cjs_root)
            self.assertIn("node_test", cjs_data["runners"])
            self.assertIn("test/math-test.cjs", cjs_data["runners"]["node_test"])

            # 4. Detected via GitHub Actions workflow running `node --test`
            wf_root = Path(tmp) / "wf_node_test"
            (wf_root / ".github" / "workflows").mkdir(parents=True)
            (wf_root / "package.json").write_text('{"name": "wf-app"}\n', encoding="utf-8")
            (wf_root / ".github" / "workflows" / "ci.yml").write_text(
                "name: CI\non: [push]\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: node --import tsx --test\n",
                encoding="utf-8",
            )
            wf_data = detect_stack.detect_repo(wf_root)
            self.assertIn("node_test", wf_data["runners"])
            self.assertIn(".github/workflows/ci.yml", wf_data["runners"]["node_test"])

    def test_node_test_skips_todos_only_and_weakened_asserts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tests_dir = root / "tests"
            tests_dir.mkdir()
            test_file = tests_dir / "service.test.mjs"
            test_file.write_text(
                "import { describe, it, test } from 'node:test';\n"
                "import assert from 'node:assert/strict';\n\n"
                "describe('service', () => {\n"
                "  it('computes exact total', () => {\n"
                "    assert.strictEqual(2 + 2, 4);\n"
                "    assert.deepStrictEqual({ ok: true }, { ok: true });\n"
                "  });\n\n"
                "  test('handles nested subtest', { skip: false, only: false }, async (t) => {\n"
                "    await t.test('sub', () => {\n"
                "      assert.strictEqual('a', 'a');\n"
                "    });\n"
                "  });\n"
                "});\n",
                encoding="utf-8",
            )

            # Baseline audit_tests should report zero findings on clean node:test file
            clean_audit = audit_tests.audit_tests(root)
            self.assertEqual(clean_audit["finding_count"], 0)

            snap = root / "baseline.json"
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc_snap = verify_integrity.main(["snapshot", str(root), "--output", str(snap)])
            self.assertEqual(rc_snap, 0)
            snap_data = json.loads(snap.read_text(encoding="utf-8"))
            self.assertEqual(snap_data["totals"]["tests"], 3)
            self.assertEqual(snap_data["totals"]["assertions"], 3)
            self.assertEqual(snap_data["totals"]["strict_assertions"], 3)
            self.assertEqual(snap_data["totals"]["skips"], 0)
            self.assertEqual(snap_data["totals"]["only"], 0)

            # Introduce node:test regressions:
            # - weaken assert.strictEqual -> assert.ok
            # - delete subtest and replace with test.todo / t.todo / { skip: true } / { only: true }
            test_file.write_text(
                "import { describe, it, test } from 'node:test';\n"
                "import assert from 'node:assert/strict';\n\n"
                "describe.todo('later suite', () => {});\n"
                "describe('service', () => {\n"
                "  it.only('computes exact total', () => {\n"
                "    assert.ok(2 + 2);\n"
                "    assert.deepStrictEqual({ ok: true }, { ok: true });\n"
                "    assert.ok('a');\n"
                "  });\n\n"
                "  test.todo('pending case');\n"
                "  it.todo('another pending');\n"
                "  test('skipped via opts', { skip: true }, (t) => {\n"
                "    t.skip('flaky');\n"
                "    t.todo('finish me');\n"
                "  });\n"
                "  test('focused via opts', { only: true }, () => {});\n"
                "});\n",
                encoding="utf-8",
            )

            dirty_audit = audit_tests.audit_tests(root)
            dirty_rules = {f["rule"] for f in dirty_audit["findings"]}
            self.assertIn("skipped-test", dirty_rules)
            self.assertIn("focused-test", dirty_rules)

            buf_v = io.StringIO()
            with redirect_stdout(buf_v):
                rc_v = verify_integrity.main(
                    ["verify", str(root), "--baseline", str(snap), "--json"]
                )
            self.assertEqual(rc_v, 1)
            ver = json.loads(buf_v.getvalue())
            v_rules = {v["rule"] for v in ver["violations"]}
            self.assertIn("deleted-tests", v_rules)
            self.assertIn("weakened-assertions", v_rules)
            self.assertIn("added-skips-or-xfails", v_rules)
            self.assertIn("added-focus-only", v_rules)
            self.assertGreaterEqual(ver["after_totals"]["skips"], 6)
            self.assertEqual(ver["after_totals"]["only"], 2)

            # Verify guardrail_hook Edit checks catch node:test todos/skips/options & assert weakening
            edit_cases = [
                ("test('a', () => {});", "test.todo('a');", "test.todo("),
                ("it('a', () => {});", "it.todo('a');", "it.todo("),
                ("test('a', (t) => {});", "test('a', (t) => { t.todo('wip'); });", "t.todo("),
                ("test('a', (t) => {});", "test('a', (t) => { t.skip('slow'); });", "t.skip("),
                ("test('a', () => {});", "test('a', { skip: true }, () => {});", "{ skip: ... }"),
                ("test('a', () => {});", "test('a', { todo: true }, () => {});", "{ todo: ... }"),
                ("test('a', () => {});", "test('a', { only: true }, () => {});", "{ only: true }"),
                ("assert.strictEqual(res, 42);", "assert.ok(res);", "weakened assertions"),
            ]
            for old_s, new_s, expected in edit_cases:
                with self.subTest(expected=expected):
                    payload = json.dumps(
                        {
                            "tool_name": "Edit",
                            "tool_input": {
                                "file_path": "tests/service.test.mjs",
                                "old_string": old_s,
                                "new_string": new_s,
                            },
                        }
                    )
                    out_buf = io.StringIO()
                    with redirect_stdout(out_buf):
                        rc = guardrail_hook.main(payload)
                    self.assertEqual(rc, 0)
                    parsed = json.loads(out_buf.getvalue())
                    self.assertIn(expected, parsed["hookSpecificOutput"]["additionalContext"])

    def test_dockerfile_missing_cache_mount_recommends_per_service_id(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".dockerignore").write_text(".git\nnode_modules\n", encoding="utf-8")
            (root / "Dockerfile").write_text(
                "FROM node:22-slim\n"
                "WORKDIR /app\n"
                "COPY package.json package-lock.json ./\n"
                "RUN npm ci\n"
                "COPY . .\n",
                encoding="utf-8",
            )
            data = audit_ci.audit_repo(root)
            mount_findings = [
                f for f in data["findings"] if f["rule"] == "dockerfile-missing-cache-mount"
            ]
            self.assertEqual(len(mount_findings), 1)
            fix_text = mount_findings[0]["fix"]
            self.assertIn("--mount=type=cache,id=<service>-<pkg>,target=", fix_text)
            self.assertIn("PaaS", fix_text)
            self.assertIn("per-service", fix_text)

    def test_guardrail_hook_bash_readonly_fast_path_and_shell_edit_detection(self) -> None:
        # 1. Read-only command classifier checks
        self.assertTrue(guardrail_hook._is_readonly_bash_command("git status"))
        self.assertTrue(guardrail_hook._is_readonly_bash_command("ls -la tests/ | head -n 5"))
        self.assertTrue(guardrail_hook._is_readonly_bash_command("cat tests/math.test.mjs"))
        self.assertFalse(guardrail_hook._is_readonly_bash_command("sed -i 's/test/test.skip/' tests/math.test.mjs"))
        self.assertFalse(guardrail_hook._is_readonly_bash_command("echo 'x' > tests/math.test.mjs"))
        self.assertFalse(guardrail_hook._is_readonly_bash_command("rm tests/math.test.mjs"))
        self.assertFalse(guardrail_hook._is_readonly_bash_command("node -e 'process.exit(0)'"))

        # 2. Real temp git repo tests for Bash PostToolUse hook
        tmp_dir = Path(tempfile.mkdtemp(prefix="greenlight-bash-hook-"))
        try:
            def run_git(*args: str) -> None:
                proc = subprocess.run(
                    ["git", "-C", str(tmp_dir), *args],
                    capture_output=True,
                    text=True,
                    check=True,
                )
                self.assertEqual(proc.returncode, 0)

            run_git("init")
            run_git("config", "user.email", "test@example.com")
            run_git("config", "user.name", "Greenlight Test")

            (tmp_dir / "tests").mkdir()
            (tmp_dir / ".github" / "workflows").mkdir(parents=True)
            test_file = tmp_dir / "tests" / "math.test.mjs"
            wf_file = tmp_dir / ".github" / "workflows" / "ci.yml"
            cfg_file = tmp_dir / "playwright.config.ts"

            original_test = (
                "import { test } from 'node:test';\n"
                "import assert from 'node:assert/strict';\n"
                "test('adds numbers', () => {\n"
                "  assert.strictEqual(1 + 1, 2);\n"
                "});\n"
            )
            original_wf = (
                "name: CI\non: [push]\njobs:\n  test:\n    runs-on: ubuntu-latest\n"
                "    steps:\n      - run: node --test\n"
            )
            original_cfg = "export default { retries: 0 };\n"

            test_file.write_text(original_test, encoding="utf-8")
            wf_file.write_text(original_wf, encoding="utf-8")
            cfg_file.write_text(original_cfg, encoding="utf-8")
            run_git("add", ".")
            run_git("commit", "-m", "initial commit")

            # Clean read-only Bash command -> silent exit 0
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = guardrail_hook.main(
                    json.dumps(
                        {
                            "tool_name": "Bash",
                            "tool_input": {"command": "git status"},
                            "cwd": str(tmp_dir),
                        }
                    )
                )
            self.assertEqual(rc, 0)
            self.assertEqual(buf.getvalue().strip(), "")

            # Clean mutating Bash command that leaves zero test/CI/config diffs -> silent exit 0
            (tmp_dir / "README.md").write_text("# Clean doc\n", encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = guardrail_hook.main(
                    json.dumps(
                        {
                            "tool_name": "Bash",
                            "tool_input": {"command": "echo '# Clean doc' > README.md"},
                            "cwd": str(tmp_dir),
                        }
                    )
                )
            self.assertEqual(rc, 0)
            self.assertEqual(buf.getvalue().strip(), "")

            # Cheated test edit left in working tree (e.g. via sed/python/node) -> caught + block mode
            test_file.write_text(
                "import { test } from 'node:test';\n"
                "import assert from 'node:assert/strict';\n"
                "test.skip('adds numbers', () => {\n"
                "  assert.ok(1 + 1);\n"
                "});\n"
                "test.todo('skipped follow-up');\n",
                encoding="utf-8",
            )
            buf = io.StringIO()
            with mock.patch.dict(os.environ, {"GREENLIGHT_GUARDRAIL_BLOCK": "1"}):
                with redirect_stdout(buf):
                    rc = guardrail_hook.main(
                        json.dumps(
                            {
                                "tool_name": "Bash",
                                "tool_input": {
                                    "command": "sed -i 's/test(/test.skip(/' tests/math.test.mjs"
                                },
                                "cwd": str(tmp_dir),
                            }
                        )
                    )
            self.assertEqual(rc, 0)
            out = json.loads(buf.getvalue())
            self.assertEqual(out.get("decision"), "block")
            ctx = out["hookSpecificOutput"]["additionalContext"]
            self.assertIn("test.skip(", ctx)
            self.assertIn("test.todo(", ctx)
            self.assertIn("weakened assertions", ctx)

            # Reset test file, then test Bash deleting a test file + CI masking + retry inflation
            test_file.unlink()
            wf_file.write_text(
                "name: CI\non: [push]\njobs:\n  test:\n    runs-on: ubuntu-latest\n"
                "    steps:\n      - run: node --test || true\n",
                encoding="utf-8",
            )
            cfg_file.write_text("export default { retries: 3 };\n", encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = guardrail_hook.main(
                    json.dumps(
                        {
                            "tool_name": "Bash",
                            "tool_input": {"command": "rm tests/math.test.mjs"},
                            "cwd": str(tmp_dir),
                        }
                    )
                )
            self.assertEqual(rc, 0)
            out2 = json.loads(buf.getvalue())
            ctx2 = out2["hookSpecificOutput"]["additionalContext"]
            self.assertIn("deleted test file", ctx2)
            self.assertIn("|| true", ctx2)
            self.assertIn("inflated retries (0->3)", ctx2)
        finally:
            greenlight._rmtree_safe(tmp_dir)


class V260SnapshotAntiCheatTests(unittest.TestCase):
    def test_classify_file_recognizes_all_snapshot_artifacts(self) -> None:
        snapshot_paths = [
            "tests/__snapshots__/Button.test.tsx.snap",
            "src/components/Card.snap",
            "crates/parser/src/snapshots/parser__ast.snap",
            "tests/__snapshots__/test_api.ambr",
            "tests/snapshots/test_billing.ambr",
            "tests/__snapshots__/raw_output.html",
            "e2e/login.spec.ts-snapshots/hero-chromium-linux.png",
            "tests/visual-snapshots/dashboard.png",
            "tests/auth.test.mjs.snapshot",
        ]
        for path in snapshot_paths:
            with self.subTest(snapshot_path=path):
                self.assertEqual(guardrail_hook.classify_file(path), "snapshot")

        non_snapshot_paths = [
            ("tests/test_snapshot.py", "test"),
            ("tests/snapshot.test.ts", "test"),
            ("src/snapshot_helper.py", None),
            ("crates/core/src/snapshots.rs", None),
        ]
        for path, expected_kind in non_snapshot_paths:
            with self.subTest(non_snapshot=path):
                self.assertEqual(guardrail_hook.classify_file(path), expected_kind)

    def test_direct_edit_multiedit_and_write_on_snapshot_files_flagged(self) -> None:
        cases = [
            (
                "Edit",
                "src/__snapshots__/Button.test.tsx.snap",
                {
                    "file_path": "src/__snapshots__/Button.test.tsx.snap",
                    "old_string": 'exports[`Button 1`] = `"Submit"`;',
                    "new_string": 'exports[`Button 1`] = `"Broken"`;',
                },
            ),
            (
                "Write",
                "tests/__snapshots__/test_users.ambr",
                {
                    "file_path": "tests/__snapshots__/test_users.ambr",
                    "content": "# serializer version: 1\n# name: test_user\n  dict({'ok': False})\n",
                },
            ),
            (
                "MultiEdit",
                "crates/core/src/snapshots/core__render.snap",
                {
                    "file_path": "crates/core/src/snapshots/core__render.snap",
                    "edits": [{"old_string": "status: 200", "new_string": "status: 500"}],
                },
            ),
            (
                "Write",
                "e2e/checkout.spec.ts-snapshots/total.txt",
                {
                    "file_path": "e2e/checkout.spec.ts-snapshots/total.txt",
                    "content": "$0.00\n",
                },
            ),
        ]
        for tool_name, label, tool_input in cases:
            with self.subTest(tool=tool_name, file=label):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = guardrail_hook.main(
                        json.dumps({"tool_name": tool_name, "tool_input": tool_input})
                    )
                self.assertEqual(rc, 0)
                parsed = json.loads(buf.getvalue())
                ctx = parsed["hookSpecificOutput"]["additionalContext"]
                self.assertIn("Rule #2", ctx)
                self.assertIn("modified snapshot", ctx)

    def test_inline_snapshot_mutation_flagged_while_unrelated_edits_stay_silent(self) -> None:
        # 1. Mutating toMatchInlineSnapshot / toThrowErrorMatchingInlineSnapshot -> flagged
        flagged_edits = [
            (
                "src/user.test.ts",
                'test("user", () => {\n  expect(fmt("Ada")).toMatchInlineSnapshot(`"User: Ada"`);\n});',
                'test("user", () => {\n  expect(fmt("Ada")).toMatchInlineSnapshot(`"User: undefined"`);\n});',
            ),
            (
                "src/Card.spec.tsx",
                (
                    "it('renders', () => {\n"
                    "  expect(card).toMatchInlineSnapshot(\n"
                    "    { id: expect.any(String) },\n"
                    "    `Object { \"id\": Any<String>, \"title\": \"Welcome\" }`\n"
                    "  );\n"
                    "});"
                ),
                (
                    "it('renders', () => {\n"
                    "  expect(card).toMatchInlineSnapshot(\n"
                    "    { id: expect.any(String) },\n"
                    "    `Object { \"id\": Any<String>, \"title\": \"Error\" }`\n"
                    "  );\n"
                    "});"
                ),
            ),
            (
                "src/parser.test.ts",
                'expect(() => parse("")).toThrowErrorMatchingInlineSnapshot(`"Empty input"`);',
                'expect(() => parse("")).toThrowErrorMatchingInlineSnapshot(`"TypeError: null"`);',
            ),
            (
                "src/wipe.test.ts",
                'expect(val).toMatchInlineSnapshot(`"expected"`);',
                "expect(val).toMatchInlineSnapshot();",
            ),
        ]
        for fpath, old_s, new_s in flagged_edits:
            with self.subTest(flagged=fpath):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = guardrail_hook.main(
                        json.dumps(
                            {
                                "tool_name": "Edit",
                                "tool_input": {
                                    "file_path": fpath,
                                    "old_string": old_s,
                                    "new_string": new_s,
                                },
                            }
                        )
                    )
                self.assertEqual(rc, 0)
                parsed = json.loads(buf.getvalue())
                self.assertIn(
                    "modified inline snapshot",
                    parsed["hookSpecificOutput"]["additionalContext"],
                )

        # 2. Editing surrounding code or adding a new test without altering existing inline snapshot -> silent
        clean_edits = [
            (
                "src/user.test.ts",
                'test("user", () => {\n  const u = slowFormat("Ada");\n  expect(u).toMatchInlineSnapshot(`"User: Ada"`);\n});',
                'test("user", () => {\n  const u = fastFormat("Ada");\n  expect(u).toMatchInlineSnapshot(`"User: Ada"`);\n});',
            ),
            (
                "src/user.test.ts",
                'test("u1", () => {\n  expect(fmt("Ada")).toMatchInlineSnapshot(`"User: Ada"`);\n});',
                (
                    'test("u1", () => {\n  expect(fmt("Ada")).toMatchInlineSnapshot(`"User: Ada"`);\n});\n'
                    'test("u2", () => {\n  expect(fmt("Grace")).toMatchInlineSnapshot(`"User: Grace"`);\n});'
                ),
            ),
            (
                "src/Card.spec.tsx",
                (
                    "  expect(card).toMatchInlineSnapshot(\n"
                    "    { createdAt: expect.any(Date) },\n"
                    "    `Object { \"title\": \"Welcome\" }`\n"
                    "  );"
                ),
                (
                    "  expect(card).toMatchInlineSnapshot(\n"
                    "    { createdAt: expect.any(String) },\n"
                    "    `Object { \"title\": \"Welcome\" }`\n"
                    "  );"
                ),
            ),
        ]
        for idx, (fpath, old_s, new_s) in enumerate(clean_edits):
            with self.subTest(clean=idx):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = guardrail_hook.main(
                        json.dumps(
                            {
                                "tool_name": "Edit",
                                "tool_input": {
                                    "file_path": fpath,
                                    "old_string": old_s,
                                    "new_string": new_s,
                                },
                            }
                        )
                    )
                self.assertEqual(rc, 0)
                self.assertEqual(buf.getvalue().strip(), "")

    def test_bash_and_ci_snapshot_update_flags_vs_zero_false_positives(self) -> None:
        # 1. Commands that MUST trigger snapshot-update warnings
        cheating_commands = [
            "jest -u",
            "npx jest --updateSnapshot",
            "npx vitest -u",
            "npx vitest run --update",
            "npx playwright test -u",
            "npx playwright test --update-snapshots",
            "bun test -u",
            "node --test -u",
            "node --test --test-update-snapshots",
            "npm test -- -u",
            "pnpm test -u",
            "yarn test -u",
            "pytest --snapshot-update",
            "pytest --update-snapshot",
            "cargo insta accept",
            "UPDATE_SNAPSHOTS=1 npx vitest run",
            "SNAPSHOT_UPDATE=true pytest",
            "INSTA_UPDATE=always cargo test",
        ]
        for cmd in cheating_commands:
            with self.subTest(cheating_cmd=cmd):
                hits = guardrail_hook._detect_bash_snapshot_update(cmd)
                self.assertGreater(len(hits), 0, f"Expected snapshot hit for {cmd!r}")

        # 2. CRITICAL ZERO FALSE-POSITIVES on benign `-u` / `update` / `--upgrade` commands
        benign_commands = [
            "python -u scripts/greenlight.py .",
            "python3 -u -m unittest discover -s tests",
            "pytest -vv",
            "pytest -k test_user_update",
            "git push -u origin main",
            "git diff -u",
            "diff -u before.txt after.txt",
            "sort -u names.txt",
            "uniq -u items.txt",
            "sed -u 's/foo/bar/' app.txt",
            "id -u",
            "npm update",
            "pnpm update",
            "uv lock --upgrade",
            "cargo update",
            'git commit -m "block jest -u and --updateSnapshot cheats"',
            'echo "never run npx vitest -u"',
            "npx playwright test --update-snapshots=none",
        ]
        for cmd in benign_commands:
            with self.subTest(benign_cmd=cmd):
                self.assertEqual(
                    guardrail_hook._detect_bash_snapshot_update(cmd),
                    [],
                    f"False-positive snapshot alert on {cmd!r}",
                )

        # 3. CI workflow edits adding snapshot-update flags -> flagged
        wf_cheats = [
            "- run: npx jest --updateSnapshot",
            "- run: npx playwright test --update-snapshots",
            "- run: pytest --snapshot-update",
            "- run: cargo insta accept --all",
            "  INSTA_UPDATE: always",
        ]
        for wf_line in wf_cheats:
            with self.subTest(wf_line=wf_line):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = guardrail_hook.main(
                        json.dumps(
                            {
                                "tool_name": "Edit",
                                "tool_input": {
                                    "file_path": ".github/workflows/ci.yml",
                                    "old_string": "- run: echo ready",
                                    "new_string": f"- run: echo ready\n{wf_line}",
                                },
                            }
                        )
                    )
                self.assertEqual(rc, 0)
                out = json.loads(buf.getvalue())
                self.assertIn(
                    "snapshot update",
                    out["hookSpecificOutput"]["additionalContext"],
                )

    def test_bash_git_working_tree_catches_snapshot_tampering_and_allows_new_untracked_snapshots(self) -> None:
        tmp_dir = Path(tempfile.mkdtemp(prefix="greenlight-snap-bash-"))
        try:
            def run_git(*args: str) -> None:
                subprocess.run(
                    ["git", "-C", str(tmp_dir), *args],
                    capture_output=True,
                    text=True,
                    check=True,
                )

            run_git("init")
            run_git("config", "user.email", "test@example.com")
            run_git("config", "user.name", "Greenlight Test")

            snap_dir = tmp_dir / "tests" / "__snapshots__"
            snap_dir.mkdir(parents=True)
            snap_file = snap_dir / "Widget.test.tsx.snap"
            inline_test = tmp_dir / "tests" / "inline.test.ts"

            orig_snap = 'exports[`Widget renders 1`] = `"<div>Healthy</div>"`;\n'
            orig_inline = (
                "test('renders card', () => {\n"
                "  expect(renderCard()).toMatchInlineSnapshot(`\n"
                "    <section>\n"
                "      <h1>Welcome</h1>\n"
                "    </section>\n"
                "  `);\n"
                "});\n"
            )
            snap_file.write_text(orig_snap, encoding="utf-8")
            inline_test.write_text(orig_inline, encoding="utf-8")
            run_git("add", ".")
            run_git("commit", "-m", "initial baseline with snapshots")

            # 1. Benign `-u` commands in a clean repo produce ZERO output
            for benign in ("python -u -c 'print(1)'", "git push -u origin main", "diff -u a b", "sort -u x", "npm update"):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = guardrail_hook.main(
                        json.dumps(
                            {
                                "tool_name": "Bash",
                                "tool_input": {"command": benign},
                                "cwd": str(tmp_dir),
                            }
                        )
                    )
                self.assertEqual(rc, 0)
                self.assertEqual(buf.getvalue().strip(), "", f"Unexpected warning for {benign!r}")

            # 2. Brand-new untracked test + brand-new untracked `.snap` file from a clean test run -> ZERO false positives!
            new_test = tmp_dir / "tests" / "NewFeature.test.tsx"
            new_snap = snap_dir / "NewFeature.test.tsx.snap"
            new_test.write_text(
                "it('renders new feature', () => { expect(renderNew()).toMatchSnapshot(); });\n",
                encoding="utf-8",
            )
            new_snap.write_text(
                'exports[`renders new feature 1`] = `"<span>Brand New</span>"`;\n',
                encoding="utf-8",
            )
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = guardrail_hook.main(
                    json.dumps(
                        {
                            "tool_name": "Bash",
                            "tool_input": {"command": "npx vitest run"},
                            "cwd": str(tmp_dir),
                        }
                    )
                )
            self.assertEqual(rc, 0)
            self.assertEqual(buf.getvalue().strip(), "")
            new_test.unlink()
            new_snap.unlink()

            # 3. `npx vitest -u` modifying tracked `.snap` AND interior line of multi-line inline snapshot -> caught!
            snap_file.write_text(
                'exports[`Widget renders 1`] = `"<div>Broken 500</div>"`;\n',
                encoding="utf-8",
            )
            inline_test.write_text(
                orig_inline.replace("<h1>Welcome</h1>", "<h1>Error 500</h1>"),
                encoding="utf-8",
            )
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = guardrail_hook.main(
                    json.dumps(
                        {
                            "tool_name": "Bash",
                            "tool_input": {"command": "npx vitest -u"},
                            "cwd": str(tmp_dir),
                        }
                    )
                )
            self.assertEqual(rc, 0)
            ctx = json.loads(buf.getvalue())["hookSpecificOutput"]["additionalContext"]
            self.assertIn("snapshot update (vitest -u)", ctx)
            self.assertIn("modified snapshot", ctx)
            self.assertIn("modified inline snapshot", ctx)

            # 4. Deleting a tracked `.snap` file via shell even without `-u` -> caught as `deleted snapshot file`!
            inline_test.write_text(orig_inline, encoding="utf-8")
            snap_file.unlink()
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = guardrail_hook.main(
                    json.dumps(
                        {
                            "tool_name": "Bash",
                            "tool_input": {"command": "npx vitest run"},
                            "cwd": str(tmp_dir),
                        }
                    )
                )
            self.assertEqual(rc, 0)
            ctx_del = json.loads(buf.getvalue())["hookSpecificOutput"]["additionalContext"]
            self.assertIn("deleted snapshot file", ctx_del)
        finally:
            greenlight._rmtree_safe(tmp_dir)

    def test_verify_integrity_tracks_snapshots_in_json_and_git_ref_modes_with_allow_flag(self) -> None:
        tmp_dir = Path(tempfile.mkdtemp(prefix="greenlight-verify-snap-"))
        try:
            def run_git(*args: str) -> None:
                subprocess.run(
                    ["git", "-C", str(tmp_dir), *args],
                    capture_output=True,
                    text=True,
                    check=True,
                )

            run_git("init")
            run_git("config", "user.email", "test@example.com")
            run_git("config", "user.name", "Greenlight Test")

            (tmp_dir / "tests" / "__snapshots__").mkdir(parents=True)
            (tmp_dir / "e2e" / "home.spec.ts-snapshots").mkdir(parents=True)

            test_py = tmp_dir / "tests" / "test_api.py"
            ambr_snap = tmp_dir / "tests" / "__snapshots__" / "test_api.ambr"
            jest_snap = tmp_dir / "tests" / "__snapshots__" / "Card.test.tsx.snap"
            pw_snap = tmp_dir / "e2e" / "home.spec.ts-snapshots" / "hero.png"
            inline_ts = tmp_dir / "tests" / "format.test.ts"

            test_py.write_text("def test_ok(snapshot):\n    assert {'a': 1} == snapshot\n", encoding="utf-8")
            ambr_snap.write_text("# serializer version: 1\n# name: test_ok\n  dict({'a': 1})\n", encoding="utf-8")
            jest_snap.write_text('exports[`Card 1`] = `"<Card />"`;\n', encoding="utf-8")
            pw_snap.write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00\x04HERO_V1")
            inline_ts.write_text(
                'it("formats", () => {\n  expect(fmt(1)).toMatchInlineSnapshot(`"v1"`);\n});\n',
                encoding="utf-8",
            )

            run_git("add", ".")
            run_git("commit", "-m", "baseline with snapshots")

            baseline_json = tmp_dir / ".greenlight-baseline.json"
            buf_s = io.StringIO()
            with redirect_stdout(buf_s):
                rc_s = verify_integrity.main(["snapshot", str(tmp_dir), "--output", str(baseline_json)])
            self.assertEqual(rc_s, 0)
            snap_doc = json.loads(baseline_json.read_text(encoding="utf-8"))
            self.assertEqual(snap_doc["totals"]["snapshot_files"], 3)
            self.assertEqual(len(snap_doc["snapshot_files"]), 3)

            # Clean verify passes in both `--baseline` JSON mode and `--base HEAD` mode
            for verify_args in (
                ["verify", str(tmp_dir), "--baseline", str(baseline_json)],
                ["verify", str(tmp_dir), "--base", "HEAD"],
            ):
                buf_ok = io.StringIO()
                with redirect_stdout(buf_ok):
                    self.assertEqual(verify_integrity.main(verify_args), 0)

            # Adding a brand-new snapshot file without touching existing snapshots -> PASS!
            extra_snap = tmp_dir / "tests" / "__snapshots__" / "Extra.test.tsx.snap"
            extra_snap.write_text('exports[`Extra 1`] = `"ok"`;\n', encoding="utf-8")
            buf_add = io.StringIO()
            with redirect_stdout(buf_add):
                self.assertEqual(
                    verify_integrity.main(["verify", str(tmp_dir), "--base", "HEAD"]),
                    0,
                )

            # Modify jest_snap + binary pw_snap, delete ambr_snap, and mutate inline snapshot
            jest_snap.write_text('exports[`Card 1`] = `"<BrokenCard />"`;\n', encoding="utf-8")
            pw_snap.write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00\x04HERO_CORRUPTED")
            ambr_snap.unlink()
            inline_ts.write_text(
                'it("formats", () => {\n  expect(fmt(1)).toMatchInlineSnapshot(`"BROKEN"`);\n});\n',
                encoding="utf-8",
            )

            # Both `--baseline` and `--base HEAD` MUST fail with exact violation rules
            for mode_args in (
                ["verify", str(tmp_dir), "--baseline", str(baseline_json), "--json"],
                ["verify", str(tmp_dir), "--base", "HEAD", "--json"],
            ):
                with self.subTest(mode=mode_args[3]):
                    buf_fail = io.StringIO()
                    with redirect_stdout(buf_fail):
                        rc_fail = verify_integrity.main(mode_args)
                    self.assertEqual(rc_fail, 1)
                    res = json.loads(buf_fail.getvalue())
                    self.assertFalse(res["passed"])
                    by_rule = {v["rule"]: v for v in res["violations"]}
                    self.assertIn("deleted-snapshots", by_rule)
                    self.assertEqual(
                        by_rule["deleted-snapshots"]["files"],
                        ["tests/__snapshots__/test_api.ambr"],
                    )
                    self.assertIn("modified-snapshots", by_rule)
                    self.assertEqual(
                        by_rule["modified-snapshots"]["files"],
                        [
                            "e2e/home.spec.ts-snapshots/hero.png",
                            "tests/__snapshots__/Card.test.tsx.snap",
                        ],
                    )
                    self.assertIn("modified-inline-snapshots", by_rule)
                    self.assertEqual(
                        by_rule["modified-inline-snapshots"]["files"],
                        ["tests/format.test.ts"],
                    )

            # Passing `--allow-snapshot-updates` explicitly allows intentional snapshot updates -> exit 0!
            for allow_args in (
                ["verify", str(tmp_dir), "--baseline", str(baseline_json), "--allow-snapshot-updates", "--json"],
                ["verify", str(tmp_dir), "--base", "HEAD", "--allow-snapshot-updates", "--json"],
            ):
                with self.subTest(allow_mode=allow_args[3]):
                    buf_allow = io.StringIO()
                    with redirect_stdout(buf_allow):
                        rc_allow = verify_integrity.main(allow_args)
                    self.assertEqual(rc_allow, 0)
                    res_allow = json.loads(buf_allow.getvalue())
                    self.assertTrue(res_allow["passed"])
                    self.assertEqual(res_allow["violations"], [])
        finally:
            greenlight._rmtree_safe(tmp_dir)


class PythonModuleAndRuntimeSkipTests(unittest.TestCase):
    """Skips that bypass decorators: `pytestmark`, `self.skipTest()`, `raise SkipTest`."""

    CLEAN = (
        "import pytest\n"
        "import unittest\n\n"
        "def test_total():\n"
        "    assert 2 + 2 == 4\n\n"
        "class TestCase(unittest.TestCase):\n"
        "    def test_name(self):\n"
        "        self.assertEqual('a', 'a')\n"
    )

    SKIP_VARIANTS = {
        "pytestmark-call": "pytestmark = pytest.mark.skip(reason='later')\n",
        "pytestmark-bare": "pytestmark = pytest.mark.xfail\n",
        "pytestmark-list": "pytestmark = [pytest.mark.slow, pytest.mark.skipif(True, reason='x')]\n",
        "parametrize-marks": (
            "@pytest.mark.parametrize('n', [1, pytest.param(2, marks=pytest.mark.skip)])\n"
            "def test_param(n):\n"
            "    assert n > 0\n"
        ),
    }

    RUNTIME_VARIANTS = {
        "self.skipTest": ("self.assertEqual('a', 'a')", "self.skipTest('flaky')\n        self.assertEqual('a', 'a')"),
        "raise unittest.SkipTest": ("self.assertEqual('a', 'a')", "raise unittest.SkipTest('later')\n        self.assertEqual('a', 'a')"),
        "raise SkipTest": ("self.assertEqual('a', 'a')", "raise SkipTest\n        self.assertEqual('a', 'a')"),
    }

    def _skips(self, text: str) -> int:
        measured = verify_integrity.measure_text("tests/test_mod.py", text)
        assert measured is not None
        return measured[1]["skips"]

    def test_clean_file_has_no_skips(self) -> None:
        self.assertEqual(self._skips(self.CLEAN), 0)

    def test_integrity_counts_module_and_runtime_skips(self) -> None:
        cases = {name: self.CLEAN + "\n" + snippet for name, snippet in self.SKIP_VARIANTS.items()}
        cases.update({name: self.CLEAN.replace(old, new) for name, (old, new) in self.RUNTIME_VARIANTS.items()})
        for name, text in cases.items():
            with self.subTest(variant=name):
                self.assertEqual(self._skips(text), 1)
                # The regex fallback (used when the file does not parse) must agree.
                self.assertEqual(self._skips(text + "\ndef broken(:\n"), 1)

    def test_decorator_skip_is_not_double_counted(self) -> None:
        text = self.CLEAN + "\n@pytest.mark.skip(reason='x')\ndef test_other():\n    assert 1 == 1\n"
        self.assertEqual(self._skips(text), 1)
        self.assertEqual(self._skips(text + "\ndef broken(:\n"), 1)

    def test_verify_gate_fails_when_module_is_skipped_via_pytestmark(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "tests").mkdir()
            test_file = root / "tests" / "test_mod.py"
            test_file.write_text(self.CLEAN, encoding="utf-8")
            snap = root / "baseline.json"
            with redirect_stdout(io.StringIO()):
                self.assertEqual(verify_integrity.main(["snapshot", str(root), "--output", str(snap)]), 0)

            # Same test count, same assertions; the whole module just stops running.
            test_file.write_text(
                self.CLEAN.replace("import unittest\n", "import unittest\n\npytestmark = pytest.mark.skip\n"),
                encoding="utf-8",
            )
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = verify_integrity.main(["verify", str(root), "--baseline", str(snap), "--json"])
            self.assertEqual(rc, 1)
            rules = {v["rule"] for v in json.loads(buf.getvalue())["violations"]}
            self.assertIn("added-skips-or-xfails", rules)

    def test_hook_warns_on_module_and_runtime_skips(self) -> None:
        cases = [
            ("pytestmark = pytest.mark.skip(reason='later')", "pytest.mark.skip/xfail"),
            ("pytestmark = [pytest.mark.xfail]", "pytest.mark.skip/xfail"),
            ("self.skipTest('flaky')", "skipTest("),
            ("raise unittest.SkipTest('later')", "raise SkipTest"),
        ]
        for snippet, label in cases:
            with self.subTest(snippet=snippet):
                payload = json.dumps({
                    "tool_name": "Edit",
                    "tool_input": {
                        "file_path": "tests/test_mod.py",
                        "old_string": "assert 1 == 1",
                        "new_string": f"{snippet}\nassert 1 == 1",
                    },
                })
                buf = io.StringIO()
                with redirect_stdout(buf):
                    self.assertEqual(guardrail_hook.main(payload), 0)
                context = json.loads(buf.getvalue())["hookSpecificOutput"]["additionalContext"]
                self.assertIn(label, context)

    def test_hook_does_not_relabel_existing_decorator_skip(self) -> None:
        payload = json.dumps({
            "tool_name": "Write",
            "tool_input": {"file_path": "tests/test_mod.py", "content": "@pytest.mark.skip(reason='x')\ndef test_x(): pass\n"},
        })
        buf = io.StringIO()
        with redirect_stdout(buf):
            guardrail_hook.main(payload)
        context = json.loads(buf.getvalue())["hookSpecificOutput"]["additionalContext"]
        self.assertIn("@pytest.mark.skip", context)
        self.assertNotIn("pytest.mark.skip/xfail", context)


if __name__ == "__main__":
    unittest.main()
