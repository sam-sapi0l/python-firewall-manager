"""Fail when tests are removed, weakened or skipped, or the coverage floor drops.

  check_tests.py compare BASE   compare the tests in BASE with the working tree
  check_tests.py report FILE    check that a JUnit report has no skipped tests

Changing or removing an existing test needs a commit line that explains it:
  Test-Change: <reason>
"""

import ast
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

BANNED = {"skip", "skipif", "xfail", "importorskip", "skipTest"}


def git(*args: str) -> str:
    return subprocess.run(
        ["git", *args], check=True, capture_output=True, text=True
    ).stdout


def tests_in(source: str) -> dict[str, ast.AST]:
    """Map each test name to its syntax tree, so comments and layout do not count."""
    found: dict[str, ast.AST] = {}

    def walk(body: list[ast.stmt], prefix: str) -> None:
        for node in body:
            if isinstance(node, ast.ClassDef):
                walk(node.body, f"{prefix}{node.name}.")
            elif isinstance(node, ast.FunctionDef) and node.name.startswith("test"):
                if prefix + node.name in found:
                    raise SystemExit(f"duplicate test name: {prefix}{node.name}")
                found[prefix + node.name] = node

    walk(ast.parse(source).body, "")
    return found


def support_code(source: str) -> str:
    """Everything outside the tests: fixtures, helpers and parameter lists."""
    tree = ast.parse(source)
    tree.body = [
        n
        for n in tree.body
        if not (isinstance(n, ast.FunctionDef) and n.name.startswith("test"))
    ]
    return ast.dump(tree)


def has_assertion(node: ast.AST) -> bool:
    for child in ast.walk(node):
        if isinstance(child, ast.Assert) and not isinstance(child.test, ast.Constant):
            return True
        if isinstance(child, ast.Attribute) and child.attr == "raises":
            return True
    return False


def static_problems(name: str, source: str) -> list[str]:
    problems = []
    for node in ast.walk(ast.parse(source)):
        used = (
            node.attr if isinstance(node, ast.Attribute) else getattr(node, "id", None)
        )
        if used in BANNED:
            problems.append(f"{name}:{node.lineno}: uses {used}")  # type: ignore[attr-defined]
    problems += [
        f"{name}: {test} has no assertion"
        for test, node in tests_in(source).items()
        if not has_assertion(node)
    ]
    return problems


def changes(name: str, old: str, new: str) -> list[str]:
    before, after = tests_in(old), tests_in(new)
    found = [f"{name}: {test} was removed" for test in before if test not in after]
    found += [
        f"{name}: {test} was changed"
        for test in before
        if test in after and ast.dump(before[test]) != ast.dump(after[test])
    ]
    if support_code(old) != support_code(new):
        found.append(f"{name}: shared test code was changed")
    return found


def coverage_floor(pyproject: str) -> int:
    match = re.search(r"^fail_under = (\d+)", pyproject, re.MULTILINE)
    return int(match[1]) if match else 0


def compare(base: str) -> int:
    current = {str(p): p.read_text() for p in sorted(Path("tests").rglob("*.py"))}
    problems = [
        p for name, source in current.items() for p in static_problems(name, source)
    ]

    fork = git("merge-base", base, "HEAD").strip()
    changed: list[str] = []
    for name in git("ls-tree", "-r", "--name-only", fork, "--", "tests").splitlines():
        if name.endswith(".py"):
            changed += changes(
                name, git("show", f"{fork}:{name}"), current.get(name, "")
            )

    if git("ls-tree", "--name-only", fork, "--", "pyproject.toml"):
        old_floor = coverage_floor(git("show", f"{fork}:pyproject.toml"))
        if coverage_floor(Path("pyproject.toml").read_text()) < old_floor:
            problems.append(f"coverage floor is below {old_floor}")

    log = git("log", "--format=%B", f"{fork}..HEAD").splitlines()
    reasons = [
        line for line in log if line.startswith("Test-Change: ") and line[13:].strip()
    ]
    for line in changed + reasons:
        print(line)
    if changed and not reasons:
        problems.append(
            "existing tests changed without a 'Test-Change: <reason>' commit line"
        )
    for problem in problems:
        print(f"ERROR {problem}")
    print(f"{sum(len(tests_in(s)) for s in current.values())} test functions checked")
    return 1 if problems else 0


def report(path: str) -> int:
    cases = list(ET.parse(path).iter("testcase"))  # nosec B314 - our own pytest report
    skipped = [c.get("name") for c in cases if c.find("skipped") is not None]
    for suite in ("qa", "security"):
        print(
            f"{suite}: {sum(suite in (c.get('classname') or '').split('.') for c in cases)}"
        )
    print(f"total: {len(cases)}, skipped: {skipped}")
    return 1 if skipped or not cases else 0


if __name__ == "__main__":
    command, argument = sys.argv[1:]
    sys.exit({"compare": compare, "report": report}[command](argument))
