"""Verify the exact findings even when Bandit ignores every inline exemption."""
import ast
import json
from pathlib import Path
import subprocess
import sys


EXPECTED = {
    ("backend/agent.py", "B103", "os.chmod(SOCK,0o620)  # nosec B103"),
    ("backend/system_tools.py", "B404", "import subprocess  # nosec B404"),
    ("backend/system_tools.py", "B603", "return subprocess.run(  # nosec B603"),
}


def main():
    root = Path(__file__).resolve().parents[1]
    result = subprocess.run(
        [sys.executable, "-m", "bandit", "-q", "-r", "backend", "-l",
         "--ignore-nosec", "--format", "json"],
        cwd=root, stdout=subprocess.PIPE, timeout=300, check=False,
    )
    if result.returncode not in (0, 1):
        raise SystemExit("Bandit failed to execute")
    report = json.loads(result.stdout)
    if report["errors"]:
        raise SystemExit("Bandit could not inspect all files")
    seen = []
    for finding in report["results"]:
        path = (root / finding["filename"]).resolve()
        number = finding["line_number"]
        text = path.read_text(encoding="utf-8")
        # B603 reports the first argument on multiline calls.
        if finding["test_id"] == "B603":
            calls = [node for node in ast.walk(ast.parse(text))
                     if isinstance(node, ast.Call) and ast.unparse(node.func) == "subprocess.run"
                     and node.lineno <= number <= node.end_lineno]
            if len(calls) != 1:
                raise SystemExit("Unreviewed process call")
            number = calls[0].lineno
        source = text.splitlines()[number - 1].strip()
        item = (path.relative_to(root).as_posix(), finding["test_id"], source)
        print(item[0], number, item[1], finding["issue_severity"])
        seen.append(item)
    if len(seen) != len(EXPECTED) or set(seen) != EXPECTED:
        raise SystemExit("Unexpected Bandit findings or stale exceptions. Review the diff.")


if __name__ == "__main__":
    main()
