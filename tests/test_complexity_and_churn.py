"""Unit tests for complexity, dead-code, and git churn analyzers."""

import subprocess
from pathlib import Path

from mcp_code_auditor.complexity import analyze_codebase
from mcp_code_auditor.git_churn import analyze_git_churn


def test_complexity_and_dead_code(tmp_path: Path) -> None:
    sample = tmp_path / "logic.py"
    sample.write_text(
        '''
def used_complex(x: int) -> int:
    if x > 10:
        for i in range(x):
            if i % 2 == 0 or i % 3 == 0:
                return i
    elif x < 0:
        while x < 0:
            x += 1
    return x

def never_called() -> None:
    pass

def main() -> None:
    used_complex(5)
''',
        encoding="utf-8",
    )

    report, stats = analyze_codebase(tmp_path, complexity_threshold=5)
    assert report.files_analyzed == 1
    assert any(f.name == "used_complex" and f.complexity >= 6 for f in report.high_complexity_functions)
    unused_names = {s.name for s in report.unused_symbols}
    assert "never_called" in unused_names
    assert "used_complex" not in unused_names
    assert stats["logic.py"].max_complexity >= 6


def test_git_churn_hotspots(tmp_path: Path) -> None:
    subprocess.run(["git", "init"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=tmp_path, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=tmp_path, check=True)

    hot_file = tmp_path / "hot.py"
    for i in range(3):
        hot_file.write_text(
            f"def f(x):\n    if x > {i}:\n        return x\n    return 0\n",
            encoding="utf-8",
        )
        subprocess.run(["git", "add", "hot.py"], cwd=tmp_path, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", f"commit {i}"], cwd=tmp_path, check=True, capture_output=True)

    churn = analyze_git_churn(tmp_path, limit=5)
    assert len(churn.hotspots) == 1
    assert churn.hotspots[0].file == "hot.py"
    assert churn.hotspots[0].commits == 3
    assert churn.hotspots[0].max_complexity == 2
    assert churn.hotspots[0].hotspot_score == 6.0
