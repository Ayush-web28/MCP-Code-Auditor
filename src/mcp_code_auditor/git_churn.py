"""Git churn analysis correlated with AST cyclomatic complexity."""

import subprocess
from collections import Counter
from pathlib import Path

from mcp_code_auditor.complexity import analyze_codebase
from mcp_code_auditor.models import ChurnHotspot, ChurnReport


def analyze_git_churn(target: Path, limit: int = 10) -> ChurnReport:
    """Inspect `git log` for frequently modified Python files and correlate with complexity."""
    if not target.exists():
        raise FileNotFoundError(f"Path does not exist: {target}")

    repo_dir = target if target.is_dir() else target.parent
    result = subprocess.run(
        ["git", "-C", str(repo_dir), "log", "--name-only", "--pretty=format:"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(
            f"git log failed for {repo_dir}: {result.stderr.strip() or 'not a git repository'}"
        )

    commit_counts: Counter[str] = Counter()
    for line in result.stdout.splitlines():
        cleaned = line.strip().replace("\\", "/")
        if cleaned.endswith(".py"):
            commit_counts[cleaned] += 1

    _, per_file_stats = analyze_codebase(repo_dir)

    hotspots: list[ChurnHotspot] = []
    for rel_path, stats in per_file_stats.items():
        commits = commit_counts.get(rel_path, 0)
        if commits == 0:
            continue
        score = round(commits * stats.max_complexity, 2)
        hotspots.append(
            ChurnHotspot(
                file=rel_path,
                commits=commits,
                max_complexity=stats.max_complexity,
                avg_complexity=stats.avg_complexity,
                hotspot_score=score,
            )
        )

    hotspots.sort(key=lambda h: h.hotspot_score, reverse=True)
    return ChurnReport(target_path=str(repo_dir), hotspots=hotspots[: max(1, limit)])
