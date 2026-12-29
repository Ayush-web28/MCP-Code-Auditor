"""Pydantic models for structured MCP tool outputs."""

from typing import Literal
from pydantic import BaseModel, Field


class SecurityFinding(BaseModel):
    """A single security vulnerability or risky pattern detected in source code."""

    file: str = Field(description="Path to the Python file where the issue was found.")
    line: int = Field(description="1-based line number of the finding.")
    column: int = Field(default=0, description="0-based column offset of the AST node.")
    severity: Literal["high", "medium", "low"] = Field(description="Risk severity level.")
    rule_id: str = Field(description="Short rule identifier, e.g. SEC001.")
    message: str = Field(description="Human-readable explanation of the security risk.")
    snippet: str = Field(default="", description="Source line snippet for quick context.")


class AuditReport(BaseModel):
    """Structured security scan report across one or more Python files."""

    target_path: str = Field(description="Root file or directory that was scanned.")
    files_scanned: int = Field(description="Total number of Python files analyzed.")
    skipped_files: list[str] = Field(
        default_factory=list,
        description="Files skipped due to syntax or encoding errors.",
    )
    findings: list[SecurityFinding] = Field(
        default_factory=list,
        description="All security findings discovered.",
    )


class FunctionComplexity(BaseModel):
    """Cyclomatic complexity metric for a single function or method."""

    file: str = Field(description="Path to the Python file.")
    name: str = Field(description="Qualified function or method name.")
    line: int = Field(description="1-based starting line number.")
    complexity: int = Field(description="McCabe-style cyclomatic branch complexity.")


class DeadCodeSymbol(BaseModel):
    """A defined function or class with no detected call/reference sites."""

    file: str = Field(description="Path to the Python file.")
    name: str = Field(description="Symbol name.")
    kind: Literal["function", "class"] = Field(description="Symbol kind.")
    line: int = Field(description="1-based starting line number.")


class ComplexityReport(BaseModel):
    """Structured complexity and dead-code analysis report."""

    target_path: str = Field(description="Root file or directory that was analyzed.")
    files_analyzed: int = Field(description="Total number of Python files analyzed.")
    high_complexity_functions: list[FunctionComplexity] = Field(
        default_factory=list,
        description="Functions meeting or exceeding the complexity threshold, sorted descending.",
    )
    unused_symbols: list[DeadCodeSymbol] = Field(
        default_factory=list,
        description="Functions or classes with no detected references across the scanned files.",
    )


class ChurnHotspot(BaseModel):
    """A frequently modified Python file correlated with its code complexity."""

    file: str = Field(description="Relative repository path.")
    commits: int = Field(description="Number of git commits touching this file.")
    max_complexity: int = Field(description="Highest function complexity in this file.")
    avg_complexity: float = Field(description="Average function complexity in this file.")
    hotspot_score: float = Field(description="Combined churn * max_complexity risk score.")


class ChurnReport(BaseModel):
    """Structured git churn and complexity correlation report."""

    target_path: str = Field(description="Repository directory analyzed.")
    hotspots: list[ChurnHotspot] = Field(
        default_factory=list,
        description="Top files ranked by hotspot score.",
    )
