"""Unit tests for the AST security scanner."""

from pathlib import Path

from mcp_code_auditor.security_scanner import scan_file


def test_detects_all_security_rules(tmp_path: Path) -> None:
    sample = tmp_path / "vuln.py"
    sample.write_text(
        '''
import os
import pickle
import subprocess

API_KEY = "sk-live-1234567890abcdef"

def run_bad(user_input: str, cursor) -> None:
    eval(user_input)
    exec(user_input)
    pickle.loads(b"data")
    subprocess.run("ls " + user_input, shell=True)
    os.system("echo " + user_input)
    cursor.execute(f"SELECT * FROM users WHERE name = '{user_input}'")
    cursor.execute("SELECT * FROM users WHERE name = '{}'".format(user_input))
''',
        encoding="utf-8",
    )

    findings = scan_file(sample)
    rule_ids = [f.rule_id for f in findings]

    assert rule_ids.count("SEC001") == 2
    assert rule_ids.count("SEC002") == 1
    assert rule_ids.count("SEC003") == 2
    assert rule_ids.count("SEC004") == 2
    assert rule_ids.count("SEC005") == 1


def test_clean_code_has_no_findings(tmp_path: Path) -> None:
    sample = tmp_path / "safe.py"
    sample.write_text(
        '''
import os
import subprocess

API_KEY = os.environ.get("API_KEY", "")
PLACEHOLDER = "<your-api-key>"

def run_safe(user_input: str, cursor) -> None:
    subprocess.run(["echo", user_input], shell=False)
    cursor.execute("SELECT * FROM users WHERE name = ?", (user_input,))
''',
        encoding="utf-8",
    )

    findings = scan_file(sample)
    assert findings == []
