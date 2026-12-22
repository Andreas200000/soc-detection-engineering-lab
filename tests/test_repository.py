from pathlib import Path
import json
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]


def test_validator_passes():
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "validate_rules.py")],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_synthetic_fixtures_are_valid_json_lines():
    fixture_path = ROOT / "tests" / "fixtures" / "synthetic_windows_events.jsonl"
    rows = [json.loads(line) for line in fixture_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(rows) >= 6
    assert {row["expected_detection"] for row in rows} == {
        "powershell_encoded_command",
        "windows_service_installed",
        "sensitive_group_membership_changed",
    }
    assert any(row["expected_match"] is True for row in rows)
    assert any(row["expected_match"] is False for row in rows)
