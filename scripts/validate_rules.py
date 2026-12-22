#!/usr/bin/env python3
"""Lightweight structural checks for the Sigma YAML files in this repository."""

from __future__ import annotations

import sys
import uuid
from pathlib import Path
from typing import Any

try:
    import yaml
except ImportError as exc:  # pragma: no cover - guidance for direct invocation
    raise SystemExit("PyYAML is required. Install dependencies with: python -m pip install -r requirements-dev.txt") from exc

ROOT = Path(__file__).resolve().parents[1]
RULES_DIR = ROOT / "rules"
REQUIRED_FIELDS = {
    "title", "id", "status", "description", "author", "date",
    "logsource", "detection", "falsepositives", "level",
}
VALID_STATUSES = {"experimental", "test", "stable", "deprecated", "unsupported"}
VALID_LEVELS = {"informational", "low", "medium", "high", "critical"}


def fail(path: Path, message: str) -> None:
    print(f"FAIL {path.relative_to(ROOT)}: {message}")


def validate_rule(path: Path) -> list[str]:
    errors: list[str] = []
    try:
        raw: Any = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        return [f"could not read/parse YAML: {exc}"]

    if not isinstance(raw, dict):
        return ["top-level YAML document must be a mapping"]

    missing = sorted(REQUIRED_FIELDS - raw.keys())
    if missing:
        errors.append("missing required fields: " + ", ".join(missing))

    rule_id = raw.get("id")
    try:
        uuid.UUID(str(rule_id))
    except (ValueError, TypeError, AttributeError):
        errors.append("id must be a valid UUID")

    if raw.get("status") not in VALID_STATUSES:
        errors.append(f"status must be one of: {', '.join(sorted(VALID_STATUSES))}")
    if raw.get("level") not in VALID_LEVELS:
        errors.append(f"level must be one of: {', '.join(sorted(VALID_LEVELS))}")
    if not isinstance(raw.get("logsource"), dict) or not raw.get("logsource"):
        errors.append("logsource must be a non-empty mapping")

    detection = raw.get("detection")
    if not isinstance(detection, dict) or not isinstance(detection.get("condition"), str):
        errors.append("detection must be a mapping with a string condition")
    elif len(detection) < 2:
        errors.append("detection must include at least one selection and condition")

    if not isinstance(raw.get("tags"), list) or not raw.get("tags"):
        errors.append("tags must be a non-empty list")

    return errors


def main() -> int:
    rule_files = sorted(RULES_DIR.rglob("*.yml"))
    if not rule_files:
        print("No .yml rules found.")
        return 1

    seen_ids: dict[str, Path] = {}
    failures = 0
    for path in rule_files:
        errors = validate_rule(path)
        if errors:
            failures += len(errors)
            for error in errors:
                fail(path, error)
            continue

        rule = yaml.safe_load(path.read_text(encoding="utf-8"))
        rule_id = str(rule["id"]).lower()
        if rule_id in seen_ids:
            failures += 1
            fail(path, f"duplicate rule id also used by {seen_ids[rule_id].relative_to(ROOT)}")
        else:
            seen_ids[rule_id] = path
            print(f"PASS {path.relative_to(ROOT)}")

    if failures:
        print(f"\nValidation failed: {failures} issue(s) across {len(rule_files)} rule file(s).")
        return 1
    print(f"\nValidation passed: {len(rule_files)} Sigma rule(s).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
