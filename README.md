# SOC Detection Engineering Lab

A practical, vendor-aware detection engineering portfolio project. It contains Sigma detections, Microsoft Sentinel KQL examples, Elastic ES|QL starting points, synthetic event fixtures, and a lightweight local validation script.

> **Safety and scope:** This repository is an independent learning project. All sample events are synthetic. Do not upload employer data, customer logs, internal detection logic, credentials, or confidential environment details.

## Project goals

- Write readable, testable detections mapped to MITRE ATT&CK.
- Keep portable Sigma logic separate from SIEM-specific query implementations.
- Document data-source requirements, assumptions, false positives, and tuning ideas.
- Validate rule structure automatically with Python and GitHub Actions.

## Initial detection coverage

| Detection | Windows telemetry | ATT&CK | Initial severity |
|---|---|---|---|
| PowerShell encoded command execution | Process creation (Security 4688 or Sysmon 1) | T1059.001 – PowerShell | Medium |
| Windows service installation | System event 7045 | T1543.003 – Windows Service | Low |
| Sensitive group membership change | Security events 4728, 4732, 4756 | T1098.007 – Additional Local or Domain Groups | High |

These are starter detections, not production-ready controls. Tune them against the telemetry and naming conventions in your own lab before operational use.

## Repository layout

```text
.
├── rules/windows/                 # Vendor-neutral Sigma rules
├── queries/sentinel/              # Microsoft Sentinel KQL examples
├── queries/elastic/               # Elastic ES|QL starting points
├── tests/fixtures/                # Synthetic positive and negative events
├── scripts/validate_rules.py      # Lightweight YAML/Sigma-structure checks
├── docs/                           # Field mapping, coverage and testing notes
└── .github/workflows/validate.yml  # CI validation
```

## Quick start

Requirements: Python 3.10+ and pip.

```bash
python -m venv .venv
# Windows PowerShell:
.venv\Scripts\Activate.ps1
# Linux/macOS:
source .venv/bin/activate

python -m pip install -r requirements-dev.txt
python scripts/validate_rules.py
python -m pytest -q
```

The validator checks YAML parsing, required Sigma metadata, UUIDs, unique rule IDs, and basic detection structure. It is intentionally not a replacement for the official Sigma rule schema, pySigma backend conversion, or end-to-end testing in a SIEM.

## Detection workflow

1. Confirm the required Windows audit policy and/or Sysmon configuration is enabled.
2. Ingest the relevant logs into the SIEM.
3. Confirm field mappings using real events from a dedicated lab (never private employer/customer data).
4. Review the Sigma rule and adapt the query to the fields available in your platform.
5. Replay the synthetic examples and add safe, controlled test events in an isolated lab.
6. Record expected matches, false positives, exclusions, and residual blind spots.
7. Convert lessons learned into a documented rule update.

## Platform notes

- **Sentinel:** `SecurityEvent` queries assume Windows Security events are collected through the relevant connector/agent. The service-install example uses `WindowsEvent` for the System channel. Table availability and field population depend on the collection configuration.
- **Elastic:** Query examples use common Windows integration data-stream patterns and ECS/Winlog fields. Your actual data-stream names and mappings can differ by Elastic Agent integration and version. Inspect representative documents before relying on a query.
- **Sigma:** Rules use the standard Sigma YAML structure. Validate conversion against the pySigma backend and your target SIEM before deploying.

## Current limitations

- No live endpoint collection or SIEM deployment is included.
- No automatic response or containment is performed.
- The synthetic fixtures are illustrative test data, not a statistically representative dataset.
- The detection logic is intentionally narrow and may miss variants or generate legitimate administrative activity.

## Roadmap

- [ ] Add a brute-force followed by successful logon correlation rule.
- [ ] Add Linux sudo / authentication detections.
- [ ] Add automated pySigma validation and backend conversion in CI.
- [ ] Add reproducible lab instructions and screenshots from a locally generated dataset.
- [ ] Add rule unit tests with a small, documented event-to-detection harness.

## References

- [Sigma rule specification](https://github.com/SigmaHQ/sigma-specification)
- [SigmaHQ rules](https://github.com/SigmaHQ/sigma)
- [pySigma](https://github.com/SigmaHQ/pySigma)
- [Microsoft Sentinel SecurityEvent table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/securityevent)
- [MITRE ATT&CK](https://attack.mitre.org/)

## License

MIT. See [LICENSE](LICENSE).
