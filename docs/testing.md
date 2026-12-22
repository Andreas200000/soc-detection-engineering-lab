# Testing and validation

## Local structural checks

```bash
python -m pip install -r requirements-dev.txt
python scripts/validate_rules.py
python -m pytest -q
```

The structural validator checks YAML parsing, mandatory metadata, UUID format and uniqueness, basic logsource/detection shape, status, severity, and tags. It does not evaluate the rule against actual event data.

## Suggested next validation layer

1. Install the official Sigma tooling in a disposable development environment.
2. Validate every rule against the Sigma specification.
3. Convert the Sigma rules with the matching pySigma backend.
4. Review generated queries and compare their field mappings to your Sentinel/Elastic dataset.
5. Replay synthetic examples or generate benign events in an isolated VM.
6. Save screenshots of the query results and document false positives and limitations.

Never test by executing untrusted payloads. The PowerShell fixture contains inert placeholder text and is not intended to be decoded or run.
