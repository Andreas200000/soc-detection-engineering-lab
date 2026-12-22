# Detection coverage

| Rule file | ATT&CK technique | Telemetry | Main blind spot |
|---|---|---|---|
| `powershell_encoded_command.yml` | T1059.001 | Process creation with command line | Missing command-line auditing, alternative encodings/switches, renamed binaries, indirect PowerShell execution |
| `windows_service_installed.yml` | T1543.003 | Windows System event 7045 | Service changes not logged/collected; existing service modification may need separate coverage |
| `sensitive_group_membership_changed.yml` | T1098.007 | Security events 4728, 4732, 4756 | Custom/localized group names, missing audit policy, removals not covered by this rule |

## Tuning approach

1. Establish a baseline from a dedicated test environment.
2. Identify expected administrator accounts, deployment systems, and approved change windows.
3. Prefer narrow, explainable exclusions (for example, a known signed deployment process) over broad exclusions by username or host.
4. Keep a record of every exclusion and its business justification.
5. Re-test positive and negative examples after changing the rule.

Do not treat an alert as proof of compromise. Validate the event chain, host context, actor, binary reputation, and change authorization.
