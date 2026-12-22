# Field mapping and assumptions

## Windows process creation

The PowerShell rule needs process creation telemetry and the full process command line. In Microsoft Sentinel, the example uses the `SecurityEvent` table and Event ID 4688 (`NewProcessName`, `CommandLine`). In Elastic, the example assumes Sysmon Event ID 1 and ECS-style `process.name` / `process.command_line` fields.

## Windows service installation

The service-install rule looks for System event 7045. Sentinel's example uses `WindowsEvent` and parses the `EventData` field instead of assuming every connector exposes the same individual property columns. The Elastic query assumes event code 7045 in a Windows System data stream.

## Windows group membership

The group-membership rule uses Security event IDs 4728 (global), 4732 (local), and 4756 (universal) group member additions. The Sigma selection checks `TargetUserName` for selected privileged group names. Review field names and group names in your own locale/domain; custom privileged groups need explicit coverage.

## Important platform caveat

Sentinel table schemas, Windows event collection, Elastic data streams, and ECS/Winlog mappings vary with connector, agent, integration, and version. Treat the KQL and ES|QL files as documented starting points. Confirm each referenced field against real test telemetry before deployment.
