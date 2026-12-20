# Endpoint Detection Rules

All rules in this project operate on synthetic Windows event logs.

## EDR-001: Encoded PowerShell Execution

- Event ID: Sysmon 1
- Condition: powershell.exe with -EncodedCommand or -enc
- Severity: HIGH
- MITRE ATT&CK: T1059.001
- Purpose: Identify potentially obfuscated PowerShell execution.

## EDR-002: Office Application Spawned PowerShell

- Event ID: Sysmon 1
- Condition: PowerShell launched by Word, Excel, or Outlook
- Severity: HIGH
- MITRE ATT&CK: T1059.001
- Purpose: Identify suspicious Office-to-PowerShell process behaviour.

## EDR-003: Multiple Failed Logon Attempts

- Event ID: Windows Security 4625
- Condition: 3 or more failures within 10 minutes for the same user, source IP, and computer
- Severity: MEDIUM
- MITRE ATT&CK: T1110
- Purpose: Identify possible password guessing activity.

## EDR-004: New Windows User Account Created

- Event ID: Windows Security 4720
- Condition: New user account creation
- Severity: MEDIUM
- MITRE ATT&CK: T1136.001
- Purpose: Monitor unexpected account creation.

## EDR-005: Privileged Group Membership Change

- Event ID: Windows Security 4732
- Condition: User added to a security-enabled local group
- Severity: HIGH
- MITRE ATT&CK: T1098
- Purpose: Identify potentially unauthorized privilege changes.

## EDR-006: Documentation Test IP Connection

- Event ID: Sysmon 3
- Condition: Destination IP belongs to 203.0.113.0/24
- Severity: LOW
- MITRE ATT&CK: Not mapped
- Purpose: Demonstrate network indicator matching using reserved documentation addresses.

## Important Notes

- All supplied events are synthetic.
- Reserved documentation IP addresses are used for safe testing.
- An alert indicates suspicious or noteworthy behaviour, not confirmed compromise.
- MITRE mappings are investigative classifications, not proof of malicious activity.