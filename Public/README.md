# Windows 11 network permissions case study

Independent field report from one Windows 11 Pro for Workstations PC, build 26300.9974. The owner recovered wired connectivity and later restored filtering services. The original cause of the ACL changes remains unknown. This community folder contains a read-only check and a descriptive table.

## Read-only check

Open the script in a text editor before running it. Use a standard Windows PowerShell 5.1 session from this folder. Respect your organization's script policy.

```powershell
.\Test-NetworkAcl.ps1
```

The check reads the OS build, state and configured SID type of ten services, four event channels over the preceding 72 hours, and ten registry DACLs. It does not change settings, start services, collect network addresses, save a report or contact an external service. Review the output before posting it. On a busy PC it may take a minute.

- **SCM exit** can describe a previous start attempt. A stopped service may be demand-started. Check event times and the startup configuration.
- **P=1** means the DACL is protected from inheritance. This can be intentional.
- **G=1** is an approximate match to the protected six-entry pattern in this case. It checks the identities, not every mask, flag, owner, or group. Use it as an investigation lead.
- **Allow present** reports an applicable allow entry for the named service SID. It does not evaluate the requested mask, deny entries, membership, impersonation, restricted SIDs or mandatory labels. Missing can also be legitimate. Unknown or unavailable means insufficient information.
- **Event counts** aggregate retained records. A busy log can overwrite older events. Counts can fall as time passes. Zero does not exclude a past incident. Event 1008 alone does not establish access denied. Inspect the event XML for StatusCode 5 at the time of failure.

## How to read Case-changes.csv

These are measured permission changes from one repair. The 116 rows group 235 keys by path template and identical changes. Sum the Keys column. Services and Control paths are relative to HKLM\SYSTEM\CurrentControlSet. SYSTEM\WPA is relative to HKLM. Bracketed path components represent redacted instances. Use the table as evidence, never as an import file.

Removed and Added are differences in allow entries. Each entry gives the principal, hexadecimal access mask and flags. Vertical bars separate entries. Service names denote service SIDs. LocalService and NetworkService are shared accounts. An empty field means no entry on that side of the change. The file omits unchanged rules and contains no importable registry values. Basis identifies direct manifest matches, parent-based reconstruction, or case-specific evidence. Some rights came from pre-existing manual edits. The table cannot establish which process changed a key.

## What to collect before any repair

Record the build, service names, status codes and timestamps. Save a private restorable backup with security descriptors. A .reg export does not capture registry security descriptors. Correlate service PID, thread, path, operation, requested rights and later success or failure. Check DHCP Client / Admin, the System log and the actual firewall profiles. Recheck a fresh lease, DNS, firewall and Wi-Fi separately after repair when it is safe to do so.

Never post hives, event logs, full Procmon captures, unredacted screenshots, license data or recovery keys. A PC-specific registry plan cannot be safely transferred to an unrelated system.

[Microsoft registry access rights](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-key-security-and-access-rights) | [Service SID types](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/ns-winsvc-service_sid_info) | [Active firewall policy](https://learn.microsoft.com/en-us/powershell/module/netsecurity/get-netfirewallrule?view=windowsserver2025-ps)
