# Windows 11 networking and registry permissions

A read-only PowerShell diagnostic for a specific failure pattern. Both adapters were visible in Device Manager, DHCP reported **Running**, yet Ethernet and Wi-Fi had link-local addresses and no gateway. Later, wired Internet worked while the firewall services were still down.

**Start with the [diagnostic source](Public/Test-NetworkAcl.ps1) and its [interpretation guide](Public/README.md).** The check needs no administrator privileges. This independent project documents one incident on Windows 11 Pro for Workstations 26H2, build 26300.9974. It has no Microsoft affiliation.

## Read-only check

1. Download [Community-read-only.zip](https://github.com/GiorgioF28/windows-network-acl/releases/download/v1.0.0/Community-read-only.zip) or open the [Public folder](Public/). The diagnostic archive contains no repair script.
2. Extract it locally. Review the script in a text editor. Follow your organization's script policy.
3. From the extracted folder in a standard Windows PowerShell 5.1 session, run the following command.

```powershell
.\Test-NetworkAcl.ps1
```

It prints service status, configured SID types, retained event counts for the last 72 hours and selected registry permissions. It does not change settings or upload results. A match is a clue. A protected key or a missing explicit grant alone does not establish a fault.

## What led to the diagnosis

| Signal | What we observed |
| --- | --- |
| Service startup | DHCP and DNS failed with error 5. Dependent services reported 1068. System events included 50038, 8052, 7001 and 7023. |
| Interface initialization | DHCP Client / Admin event 1008 carried StatusCode 5 even when the DHCP service was running. |
| Process Monitor | Access denials on the adapter keys under `Tcpip\Parameters\Interfaces` preceded DHCP 1008 on the same thread by 144.1 microseconds on Ethernet and 907.3 microseconds on Wi-Fi. |
| Security descriptors | After emergency edits, 4,109 of 4,267 Services keys shared the root's owner, group and protected DACL. Many component-specific grants were absent. |
| Filtering | BFE and MpsSvc were stopped. Both started after targeted permission repairs. All three Windows Firewall profiles were enabled in ActiveStore. |

The trace also showed successful retries on Winsock. Check the requested access, thread and subsequent operations before concluding that a denial caused the outage. [Windows registry rights](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-key-security-and-access-rights) and [service SIDs](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/ns-winsvc-service_sid_info) help explain why a shared account and a particular service can have different effective access.

### What the case does and does not establish

The [redacted change table](Public/Case-changes.csv) groups 235 repaired keys into 116 rows. The site-specific procedure also removed or narrowed 42 excessive entries on 40 keys. The table records observations, including inferred parent rules. It is not a Windows baseline or an import file. No hives, machine-specific identifiers, license data, raw traces or private repair plans are distributed here.

Setup recorded KB5143579 before the outage. The machine was back on 26300.9974 at evidence collection. All 106 compared security declarations matched between the selected November and December packages. The original process that changed permissions remains unknown. The case was reported to Microsoft through Feedback Hub.

The wired checks used an existing lease. Fresh lease acquisition, reboot persistence, Wi-Fi association and IPv6 connectivity were not tested during the repair. Two firewall events 2042 with SettingType 18 and error 0x80070005 appeared at startup.

## Administrator review only

The [separate experimental tool](Advanced/ADMIN-ONLY.md) can write **one service grant on one key** under strict conditions. Its [source](Advanced/Repair-CaseAcl.ps1) is available for inspection. It cannot replay the original 235-key repair, import external descriptors or reset a registry branch. Only four of its 14 fixed targets matched the exact starting pattern in this case.

Public-tool testing covered descriptor round trips and simulated application and undo. On the repaired PC only preview and diagnostics were run with the public version. **It has not been validated by writing to another live system.** Keep an independent restorable backup. Never grant broad Full Control just to silence an access-denied event.

## Privacy and provenance

ChatGPT/Codex assisted with analysis, code, tests and documentation. The diagnostic and administrator archives are separate [release assets](https://github.com/GiorgioF28/windows-network-acl/releases/tag/v1.0.0). Compare their SHA-256 digests with [SHA256SUMS.txt](SHA256SUMS.txt). Before sharing diagnostic output, review it and remove any sensitive details. Do not post receipt files, complete logs, registry exports, IP addresses, machine names or account identifiers.
