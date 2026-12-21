# Administrator addendum for Repair-CaseAcl.ps1

**Experimental, unsigned, for technical review.** This tool is separate from the public diagnostic. It can change a Windows registry DACL. It has no Microsoft endorsement. Run this only under a responsible administrator's control and keep an independent, verified local system backup and recovery access. Respect local script policy.

## Scope

The original 235-key plan depended on one machine's previous emergency edits, interface IDs, security state and software. This smaller tool supports 14 fixed network and diagnostic targets. It adds one allow entry for one service to one key per explicitly requested action. It cannot remove other grants, set Full Control, replace a whole branch, choose arbitrary keys, repair dynamic children, change ownership, edit license data, start services, restart networking or import the case CSV. It does not replicate the full case repair.

Preview requires x64 Windows PowerShell 5.1 on Windows 11 ProfessionalWorkstation build 26300.9974. Each target checks the configured service account, service SID and SID type, start mode, and a specific original owner, group and protected DACL including ACE order. The service must have start mode 2 or 3. OtherDescriptor, Unavailable or ServiceMismatch stops changes. ExactSingleGrant is the narrow post-change pattern. ExactCasePattern only means the precondition matches. Even an exact match is insufficient evidence of a fault.

In the original pre-repair backup only BfePolicy, FirewallPolicy, Diagnostics and NsiParameters matched this exact starting descriptor. The other ten have service grants consistent with the case, but their actual starting descriptors differed. Some targets represent rights inferred from a parent. An entry at InterfacesV4 or InterfacesV6 cannot repair a protected adapter child. FirewallDhcp covers only the Dhcp SID.

## Read-only preview

```powershell
.\Repair-CaseAcl.ps1 -Mode SelfTest
.\Repair-CaseAcl.ps1 -Mode Preview
```

SelfTest builds and reverses the 14 candidate descriptors in memory. Preview reads the live owner, group and DACL. Neither mode edits the registry. Windows PowerShell may use temporary compiler files for the native API declarations. An unexpected result or blocked script calls for investigation.

## Single-key workflow

First document a matching denied operation with its exact path, mask, service identity, time and failure. Rule out a successful fallback. Verify the grant independently against the installed component, administrator policy and recovery documentation. Check that the selected service SID really is intended for this key. The tool cannot establish those facts for you.

After taking a restorable backup, the administrator can supply the reviewed name shown by Preview. The following illustrates a dry run. The EvidenceReviewed switch is the operator's acknowledgement, not automatic evidence validation.

```powershell
$selected = Read-Host 'One independently verified target name from Preview'
.\Repair-CaseAcl.ps1 -Mode Apply -Target $selected -EvidenceReviewed -WhatIf
```

Only after reviewing the dry run in a local elevated session, omitting -WhatIf requests the actual change and a confirmation. Before a write the tool saves a private receipt in the same Windows account's LocalAppData folder, named CaseAcl- followed by the displayed ID and .json. The receipt contains owner, group, DACL, host-bound tag and target. It is not a full system or SACL backup. Keep it private. The native operation writes the DACL only. Review the post-check, service status, new events, network connectivity and firewall. Stop if anything is unexpected. Never loop over targets.

To undo a verified change, use the same local account, target and private receipt on the same host and build. Preview the inverse action first.

```powershell
$id = Read-Host 'Local receipt ID'
.\Repair-CaseAcl.ps1 -Mode Undo -Target $selected -Receipt $id -EvidenceReviewed -WhatIf
```

Removing -WhatIf requests the actual undo. The tool refuses rollback after descriptor drift, build or service configuration changes. It derives the original DACL from a fixed internal definition. It does not install arbitrary ACL bytes from the receipt. A write and its verification are separate operations. If readback is unexpected, the tool stops to avoid overwriting possible concurrent changes. Use independent recovery if needed.

## Test coverage

All 14 descriptor round trips passed in memory. A test double for the registry exercised single-key application, duplicate rejection and undo for each rule. Other tests included a different build, service mismatch, missing acknowledgement, unknown target and a failed post-check. Preview found zero candidates on the repaired machine. This public variant has not been used to write to a live Windows installation. The case repair used a separate private, machine-specific procedure.
