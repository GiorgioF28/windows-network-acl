#requires -Version 5.1
<#
Independent case study. Read README.md and review this source before use.
One fixed service grant on one exact matching key. Preview is the default.
Does not read Case-changes.csv or accept external ACLs. No service starts.
#>
[CmdletBinding(SupportsShouldProcess=$true,ConfirmImpact='High')]
param(
 [ValidateSet('Preview','Apply','Undo','SelfTest')][string]$Mode='Preview',
 [string]$Target='',
 [ValidatePattern('^[0-9a-f]{32}$')][string]$Receipt,
 [switch]$EvidenceReviewed
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if(-not [Environment]::Is64BitProcess -or $PSVersionTable.PSEdition -ne 'Desktop'){
 throw 'Use 64-bit Windows PowerShell 5.1.'
}
$root='SYSTEM\CurrentControlSet\'
$original='O:BAG:SYD:PAI(A;CI;KR;;;BU)(A;CI;KA;;;BA)(A;CI;KA;;;SY)(A;CI;KA;;;CO)(A;CI;KR;;;AC)(A;CI;KR;;;S-1-15-3-1024-1065365936-1281604716-3511738428-1654721687-432734479-3232135806-4053264122-3456934681)'
# Name -> service SID, ServiceSidType, logon account suffix
$services=@{
 BFE=@('S-1-5-80-1383147646-27650227-2710666058-1662982300-1023958487',3,'LocalService')
 MpsSvc=@('S-1-5-80-3088073201-1464728630-1879813800-1107566885-823218052',3,'LocalService')
 Dhcp=@('S-1-5-80-2940520708-3855866260-481812779-327648279-1710889582',1,'LocalService')
 Dnscache=@('S-1-5-80-859482183-879914841-863379149-1145462774-2388618682',1,'NetworkService')
 DPS=@('S-1-5-80-2970612574-78537857-698502321-558674196-1451644582',3,'LocalService')
 nsi=@('S-1-5-80-2310782386-4237065203-3688974353-390202159-3511571085',1,'LocalService')
}
# Fixed relative paths, service, mask, inheritance flags. No Full Control.
$rules=[ordered]@{
 DhcpParameters=@('Services\Dhcp\Parameters','Dhcp',0x2001d,2)
 DhcpParametersV6=@('Services\Dhcp\Parametersv6','Dhcp',0x2001d,2)
 DnsParameters=@('Services\Dnscache\Parameters','Dnscache',0x2001f,2)
 DnsProbe=@('Services\Dnscache\Parameters\Probe','Dnscache',0x2001f,2)
 TcpParameters=@('Services\Tcpip\Parameters','Dhcp',0x3001f,2)
 Tcp6Parameters=@('Services\Tcpip6\Parameters','Dhcp',0x3001f,2)
 InterfacesV4=@('Services\Tcpip\Parameters\Interfaces','Dhcp',0x3001f,2)
 InterfacesV6=@('Services\Tcpip6\Parameters\Interfaces','Dhcp',0x3001f,2)
 BfePolicy=@('Services\BFE\Parameters\Policy','BFE',0x2001f,2)
 BfePersistent=@('Services\BFE\Parameters\Policy\Persistent','BFE',0x2001f,2)
 FirewallPolicy=@('Services\SharedAccess\Parameters\FirewallPolicy','MpsSvc',0x3003f,3)
 FirewallDhcp=@('Services\MpsSvc\Parameters\PortKeywords\DHCP','Dhcp',3,2)
 Diagnostics=@('Control\WDI\Config','DPS',0x2001f,3)
 NsiParameters=@('Services\nsi\Parameters','nsi',0x2001d,0)
}
if($Target -and !$rules.Contains($Target)){throw 'Invalid target. Run Preview to list fixed names.'}
if($Mode -in 'Apply','Undo' -and (!$Target -or !$EvidenceReviewed)){
 throw 'Select exactly one target and acknowledge evidence review. See README.md.'
}
if(($Mode -eq 'Undo') -ne [bool]$Receipt){throw 'Only Undo requires a receipt ID.'}
if(!('CaseAclV1' -as [type])){
 Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class CaseAclV1 {
 [DllImport("advapi32.dll")] static extern int RegGetKeySecurity(SafeRegistryHandle key,int info, byte[] sd,ref int length);
 [DllImport("advapi32.dll")] static extern int RegSetKeySecurity(SafeRegistryHandle key,int info, byte[] sd);
 public static byte[] Read(SafeRegistryHandle key){
   int len=0; int rc=RegGetKeySecurity(key,7,null,ref len);
   if(rc!=122 || len<20)throw new Win32Exception(rc);
   byte[] sd=new byte[len];rc=RegGetKeySecurity(key,7,sd,ref len);
   if(rc!=0)throw new Win32Exception(rc);return sd;
 }
 public static void PutDacl(SafeRegistryHandle key,byte[] source){
   byte[] sd=(byte[])source.Clone();
   if((sd[3]&4)!=0)sd[3]|=1; // Keep auto-inherited control bit on round trip.
   int rc=RegSetKeySecurity(key,4,sd);
   if(rc!=0)throw new Win32Exception(rc);
 }
}
'@
}
function ConvertTo-CaseBinary($sd){
 $bytes=[byte[]]::new($sd.BinaryLength)
 $sd.GetBinaryForm($bytes,0)
 return ,$bytes
}
function Get-CaseText([byte[]]$bytes){
 return [Security.AccessControl.RawSecurityDescriptor]::new($bytes,0).GetSddlForm('Owner, Group, Access')
}
function Get-CaseGrant($rule){
 $sd=[Security.AccessControl.RawSecurityDescriptor]::new($original)
 $sid=[Security.Principal.SecurityIdentifier]::new($services[$rule[1]][0])
 $ace=[Security.AccessControl.CommonAce]::new($rule[3],0,$rule[2],$sid,$false,$null)
 $sd.DiscretionaryAcl.InsertAce($sd.DiscretionaryAcl.Count,$ace)
 return ,(ConvertTo-CaseBinary $sd)
}
if($Mode -eq 'SelfTest'){
 foreach($name in $rules.Keys){
  $r=$rules[$name];$b=Get-CaseGrant $r
  $s=[Security.AccessControl.RawSecurityDescriptor]::new($b,0)
  $acl=$s.DiscretionaryAcl
  if($acl.Count -ne 7 -or $acl[6].SecurityIdentifier.Value -ne $services[$r[1]][0] -or
   $acl[6].AccessMask -ne $r[2] -or [int]$acl[6].AceFlags -ne $r[3] -or ($r[2] -band 0xc0000)){throw "Grant mismatch $name"}
  $acl.RemoveAce(6)
  if((Get-CaseText (ConvertTo-CaseBinary $s)) -cne $original){throw "Round-trip failure $name"}
 }
 "Offline descriptor round trips passed for $($rules.Count) rules. No registry access."
 return
}
$cv=Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$buildOK=$cv.CurrentBuild -eq '26300' -and $cv.UBR -eq 9974 -and $cv.EditionID -eq 'ProfessionalWorkstation' -and $env:PROCESSOR_ARCHITECTURE -eq 'AMD64'
if(!$buildOK){throw 'Outside the observed Windows x64 edition or build. Use the read-only diagnostic.'}
$lm=[Microsoft.Win32.Registry]::LocalMachine
function Test-CaseService($name){
 $ref=$services[$name]
 $k=$lm.OpenSubKey($root+'Services\'+$name)
 if(!$k){return $false}
 try{
  $sid=[Security.Principal.NTAccount]::new('NT SERVICE',$name).Translate([Security.Principal.SecurityIdentifier])
  return ($sid.Value -eq $ref[0] -and $k.GetValue('ServiceSidType') -eq $ref[1] -and $k.GetValue('ObjectName') -eq ('NT AUTHORITY\'+$ref[2]) -and $k.GetValue('Start',4) -in 2,3)
 }finally{$k.Dispose()}
}
function Open-CaseKey($path,$write){
 $rights=[Security.AccessControl.RegistryRights]::ReadPermissions
 if($write){$rights=$rights -bor [Security.AccessControl.RegistryRights]::ChangePermissions}
 return $lm.OpenSubKey($path,[Microsoft.Win32.RegistryKeyPermissionCheck]::Default,$rights)
}
function Get-CaseHash([string]$value){
 $h=[Security.Cryptography.SHA256]::Create()
 try{return [BitConverter]::ToString($h.ComputeHash([Text.Encoding]::UTF8.GetBytes($value))).Replace('-','')}
 finally{$h.Dispose()}
}
$hits=0
foreach($name in $rules.Keys){
 if($Target -and $name -ne $Target){continue}
 $r=$rules[$name];$path=$root+$r[0];$svc=$r[1]
 $key=$null
 try{
  $grant=Get-CaseGrant $r
  $goal=Get-CaseText $grant
  $key=Open-CaseKey $path $false
  if(!$key){throw 'Missing key'}
  $now=Get-CaseText ([CaseAclV1]::Read($key.Handle))
  $status=if(!(Test-CaseService $svc)){'ServiceMismatch'}elseif($now -ceq $original){'ExactCasePattern'}elseif($now -ceq $goal){'ExactSingleGrant'}else{'OtherDescriptor'}
 }catch{$status='Unavailable'}
 finally{if($key){$key.Dispose()}}
 if($status -eq 'ExactCasePattern'){$hits++}
 '{0,-19} {1,-18} {2,-10} 0x{3:X5}  {4}' -f $name,$status,$svc,$r[2],$r[0]
 if($Mode -eq 'Preview'){continue}
 $undo=$Mode -eq 'Undo'
 if((!$undo -and $status -ne 'ExactCasePattern') -or ($undo -and $status -ne 'ExactSingleGrant')){
  throw 'No change. This descriptor or service does not match the required state.'
 }
 if(!$PSCmdlet.ShouldProcess("HKLM\$path","$Mode one $svc service ACE")){return}
 $who=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
 if(!$who.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'An already elevated local PowerShell is required.'}
 $machine=(Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Cryptography' -Name MachineGuid).MachineGuid
 if(!$machine){throw 'No local host binding'}
 $hostTag=Get-CaseHash ($machine+'|26300.9974|'+$name)
 $folder=[Environment]::GetFolderPath('LocalApplicationData')
 if(!$folder -or ![IO.Path]::IsPathRooted($folder) -or $folder.StartsWith('\\')){throw 'Local folder unavailable'}
 $id=if($undo){$Receipt}else{[guid]::NewGuid().ToString('N')}
 $file=Join-Path $folder ("CaseAcl-"+$id+".json")
 $key=Open-CaseKey $path $true
 if(!$key){throw 'Key could not be opened for DACL change'}
 try{
  $prev=[CaseAclV1]::Read($key.Handle)
  if((Get-CaseText $prev) -cne $now -or !(Test-CaseService $svc)){throw 'Changed during preview'}
  if(!$undo){
   $record=[ordered]@{Version=1;HostTag=$hostTag;Target=$name;Before=[Convert]::ToBase64String($prev);After=$goal;Utc=[datetime]::UtcNow.ToString('o')}
   $stream=[IO.File]::Open($file,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
   try{$data=[Text.Encoding]::UTF8.GetBytes(($record|ConvertTo-Json -Compress));$stream.Write($data,0,$data.Length);$stream.Flush($true)}finally{$stream.Dispose()}
  }
  $f=Get-Item -LiteralPath $file
  if($f.Length -gt 16384 -or ($f.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Unexpected receipt'}
  $saved=[IO.File]::ReadAllText($file)|ConvertFrom-Json
  if($saved.Version -ne 1 -or $saved.Target -cne $name -or $saved.HostTag -cne $hostTag -or $saved.After -cne $goal -or
   (Get-CaseText ([Convert]::FromBase64String($saved.Before))) -cne $original){throw 'Receipt mismatch'}
  "Local receipt ID $id. Keep private."
  # Use only the built-in descriptor, never user-supplied ACL bytes.
  $next=if($undo){ConvertTo-CaseBinary ([Security.AccessControl.RawSecurityDescriptor]::new($original))}else{,$grant}
  if((Get-CaseText ([CaseAclV1]::Read($key.Handle))) -cne $now){throw 'Last-minute change'}
  [CaseAclV1]::PutDacl($key.Handle,$next)
  try{$seen=Get-CaseText ([CaseAclV1]::Read($key.Handle))}
  catch{throw 'Readback failed. Stop and inspect the key and private receipt before any further changes.'}
  if($seen -cne (Get-CaseText $next)){
   if($seen -ceq $now){throw 'Post-check failed. Original descriptor still present.'}
   throw 'Unexpected state. No second write attempted. Inspect the key and private receipt.'
  }
  "$Mode verified on one key. Check service and network health separately."
 }finally{$key.Dispose()}
}
if($Mode -eq 'Preview'){"Exact pattern candidates $hits. Review the evidence. No registry writes."}

