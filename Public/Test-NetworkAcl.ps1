#requires -Version 5.1
# Read-only Windows PowerShell check. No elevation, exports or remote queries.
& {
    $ErrorActionPreference = 'Stop'
    $WarningPreference = 'SilentlyContinue'
    $lm = [Microsoft.Win32.Registry]::LocalMachine
    $ccs = 'SYSTEM\CurrentControlSet'
    $build = 'unavailable'
    try {
        $cv = $lm.OpenSubKey('SOFTWARE\Microsoft\Windows NT\CurrentVersion')
        $build = '{0}.{1}' -f [int]$cv.GetValue('CurrentBuildNumber'), [int]$cv.GetValue('UBR')
        $cv.Dispose()
    } catch {}
    "Network ACL check | Windows build $build"
    'Reference: one Windows 11 incident on 26300.9974. Clues only, no factory baseline.'
    'Service             State         SCM exit   Configured SID type'
    $names = 'Dhcp','Dnscache','WinHttpAutoProxySvc','Wcmsvc','WlanSvc','BFE','MpsSvc','Nsi','DPS','sppsvc'
    foreach ($name in $names) {
        $state = 'unavailable'
        $code = $type = '?'
        try {
            $svc = Get-CimInstance Win32_Service -Filter "Name='$name'" -Property State,ExitCode
            if (!$svc) { $state = 'absent' }
            elseif ($svc.State -in 'Running','Stopped','Paused','Start Pending','Stop Pending','Continue Pending','Pause Pending') {
                $state = $svc.State
                $code = [uint32]$svc.ExitCode
            }
        } catch {}
        try {
            $k = $lm.OpenSubKey("$ccs\Services\$name")
            $type = switch ($k.GetValue('ServiceSidType',-1)) {
                0 {'None'} 1 {'Unrestricted'} 3 {'Restricted'} -1 {'unset'} default {'?'}
            }
            $k.Dispose()
        } catch {}
        '{0,-20}{1,-14}{2,-11}{3}' -f $name,$state,$code,$type
    }

    'Events | last 72 hours, retained records only. SCM counts cover all services.'
    'SCM7023/5 counts access denied. Other IDs include all error codes.'
    $start = (Get-Date).AddHours(-72)
    foreach ($log in 'System','Microsoft-Windows-Dhcp-Client/Admin','Microsoft-Windows-Dhcp-Client/Operational','Microsoft-Windows-DNS-Client/Operational') {
        try { $info = Get-WinEvent -ListLog $log }
        catch {
            if ($_.FullyQualifiedErrorId -like 'NoMatchingLogsFound*') { "$log | not found or hidden" }
            else { "$log | unavailable" }
            continue
        }
        $status = if ($info.IsEnabled) {'enabled'} else {'disabled, history only'}
        $counts = [ordered]@{}
        if ($log -eq 'System') { $counts['SCM7001'] = 0; $counts['SCM7023/5'] = 0 }
        if ($log -notlike '*DNS-*') { $counts['DHCP50038'] = 0; $counts['DHCP1008'] = 0 }
        if ($log -notlike '*Dhcp-*') { $counts['DNS8052'] = 0 }
        try {
            $filter = @{LogName=$log; StartTime=$start; Id=7001,7023,50038,1008,8052}
            Get-WinEvent -FilterHashtable $filter | ForEach-Object {
                $record = $_
                $id = $record.Id
                switch ($_.ProviderName) {
                    'Service Control Manager' {
                        if ($id -eq 7001) { $counts['SCM7001']++ }
                        if ($id -eq 7023 -and $record.Properties[1].Value -eq '%%5') { $counts['SCM7023/5']++ }
                    }
                    'Microsoft-Windows-Dhcp-Client' { if ($id -in 50038,1008) { $counts["DHCP$id"]++ } }
                    'Microsoft-Windows-DNS-Client' { if ($id -eq 8052) { $counts['DNS8052']++ } }
                }
            }
        } catch {
            if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') {
                "$log | $status | query unavailable"
                continue
            }
        }
        $summary = foreach ($key in $counts.Keys) { "$key=$($counts[$key])" }
        "$log | $status | $($summary -join ' ')"
    }

    'Registry | HKLM\SYSTEM\CurrentControlSet | P=protected, G=generic pattern seen in case'
    'Allow checks cover this key only. Presence does not establish effective access.'
    $targets = [ordered]@{
        'Services\Dhcp\Parameters'                  = 'Dhcp'
        'Services\Dhcp\Parameters\Options'          = 'Dhcp'
        'Services\Dnscache\Parameters'              = 'Dnscache'
        'Services\Dnscache\Parameters\Probe'        = 'Dnscache'
        'Services\Tcpip\Parameters\Interfaces'      = 'Dhcp'
        'Services\Tcpip6\Parameters\Interfaces'     = 'Dhcp'
        'Services\BFE\Parameters\Policy\Persistent'  = 'BFE'
        'Services\MpsSvc\Parameters\PortKeywords\DHCP' = 'Dhcp'
        'Services\SharedAccess\Parameters\FirewallPolicy' = 'MpsSvc'
        'Control\WDI\Config'                        = 'DPS'
    }
    foreach ($path in $targets.Keys) {
        $k = $null
        try {
            $k = $lm.OpenSubKey("$ccs\$path",[Microsoft.Win32.RegistryKeyPermissionCheck]::Default,
                [System.Security.AccessControl.RegistryRights]::ReadPermissions)
            if (!$k) { "$path | absent or hidden"; continue }
            $acl = $k.GetAccessControl([System.Security.AccessControl.AccessControlSections]::Access)
            $rules = $acl.GetAccessRules($true,$true,[System.Security.Principal.SecurityIdentifier])
            $p = [int]$acl.AreAccessRulesProtected
            $allow = foreach ($r in $rules) {
                if ($r.AccessControlType -eq 'Allow' -and !($r.PropagationFlags -band 2)) { $r.IdentityReference.Value }
            }
            $generic = $p -and $rules.Count -eq 6 -and $allow -like 'S-1-15-3-1024-*'
            foreach ($s in 'S-1-5-32-545','S-1-5-32-544','S-1-5-18','S-1-3-0','S-1-15-2-1') {
                if ($allow -notcontains $s) { $generic = $false }
            }
            $name = $targets[$path]
            $result = 'unknown'
            try {
                $sid = [System.Security.Principal.NTAccount]::new('NT SERVICE',$name).Translate([System.Security.Principal.SecurityIdentifier])
                $result = if ($allow -contains $sid.Value) {'present'} else {'missing'}
            } catch {}
            "$path | P=$p G=$([int]$generic) | $name allow $result"
        } catch { "$path | ACL unavailable" }
        finally { if ($k) { $k.Dispose() } }
    }
}
