<#
Windows Baseline Audit

Checks whether the free, built-in Windows protections are switched on:
antivirus, firewall, disk encryption, patching, remote access and a few
account settings. It is for machines with no paid security tooling.

READ-ONLY. It changes nothing on the machine.

Run as Administrator (or as SYSTEM through an RMM). Some checks report
"SKIP" when run without elevation.

    powershell.exe -ExecutionPolicy Bypass -File .\Windows-Baseline-Audit.ps1
    powershell.exe -ExecutionPolicy Bypass -File .\Windows-Baseline-Audit.ps1 -JsonPath C:\Temp\baseline.json

Exit 0 = nothing failed at or above the -FailOn severity (default Medium)
Exit 1 = one or more checks failed at or above it, read the output

NINJAONE
  Add it to the Automation Library as a PowerShell script, run as System.

  Optional script variables (each overrides the matching parameter):
    maxPatchAgeDays   Integer    default 40
    maxLocalAdmins    Integer    default 3
    failOn            Drop-down  High / Medium / Low, default Medium
    statusField       Text       custom field name, default baselineAuditStatus
    detailsField      Text       custom field name, default baselineAuditDetails

  Optional device custom fields, with Automations set to Read/Write:
    baselineAuditStatus    Text        one-line result, e.g. "FAIL | High 1, Medium 2, Low 3 | 2026-12-22 11:50"
    baselineAuditDetails   Multi-line  the failed checks and their fixes

  The fields are skipped if they do not exist; the script still runs.
  Alert with a Script Result condition on a non-zero exit code, or with a
  custom field condition on baselineAuditStatus containing "FAIL".

The output describes this machine's weaknesses and lists local admin
account names. Store and share it as you would any other sensitive report.

Author: Kushal Bhandari
#>

[CmdletBinding()]
param(
    # Optional: also write the results to this file as JSON.
    [string]$JsonPath,

    # Fail the patch check if the newest installed update is older than this.
    [int]$MaxPatchAgeDays = 40,

    # Flag the local Administrators group if it has more members than this.
    [int]$MaxLocalAdmins = 3,

    # Lowest severity that makes the script exit 1.
    [ValidateSet('High', 'Medium', 'Low')]
    [string]$FailOn = 'Medium',

    # NinjaOne custom field names for the summary and the details.
    [string]$StatusField = 'baselineAuditStatus',
    [string]$DetailsField = 'baselineAuditDetails'
)

# NinjaOne passes script variables as environment variables, always as
# strings, and sends an empty string when a variable is left blank.
if ($env:maxPatchAgeDays -match '^\d+$') { $MaxPatchAgeDays = [int]$env:maxPatchAgeDays }
if ($env:maxLocalAdmins -match '^\d+$') { $MaxLocalAdmins = [int]$env:maxLocalAdmins }
if ($env:failOn -match '^(?i)(High|Medium|Low)$') {
    $FailOn = $env:failOn.Substring(0, 1).ToUpper() + $env:failOn.Substring(1).ToLower()
}
if ($env:statusField) { $StatusField = $env:statusField.Trim() }
if ($env:detailsField) { $DetailsField = $env:detailsField.Trim() }

# RMMs often start scripts in a 32-bit host on a 64-bit machine, which hides
# some cmdlets and registry keys. Relaunch in the real 64-bit engine.
if ($env:PROCESSOR_ARCHITEW6432 -eq 'AMD64' -and -not [Environment]::Is64BitProcess) {
    $relaunchArgs = @()
    foreach ($key in $PSBoundParameters.Keys) {
        $value = $PSBoundParameters[$key]
        if ($value -is [switch]) {
            if ($value.IsPresent) { $relaunchArgs += "-$key" }
        } else {
            $relaunchArgs += "-$key"
            $relaunchArgs += [string]$value
        }
    }
    & "$env:WINDIR\SysNative\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File $PSCommandPath @relaunchArgs
    exit $LASTEXITCODE
}

$results = New-Object System.Collections.Generic.List[object]

function Add-Result {
    param(
        [ValidateSet('PASS', 'FAIL', 'INFO', 'SKIP')][string]$Status,
        [ValidateSet('High', 'Medium', 'Low', 'None')][string]$Severity = 'None',
        [string]$Check,
        [string]$Detail,
        [string]$Fix = ''
    )
    $results.Add([pscustomobject]@{
        Status   = $Status
        Severity = $Severity
        Check    = $Check
        Detail   = $Detail
        Fix      = $Fix
    })
}

function Get-RegValue {
    param([string]$Path, [string]$Name)
    try {
        return (Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop).$Name
    } catch {
        return $null
    }
}

# Write a value to a NinjaOne device custom field. Uses the agent's cmdlet
# when it is loaded and falls back to ninjarmm-cli.exe. Returns $true on
# success. Outside NinjaOne it does nothing and returns $false.
function Set-NinjaField {
    param([string]$Name, [string]$Value)

    if (-not $Name) { return $false }

    if (Get-Command 'Ninja-Property-Set' -ErrorAction SilentlyContinue) {
        # The cmdlet reports failures as non-terminating errors that ignore
        # -ErrorAction Stop, so capture its error stream and inspect it.
        $setError = $null
        try {
            $setOutput = Ninja-Property-Set $Name $Value 2>&1
            $setError = @($setOutput | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] }) | Select-Object -First 1
        } catch {
            $setError = $_
        }
        if ($setError) {
            $reason = ([string]$setError.Exception.Message).Trim()
            if ($reason -match '(?i)unable to find the specified field') {
                Write-Output "[NOTE] Custom field '$Name' does not exist in NinjaOne, so it was not updated. Create it (Automations: Read/Write) or ignore this note."
            } else {
                Write-Output "[NOTE] Could not write custom field '$Name': $reason"
            }
            return $false
        }
        return $true
    }

    $cli = $env:NINJARMMCLI
    if (-not $cli) { $cli = Join-Path $env:ProgramData 'NinjaRMMAgent\ninjarmm-cli.exe' }
    if (Test-Path -LiteralPath $cli -PathType Leaf -ErrorAction SilentlyContinue) {
        # The CLI takes the value as one argument, so flatten line breaks.
        $flat = ($Value -replace '\r?\n', ' | ')
        try {
            $cliOutput = & $cli set $Name $flat 2>&1
            if ($LASTEXITCODE -ne 0) {
                Write-Output "[NOTE] Could not write custom field '$Name': $cliOutput"
                return $false
            }
            return $true
        } catch {
            Write-Output "[NOTE] Could not write custom field '$Name': $($_.Exception.Message)"
            return $false
        }
    }

    return $false
}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$isAdmin = (New-Object Security.Principal.WindowsPrincipal($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

Write-Output "=== Windows Baseline Audit ==="
Write-Output "Computer: $env:COMPUTERNAME | Run at: $(Get-Date -Format 'yyyy-MM-dd HH:mm')"
if (-not $isAdmin) {
    Write-Output "[NOTE] Not running as Administrator. Some checks will be skipped."
}

# ------------------------------------------------------------
# Operating system support
# ------------------------------------------------------------
$isWorkstation = $true
try {
    $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
    $isWorkstation = ($os.ProductType -eq 1)
    $build = [int]$os.BuildNumber
    $osLabel = "$($os.Caption) (build $build)"

    if ($build -lt 10240) {
        Add-Result -Status FAIL -Severity High -Check 'Operating system support' `
            -Detail "$osLabel no longer receives security updates." `
            -Fix 'Upgrade to a supported Windows version.'
    } elseif ($isWorkstation -and $build -lt 22000) {
        Add-Result -Status FAIL -Severity Medium -Check 'Operating system support' `
            -Detail "$osLabel is Windows 10, which left standard support in October 2025." `
            -Fix 'Upgrade to Windows 11, or confirm this machine is enrolled in Extended Security Updates.'
    } else {
        Add-Result -Status INFO -Check 'Operating system support' `
            -Detail "$osLabel. Confirm this version is still in support on Microsoft's lifecycle page."
    }
} catch {
    Add-Result -Status SKIP -Check 'Operating system support' -Detail "Could not read OS details: $($_.Exception.Message)"
}

# ------------------------------------------------------------
# Patch age
# ------------------------------------------------------------
try {
    $latest = Get-HotFix -ErrorAction Stop |
        Where-Object { $_.InstalledOn } |
        Sort-Object InstalledOn -Descending |
        Select-Object -First 1

    if (-not $latest) {
        Add-Result -Status SKIP -Check 'Patch age' -Detail 'No update install dates were readable. Check Windows Update history by hand.'
    } else {
        $age = [int]((Get-Date) - $latest.InstalledOn).TotalDays
        $when = $latest.InstalledOn.ToString('yyyy-MM-dd')
        if ($age -gt $MaxPatchAgeDays) {
            Add-Result -Status FAIL -Severity High -Check 'Patch age' `
                -Detail "Newest installed update is $($latest.HotFixID) from $when ($age days ago)." `
                -Fix 'Run Windows Update and restart. Updates are released monthly.'
        } else {
            Add-Result -Status PASS -Check 'Patch age' -Detail "Newest installed update is $($latest.HotFixID) from $when ($age days ago)."
        }
    }
} catch {
    Add-Result -Status SKIP -Check 'Patch age' -Detail "Could not read installed updates: $($_.Exception.Message)"
}

# ------------------------------------------------------------
# Automatic updates not disabled by policy
# ------------------------------------------------------------
$noAutoUpdate = Get-RegValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' -Name 'NoAutoUpdate'
if ($noAutoUpdate -eq 1) {
    Add-Result -Status FAIL -Severity Medium -Check 'Automatic updates' `
        -Detail 'Automatic updates are switched off by policy (NoAutoUpdate = 1).' `
        -Fix 'Remove the policy unless another tool (WSUS, an RMM) installs updates for this machine.'
} else {
    Add-Result -Status PASS -Check 'Automatic updates' -Detail 'Automatic updates are not disabled by policy.'
}

# ------------------------------------------------------------
# Antivirus (Microsoft Defender)
# ------------------------------------------------------------
$otherAv = @()
if ($isWorkstation) {
    try {
        $otherAv = @(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName AntiVirusProduct -ErrorAction Stop |
            Where-Object { $_.displayName -notmatch 'Defender' } |
            ForEach-Object { $_.displayName })
    } catch {
        $otherAv = @()
    }
}

$mp = $null
try { $mp = Get-MpComputerStatus -ErrorAction Stop } catch { $mp = $null }

if (-not $mp) {
    if ($otherAv.Count -gt 0) {
        Add-Result -Status INFO -Check 'Antivirus' -Detail "Defender status is not readable. Other antivirus registered: $($otherAv -join ', '). Confirm it is running and up to date."
    } else {
        Add-Result -Status FAIL -Severity High -Check 'Antivirus' `
            -Detail 'Defender status is not readable and no other antivirus is registered.' `
            -Fix 'Open Windows Security and confirm virus protection is on.'
    }
} elseif (-not $mp.AntivirusEnabled) {
    if ($otherAv.Count -gt 0) {
        Add-Result -Status INFO -Check 'Antivirus' -Detail "Defender is off because another antivirus is registered: $($otherAv -join ', '). Confirm it is running and up to date."
    } else {
        Add-Result -Status FAIL -Severity High -Check 'Antivirus' `
            -Detail 'Microsoft Defender Antivirus is disabled and no other antivirus is registered.' `
            -Fix 'Turn on virus protection in Windows Security.'
    }
} else {
    if ($mp.RealTimeProtectionEnabled) {
        Add-Result -Status PASS -Check 'Antivirus real-time protection' -Detail 'Defender real-time protection is on.'
    } else {
        Add-Result -Status FAIL -Severity High -Check 'Antivirus real-time protection' `
            -Detail 'Defender is installed but real-time protection is off.' `
            -Fix 'Windows Security > Virus & threat protection > Manage settings > Real-time protection.'
    }

    if ($mp.AntivirusSignatureAge -gt 3) {
        Add-Result -Status FAIL -Severity Medium -Check 'Antivirus definitions' `
            -Detail "Defender definitions are $($mp.AntivirusSignatureAge) days old." `
            -Fix 'Windows Security > Virus & threat protection > Check for updates.'
    } else {
        Add-Result -Status PASS -Check 'Antivirus definitions' -Detail "Defender definitions are $($mp.AntivirusSignatureAge) day(s) old."
    }

    if ($mp.IsTamperProtected) {
        Add-Result -Status PASS -Check 'Tamper protection' -Detail 'Defender tamper protection is on.'
    } else {
        Add-Result -Status FAIL -Severity Medium -Check 'Tamper protection' `
            -Detail 'Defender tamper protection is off, so malware with admin rights can disable the antivirus.' `
            -Fix 'Windows Security > Virus & threat protection > Manage settings > Tamper Protection.'
    }

    try {
        $asrIds = @((Get-MpPreference -ErrorAction Stop).AttackSurfaceReductionRules_Ids)
        if ($asrIds.Count -eq 0) {
            Add-Result -Status FAIL -Severity Low -Check 'Attack surface reduction rules' `
                -Detail 'No Defender attack surface reduction rules are configured.' `
                -Fix 'Enable the standard ASR rules in audit mode first, then block mode. They are free with Defender.'
        } else {
            Add-Result -Status PASS -Check 'Attack surface reduction rules' -Detail "$($asrIds.Count) ASR rule(s) configured."
        }
    } catch {
        Add-Result -Status SKIP -Check 'Attack surface reduction rules' -Detail 'Could not read Defender preferences.'
    }
}

# ------------------------------------------------------------
# Firewall
# ------------------------------------------------------------
try {
    $fwOff = @(Get-NetFirewallProfile -ErrorAction Stop | Where-Object { [string]$_.Enabled -ne 'True' } | ForEach-Object { $_.Name })
    if ($fwOff.Count -gt 0) {
        Add-Result -Status FAIL -Severity High -Check 'Windows Firewall' `
            -Detail "Firewall is off for profile(s): $($fwOff -join ', ')." `
            -Fix 'Windows Security > Firewall & network protection: turn on every profile.'
    } else {
        Add-Result -Status PASS -Check 'Windows Firewall' -Detail 'Firewall is on for Domain, Private and Public profiles.'
    }
} catch {
    Add-Result -Status SKIP -Check 'Windows Firewall' -Detail "Could not read firewall profiles: $($_.Exception.Message)"
}

# ------------------------------------------------------------
# Disk encryption
# ------------------------------------------------------------
try {
    $bl = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop
    if ([string]$bl.ProtectionStatus -eq 'On') {
        Add-Result -Status PASS -Check 'Disk encryption' -Detail "BitLocker protection is on for $env:SystemDrive."
    } else {
        $sev = 'Low'
        if ($isWorkstation) { $sev = 'Medium' }
        Add-Result -Status FAIL -Severity $sev -Check 'Disk encryption' `
            -Detail "BitLocker protection is off for $env:SystemDrive. A lost or stolen device exposes its data." `
            -Fix 'Turn on BitLocker (or Device Encryption on Home editions) and store the recovery key safely.'
    }
} catch {
    Add-Result -Status SKIP -Check 'Disk encryption' -Detail 'BitLocker status is not readable (needs Administrator, or BitLocker is not available on this edition).'
}

# ------------------------------------------------------------
# SMBv1
# ------------------------------------------------------------
try {
    $smb = Get-SmbServerConfiguration -ErrorAction Stop
    if ($smb.EnableSMB1Protocol) {
        Add-Result -Status FAIL -Severity High -Check 'SMBv1' `
            -Detail 'The SMBv1 file-sharing protocol is enabled. It is obsolete and was the route used by WannaCry.' `
            -Fix 'Set-SmbServerConfiguration -EnableSMB1Protocol $false (check first that no old device needs it).'
    } else {
        Add-Result -Status PASS -Check 'SMBv1' -Detail 'SMBv1 server is disabled.'
    }
} catch {
    Add-Result -Status SKIP -Check 'SMBv1' -Detail 'Could not read the SMB server configuration (needs Administrator).'
}

# ------------------------------------------------------------
# Remote Desktop
# ------------------------------------------------------------
$denyRdp = Get-RegValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name 'fDenyTSConnections'
if ($denyRdp -eq 0) {
    $nla = Get-RegValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name 'UserAuthentication'
    if ($nla -eq 1) {
        Add-Result -Status INFO -Check 'Remote Desktop' -Detail 'Remote Desktop is on with Network Level Authentication. Make sure port 3389 is not reachable from the internet.'
    } else {
        Add-Result -Status FAIL -Severity High -Check 'Remote Desktop' `
            -Detail 'Remote Desktop is on without Network Level Authentication.' `
            -Fix 'System Properties > Remote: require Network Level Authentication, and never expose RDP to the internet.'
    }
} else {
    Add-Result -Status PASS -Check 'Remote Desktop' -Detail 'Remote Desktop is off.'
}

# ------------------------------------------------------------
# User Account Control
# ------------------------------------------------------------
$uac = Get-RegValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name 'EnableLUA'
if ($uac -eq 1) {
    Add-Result -Status PASS -Check 'User Account Control' -Detail 'UAC is on.'
} else {
    Add-Result -Status FAIL -Severity High -Check 'User Account Control' `
        -Detail 'UAC is off, so every program an admin runs gets full rights without a prompt.' `
        -Fix 'Control Panel > User Accounts > Change User Account Control settings, then restart.'
}

# ------------------------------------------------------------
# Stored auto-logon password
# ------------------------------------------------------------
$winlogon = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
$autoLogon = Get-RegValue -Path $winlogon -Name 'AutoAdminLogon'
$storedPassword = Get-RegValue -Path $winlogon -Name 'DefaultPassword'
if ([string]$autoLogon -eq '1' -and $storedPassword) {
    Add-Result -Status FAIL -Severity High -Check 'Auto-logon password' `
        -Detail 'Automatic logon is on and the password is stored in the registry in plain text.' `
        -Fix 'Turn off automatic logon and change that account password.'
} else {
    Add-Result -Status PASS -Check 'Auto-logon password' -Detail 'No plain-text auto-logon password is stored.'
}

# ------------------------------------------------------------
# Local accounts
# ------------------------------------------------------------
try {
    $localUsers = Get-LocalUser -ErrorAction Stop

    $builtinAdmin = $localUsers | Where-Object { $_.SID.Value -like 'S-1-5-21-*-500' }
    if ($builtinAdmin -and $builtinAdmin.Enabled) {
        Add-Result -Status FAIL -Severity Low -Check 'Built-in Administrator account' `
            -Detail "The built-in Administrator account ('$($builtinAdmin.Name)') is enabled." `
            -Fix 'Disable it, or manage its password with Windows LAPS so every machine has a different one.'
    } else {
        Add-Result -Status PASS -Check 'Built-in Administrator account' -Detail 'The built-in Administrator account is disabled.'
    }

    $guest = $localUsers | Where-Object { $_.SID.Value -like 'S-1-5-21-*-501' }
    if ($guest -and $guest.Enabled) {
        Add-Result -Status FAIL -Severity Medium -Check 'Guest account' `
            -Detail 'The Guest account is enabled.' `
            -Fix 'Disable-LocalUser -SID <guest SID>, or disable it in Computer Management.'
    } else {
        Add-Result -Status PASS -Check 'Guest account' -Detail 'The Guest account is disabled.'
    }
} catch {
    Add-Result -Status SKIP -Check 'Local accounts' -Detail 'Could not read local accounts (expected on a domain controller).'
}

try {
    $admins = @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop)
    $names = ($admins | ForEach-Object { $_.Name }) -join ', '
    if ($admins.Count -gt $MaxLocalAdmins) {
        Add-Result -Status FAIL -Severity Low -Check 'Local administrators' `
            -Detail "$($admins.Count) members in the local Administrators group: $names" `
            -Fix 'Remove anyone who does not need admin rights. Day-to-day accounts should be standard users.'
    } else {
        Add-Result -Status PASS -Check 'Local administrators' -Detail "$($admins.Count) member(s) in the local Administrators group: $names"
    }
} catch {
    Add-Result -Status SKIP -Check 'Local administrators' -Detail 'Could not list the Administrators group. Check it by hand with: net localgroup Administrators'
}

# ------------------------------------------------------------
# Credential theft protection and logging
# ------------------------------------------------------------
$runAsPpl = Get-RegValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name 'RunAsPPL'
if ($runAsPpl -eq 1 -or $runAsPpl -eq 2) {
    Add-Result -Status PASS -Check 'LSA protection' -Detail 'LSA protection is on.'
} else {
    Add-Result -Status FAIL -Severity Low -Check 'LSA protection' `
        -Detail 'LSA protection is not configured, which makes password-dumping tools easier to use.' `
        -Fix 'Windows Security > Device security > Core isolation > Local Security Authority protection (Windows 11), or set RunAsPPL by policy.'
}

$sbl = Get-RegValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' -Name 'EnableScriptBlockLogging'
if ($sbl -eq 1) {
    Add-Result -Status PASS -Check 'PowerShell logging' -Detail 'PowerShell script block logging is on.'
} else {
    Add-Result -Status FAIL -Severity Low -Check 'PowerShell logging' `
        -Detail 'PowerShell script block logging is off, so there is little record of what scripts did after an incident.' `
        -Fix 'Enable "Turn on PowerShell Script Block Logging" in Group Policy or the local policy editor.'
}

# ------------------------------------------------------------
# Report
# ------------------------------------------------------------
$severityOrder = @{ High = 0; Medium = 1; Low = 2; None = 3 }
$failed = @($results | Where-Object { $_.Status -eq 'FAIL' } | Sort-Object { $severityOrder[$_.Severity] })
$others = @($results | Where-Object { $_.Status -ne 'FAIL' })

Write-Output ""
if ($failed.Count -gt 0) {
    Write-Output "--- Needs attention ($($failed.Count)) ---"
    foreach ($r in $failed) {
        Write-Output "[FAIL][$($r.Severity.ToUpper())] $($r.Check): $($r.Detail)"
        if ($r.Fix) { Write-Output "       Fix: $($r.Fix)" }
    }
    Write-Output ""
}

Write-Output "--- Everything else ---"
foreach ($r in $others) {
    Write-Output "[$($r.Status)] $($r.Check): $($r.Detail)"
}

$passCount = @($results | Where-Object { $_.Status -eq 'PASS' }).Count
$skipCount = @($results | Where-Object { $_.Status -eq 'SKIP' }).Count
Write-Output ""
Write-Output "=== Summary: $passCount passed, $($failed.Count) failed, $skipCount skipped ==="

# Only failures at or above -FailOn make the run count as failed.
$threshold = $severityOrder[$FailOn]
$blocking = @($failed | Where-Object { $severityOrder[$_.Severity] -le $threshold })
$highCount = @($failed | Where-Object { $_.Severity -eq 'High' }).Count
$mediumCount = @($failed | Where-Object { $_.Severity -eq 'Medium' }).Count
$lowCount = @($failed | Where-Object { $_.Severity -eq 'Low' }).Count

$verdict = 'PASS'
if ($blocking.Count -gt 0) { $verdict = 'FAIL' }
Write-Output "Result: $verdict (fails on $FailOn and above)"

# ------------------------------------------------------------
# NinjaOne custom fields
# ------------------------------------------------------------
$statusLine = "$verdict | High $highCount, Medium $mediumCount, Low $lowCount | $(Get-Date -Format 'yyyy-MM-dd HH:mm')"

if ($failed.Count -gt 0) {
    $detailLines = foreach ($r in $failed) {
        "[$($r.Severity.ToUpper())] $($r.Check): $($r.Detail) Fix: $($r.Fix)"
    }
    $detailText = $detailLines -join "`n"
} else {
    $detailText = 'All checks passed.'
}
# Multi-line fields hold 10,000 characters.
if ($detailText.Length -gt 9500) { $detailText = $detailText.Substring(0, 9500) + "`n(truncated)" }

if (Set-NinjaField -Name $StatusField -Value $statusLine) {
    Write-Output "Custom field '$StatusField' updated."
}
if (Set-NinjaField -Name $DetailsField -Value $detailText) {
    Write-Output "Custom field '$DetailsField' updated."
}

if ($JsonPath) {
    try {
        [pscustomobject]@{
            Computer = $env:COMPUTERNAME
            RunAt    = (Get-Date).ToString('s')
            Elevated = $isAdmin
            Results  = $results
        } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $JsonPath -Encoding UTF8
        Write-Output "JSON written to $JsonPath"
    } catch {
        Write-Output "[NOTE] Could not write JSON: $($_.Exception.Message)"
    }
}

if ($blocking.Count -gt 0) { exit 1 } else { exit 0 }
