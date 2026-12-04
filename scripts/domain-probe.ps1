<#
.SYNOPSIS
    Read-only domain verification probe & anonymized replay snapshot collector for LastLogon.
.DESCRIPTION
    Runs four falsification experiments against real domain workstations in ~5 minutes and
    optionally saves anonymized JSON snapshots for offline regression replay:
      1. WTS / quser availability (Approach B: AllowRemoteRPC)
      2. Remote Registry ProfileList availability (Approach C: RemoteRegistry trigger-start)
      3. Non-elevated domain admin access to C$\Users and Event Log (QA D-15)
      4. Latency comparison: batch SID->AccountName translation vs per-folder SMB ACL reads
.EXAMPLE
    .\scripts\domain-probe.ps1 -Computers PC-01,PC-02,PC-03 -CaptureDir .\probe-snapshots
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string[]]$Computers,

    [string]$CaptureDir,

    [int]$TcpTimeoutMs = 1500
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Test-TcpPortFast {
    param([string]$HostName, [int]$Port, [int]$TimeoutMs)
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $client = [System.Net.Sockets.TcpClient]::new()
    try {
        $task = $client.ConnectAsync($HostName, $Port)
        $ok = $task.Wait($TimeoutMs) -and $client.Connected
        return [pscustomobject]@{ Open = $ok; ElapsedMs = $sw.ElapsedMilliseconds }
    }
    catch {
        return [pscustomobject]@{ Open = $false; ElapsedMs = $sw.ElapsedMilliseconds }
    }
    finally {
        $client.Dispose()
    }
}

function Get-AnonymizedId {
    param([string]$Prefix, [string]$Value, [hashtable]$Map)
    if ([string]::IsNullOrWhiteSpace($Value)) { return '' }
    if (-not $Map.ContainsKey($Value)) {
        $Map[$Value] = "{0}-{1:D3}" -f $Prefix, ($Map.Count + 1)
    }
    return $Map[$Value]
}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
$isElevated = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

Write-Host "=== LastLogon Domain Verification Probe ===" -ForegroundColor Cyan
Write-Host ("Account: {0} | Elevated: {1} | Targets: {2}" -f $identity.Name, $isElevated, ($Computers -join ', '))
Write-Host ""

$hostMap = @{}
$sidMap = @{}
$results = @()

foreach ($pc in $Computers) {
    Write-Host ("--- Probing {0} ---" -f $pc) -ForegroundColor Yellow

    $smbPort = Test-TcpPortFast -HostName $pc -Port 445 -TimeoutMs $TcpTimeoutMs
    $rpcPort = Test-TcpPortFast -HostName $pc -Port 135 -TimeoutMs $TcpTimeoutMs

    # Experiment 1: WTS / quser (Approach B)
    $quserSw = [System.Diagnostics.Stopwatch]::StartNew()
    $quserOk = $false
    $quserLines = 0
    $quserError = $null
    try {
        $qOut = & quser.exe "/server:$pc" 2>&1
        if ($LASTEXITCODE -eq 0) {
            $quserOk = $true
            $quserLines = ($qOut | Measure-Object).Count
        } else {
            $quserError = ($qOut | Out-String).Trim()
        }
    }
    catch {
        $quserError = $_.Exception.Message
    }
    $quserSw.Stop()

    # Experiment 2: Remote Registry ProfileList (Approach C)
    $regSw = [System.Diagnostics.Stopwatch]::StartNew()
    $regOk = $false
    $regMatches = 0
    $regError = $null
    try {
        $rOut = & reg.exe query "\\$pc\HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList" /s /v LocalProfileLoadTimeHigh 2>&1
        if ($LASTEXITCODE -eq 0) {
            $regOk = $true
            $regMatches = ($rOut | Select-String 'LocalProfileLoadTimeHigh' | Measure-Object).Count
        } else {
            $regError = ($rOut | Out-String).Trim()
        }
    }
    catch {
        $regError = $_.Exception.Message
    }
    $regSw.Stop()

    # Experiment 3a: SMB C$\Users listing + per-folder ACL timing
    $smbSw = [System.Diagnostics.Stopwatch]::StartNew()
    $smbOk = $false
    $folderCount = 0
    $aclElapsedMs = 0
    $smbError = $null
    try {
        $dirs = Get-ChildItem -LiteralPath "\\$pc\C$\Users" -Directory -ErrorAction Stop |
            Where-Object { $_.Name -notin @('Public', 'Default', 'Default User', 'All Users') }
        $smbOk = $true
        $folderCount = ($dirs | Measure-Object).Count

        $aclSw = [System.Diagnostics.Stopwatch]::StartNew()
        foreach ($d in $dirs) {
            try { $null = Get-Acl -LiteralPath $d.FullName -ErrorAction Stop } catch { }
        }
        $aclSw.Stop()
        $aclElapsedMs = $aclSw.ElapsedMilliseconds
    }
    catch {
        $smbError = $_.Exception.Message
    }
    $smbSw.Stop()

    # Experiment 3b & 4: Remote Event Log (Winlogon 7001/7002 + UPS 1/3) + SID translation timing
    $evtSw = [System.Diagnostics.Stopwatch]::StartNew()
    $evtOk = $false
    $evtCount = 0
    $distinctSids = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $sidTranslateMs = 0
    $evtError = $null
    try {
        $xpath = "*[System[Provider[@Name='Microsoft-Windows-Winlogon'] and (EventID=7001 or EventID=7002)]]"
        $events = @(Get-WinEvent -ComputerName $pc -LogName 'System' -FilterXPath $xpath -MaxEvents 200 -ErrorAction Stop)
        $evtOk = $true
        $evtCount = $events.Count
        foreach ($ev in $events) {
            foreach ($p in $ev.Properties) {
                $val = [string]$p.Value
                if ($val -match '^S-1-5-21-|^S-1-12-1-') { $null = $distinctSids.Add($val) }
            }
        }

        $sidSw = [System.Diagnostics.Stopwatch]::StartNew()
        foreach ($sidText in $distinctSids) {
            try {
                $null = ([System.Security.Principal.SecurityIdentifier]::new($sidText)).Translate([System.Security.Principal.NTAccount])
            } catch { }
        }
        $sidSw.Stop()
        $sidTranslateMs = $sidSw.ElapsedMilliseconds
    }
    catch {
        $evtError = $_.Exception.Message
    }
    $evtSw.Stop()

    $row = [pscustomobject]@{
        Computer          = $pc
        Elevated          = $isElevated
        Port445Open       = $smbPort.Open
        Port445Ms         = $smbPort.ElapsedMs
        Port135Open       = $rpcPort.Open
        Port135Ms         = $rpcPort.ElapsedMs
        QuserOk           = $quserOk
        QuserMs           = $quserSw.ElapsedMilliseconds
        QuserLines        = $quserLines
        RemoteRegOk       = $regOk
        RemoteRegMs       = $regSw.ElapsedMilliseconds
        RemoteRegProfiles = $regMatches
        SmbUsersOk        = $smbOk
        ProfileFolders    = $folderCount
        PerFolderAclMs    = $aclElapsedMs
        EventLogOk        = $evtOk
        EventCount        = $evtCount
        EventLogMs        = $evtSw.ElapsedMilliseconds
        DistinctSids      = $distinctSids.Count
        SidTranslateMs    = $sidTranslateMs
        Errors            = [pscustomobject]@{
            Quser     = $quserError
            RemoteReg = $regError
            Smb       = $smbError
            EventLog  = $evtError
        }
    }
    $results += $row
}

$results | Format-Table Computer, Elevated, Port445Open, Port135Open, QuserOk, RemoteRegOk, SmbUsersOk, EventLogOk, PerFolderAclMs, SidTranslateMs -AutoSize

if ($CaptureDir) {
    New-Item -ItemType Directory -Path $CaptureDir -Force | Out-Null
    $anonymized = $results | ForEach-Object {
        [pscustomobject]@{
            HostId            = Get-AnonymizedId -Prefix 'PC' -Value $_.Computer -Map $hostMap
            Elevated          = $_.Elevated
            Port445Open       = $_.Port445Open
            Port445Ms         = $_.Port445Ms
            Port135Open       = $_.Port135Open
            Port135Ms         = $_.Port135Ms
            QuserOk           = $_.QuserOk
            QuserMs           = $_.QuserMs
            QuserLines        = $_.QuserLines
            RemoteRegOk       = $_.RemoteRegOk
            RemoteRegMs       = $_.RemoteRegMs
            RemoteRegProfiles = $_.RemoteRegProfiles
            SmbUsersOk        = $_.SmbUsersOk
            ProfileFolders    = $_.ProfileFolders
            PerFolderAclMs    = $_.PerFolderAclMs
            EventLogOk        = $_.EventLogOk
            EventCount        = $_.EventCount
            EventLogMs        = $_.EventLogMs
            DistinctSids      = $_.DistinctSids
            SidTranslateMs    = $_.SidTranslateMs
        }
    }
    $outPath = Join-Path $CaptureDir ("domain-probe-{0}.json" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
    $anonymized | ConvertTo-Json -Depth 4 | Set-Content -Path $outPath -Encoding UTF8
    Write-Host ("Anonymized snapshot saved to: {0}" -f $outPath) -ForegroundColor Green
}
