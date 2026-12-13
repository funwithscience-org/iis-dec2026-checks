<#
  Runs the 'IIS-Dec2026-Prereqs' RTR custom script on a list of servers and writes one CSV.
  With -Watch it reruns every -IntervalMinutes and prints only the servers whose state changed,
  plus a one-line burn-down, so you can follow a remediation as it happens.

  Requires: PSFalcon module (Install-Module PSFalcon), an API client with
            Hosts: Read, Real time response (admin): Write, Real time response: Read/Write,
            and the custom script already uploaded to Falcon (see -Upload).
  Usage:
    .\Run-IISPrereqs-Falcon.ps1 -HostListFile .\servers.txt                # servers.txt = one hostname per line
    .\Run-IISPrereqs-Falcon.ps1 -HostListFile .\servers.txt -Upload        # upload/refresh the script first
    .\Run-IISPrereqs-Falcon.ps1 -HostListFile .\servers.txt -Full -Upload  # integrated version (adds RebootPending)
    .\Run-IISPrereqs-Falcon.ps1 -HostListFile .\servers.txt -Full -Watch -IntervalMinutes 30 -StopWhenClean

  Watch mode (stop any time with Ctrl+C; rerunning with the same -StateFile picks up where it left off):
    Each server gets one state, worst first:
      EXPOSED         an app reads EXPOSED: NemesIIS preconditions on an unpatched server, including 2012-era
                      servers until their private-fix values are in $PrivateFix
      NEEDS-PATCH     a fix is missing: IN-SCOPE-UNPATCHED, UNPATCHED, or IIS2Bleed below the out-of-band build
      PENDING-REBOOT  a fix is installed but the server hasn't restarted
      REVIEW          IN-SCOPE-REVIEW / REVIEW / CHECK: needs a person (e.g. 2012 without $PrivateFix values)
      DONE            everything patched, not in scope, or no IIS
      NO-RESPONSE     offline, timed out or unreadable this run (the last known state is shown)
    Files: <StateFile> (last state per server), <StateFile>.log.csv (one burn-down line per run),
           and a full CSV per run, as in single-run mode.
  -Full is recommended with -Watch: without it there is no RebootPending column, so restart-pending
  servers are only recognised for CVE-2026-105519 (where the OS build hasn't moved yet).

  Read-only on the targets. Check parameter names against your PSFalcon version (written for 2.x).
#>
#Requires -Modules PSFalcon
param(
  [Parameter(Mandatory)][string]$HostListFile,
  [string]$ScriptName = 'IIS-Dec2026-Prereqs',
  [string]$ScriptPath = (Join-Path $PSScriptRoot 'IIS-Dec2026-Prereqs-RTR.ps1'),
  [string]$OutCsv     = '',
  [int]$TimeoutSec    = 120,
  [switch]$Upload,
  [switch]$Full,        # use IIS-Dec2026-Prereqs-Full.ps1 (rows by default, so it is told -Format json)
  [switch]$Watch,
  [int]$IntervalMinutes = 30,
  [int]$MaxRuns = 0,    # 0 = until Ctrl+C (or until clean with -StopWhenClean)
  [switch]$StopWhenClean,
  [string]$StateFile = '.\iis-dec2026-watch-state.json'
)

if ($Full) {
  if (-not $PSBoundParameters.ContainsKey('ScriptName')) { $ScriptName = 'IIS-Dec2026-Prereqs-Full' }
  if (-not $PSBoundParameters.ContainsKey('ScriptPath')) { $ScriptPath = Join-Path $PSScriptRoot 'IIS-Dec2026-Prereqs-Full.ps1' }
}

Request-FalconToken    # prompts for client ID / secret / cloud if no token is cached

if ($Upload) {
  $existing = Get-FalconScript -Filter "name:'$ScriptName'" -Detailed
  if ($existing) {
    Edit-FalconScript -Id $existing.id -Path $ScriptPath | Out-Null
  } else {
    Send-FalconScript -Path $ScriptPath -Name $ScriptName -Platform windows -PermissionType private `
      -Description 'Read-only IIS check: CVE-2026-105519 / NemesIIS / IIS2Bleed prerequisites' | Out-Null
  }
}

# Resolve hostnames -> device IDs (FQL in chunks of 50)
$names = @(Get-Content $HostListFile | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Sort-Object -Unique)
$hosts = @()
for ($i = 0; $i -lt $names.Count; $i += 50) {
  $chunk = $names[$i..([Math]::Min($i + 49, $names.Count - 1))]
  $fql = "hostname:['" + ($chunk -join "','") + "']"
  $hosts += Get-FalconHost -Filter $fql -Detailed | Select-Object device_id, hostname, platform_name, last_seen
}
$found   = $hosts | ForEach-Object { $_.hostname.ToUpper() }
$missing = $names | Where-Object { $found -notcontains $_.ToUpper() }
if ($missing) { Write-Warning ("Not found in Falcon: " + ($missing -join ', ')) }
$win = @($hosts | Where-Object { $_.platform_name -eq 'Windows' })
if (-not $win.Count) { throw 'No Windows hosts resolved.' }
$byId = @{}; $win | ForEach-Object { $byId[$_.device_id] = $_.hostname }

$arg = "-CloudFile=`"$ScriptName`" -Timeout=$TimeoutSec"
if ($Full) { $arg = "-CloudFile=`"$ScriptName`" -CommandLine=`"-Format json`" -Timeout=$TimeoutSec" }
$cols = 'FalconHost','Host','OSBuild','LastBoot','NetRelease','SysWeb4','SysWeb2','NetKB','OOBKB','HTTP2','HTTP3',
        'Site','App','PoolCLR','FormsAuth','AuthzRules','TargetFW','LegacyPath','MachineKey','WebCfg83',
        'V105519','VNemesIIS','VIIS2Bleed','RebootPending','OOBBuild','KeyRotation'   # RebootPending is blank unless -Full

# One RTR batch over all hosts. Offline hosts are skipped by RTR, so they come back as NO-RESPONSE rows.
function Invoke-Check {
  $results = @(Invoke-FalconRtr -Command runscript -Argument $arg -HostId $win.device_id -Timeout $TimeoutSec)
  $seen = @{}
  $rows = foreach ($r in $results) {
    $hn = $byId[$r.aid]
    if (-not $hn) { continue }
    $seen[$r.aid] = $true
    if ($r.stdout) {
      try {
        $parsed = ConvertFrom-Json -InputObject ([string]$r.stdout)   # foreach unrolls the array (PS 5.1 quirk)
        foreach ($o in $parsed) { $o | Add-Member -NotePropertyName FalconHost -NotePropertyValue $hn -PassThru }
      } catch {
        [pscustomobject]@{ FalconHost = $hn; Host = $hn; V105519 = 'PARSE-ERROR (output truncated?)'; VNemesIIS = ''; VIIS2Bleed = '' }
      }
    } else {
      $err = (@($r.stderr) + @($r.errors | ForEach-Object { $_.message })) -join ' '
      [pscustomobject]@{ FalconHost = $hn; Host = $hn; V105519 = "NO-OUTPUT: $err"; VNemesIIS = ''; VIIS2Bleed = '' }
    }
  }
  foreach ($w in $win) {
    if (-not $seen[$w.device_id]) {
      [pscustomobject]@{ FalconHost = $w.hostname; Host = $w.hostname; V105519 = 'NO-OUTPUT: no RTR session (offline?)'; VNemesIIS = ''; VIIS2Bleed = '' }
    }
  }
  return $rows
}

# One state per server, worst first
$Order = 'NO-RESPONSE', 'EXPOSED', 'NEEDS-PATCH', 'PENDING-REBOOT', 'REVIEW', 'DONE'
function Get-Worst([string[]]$states) {
  foreach ($s in $Order) { if ($states -contains $s) { return $s } }
  return 'DONE'
}
# Each verdict maps to a state; a row (one app) takes the worst of its three
function Get-RowState($r) {
  $a = [string]$r.V105519; $b = [string]$r.VNemesIIS; $c = [string]$r.VIIS2Bleed
  if ($a -like 'NO-OUTPUT*' -or $a -like 'PARSE-ERROR*') { return 'NO-RESPONSE' }
  $sa = if ($a -eq 'IN-SCOPE-UNPATCHED') { 'NEEDS-PATCH' } elseif ($a -like '*PENDING-REBOOT*') { 'PENDING-REBOOT' }
        elseif ($a -like 'IN-SCOPE-REVIEW*' -or $a -like 'ahconfig*') { 'REVIEW' } else { 'DONE' }
  $sb = if ($b -like 'EXPOSED*') { 'EXPOSED' } elseif ($b -like '*PENDING-REBOOT*') { 'PENDING-REBOOT' }
        elseif ($b -like 'UNPATCHED*') { 'NEEDS-PATCH' } elseif ($b -like 'REVIEW*' -or $b -eq 'CHECK') { 'REVIEW' } else { 'DONE' }
  $sc = if ($c -like '*PENDING-REBOOT*') { 'PENDING-REBOOT' } elseif ($c -like 'LOOT-SHAPE*' -or $c -like 'leak-possible*') { 'NEEDS-PATCH' }
        elseif ($c -eq 'CHECK') { 'REVIEW' } else { 'DONE' }
  return (Get-Worst @($sa, $sb, $sc))
}
function Get-HostStates($rows) {
  $out = @{}
  foreach ($g in ($rows | Group-Object FalconHost)) {
    $worst = Get-Worst @($g.Group | ForEach-Object { Get-RowState $_ })
    $first = $g.Group[0]
    $out[$g.Name] = [pscustomobject]@{ State = $worst; OOBBuild = [string]$first.OOBBuild; LastBoot = [string]$first.LastBoot
                                       Reboot = [string]$first.RebootPending; Seen = (Get-Date).ToString('yyyy-MM-dd HH:mm') }
  }
  return $out
}

function Save-Csv($rows) {
  $path = if ($OutCsv -and -not $Watch) { $OutCsv } else { ".\iis-dec2026-prereqs-$(Get-Date -Format yyyyMMdd-HHmmss).csv" }
  $rows | Select-Object -Property $cols | Export-Csv -Path $path -NoTypeInformation -Encoding UTF8 -WarningAction SilentlyContinue
  return $path
}

if (-not $Watch) {
  $rows = @(Invoke-Check)
  $path = Save-Csv $rows
  Write-Host "Wrote $($rows.Count) rows to $path"
  $st = Get-HostStates $rows
  foreach ($s in $Order) {
    $hs = @($st.Keys | Where-Object { $st[$_].State -eq $s } | Sort-Object)
    if ($hs.Count) { Write-Host ("  {0,-15} {1,4}  {2}" -f $s, $hs.Count, $(if ($s -ne 'DONE') { $hs -join ', ' } else { '' })) }
  }
  return
}

# ---------- watch mode ----------
$prev = @{}
if (Test-Path $StateFile) {
  try { (Get-Content $StateFile -Raw | ConvertFrom-Json).PSObject.Properties | ForEach-Object { $prev[$_.Name] = $_.Value } } catch {}
  Write-Host "Loaded previous state for $($prev.Count) servers from $StateFile"
}
$logFile = "$StateFile.log.csv"
$run = 0
while ($true) {
  $run++
  try { if (-not (Test-FalconToken).Token) { Request-FalconToken } } catch { Request-FalconToken }
  $stamp = Get-Date -Format 'yyyy-MM-dd HH:mm'
  $rows = @(Invoke-Check)
  $path = Save-Csv $rows
  $now = Get-HostStates $rows

  # keep the last known state for servers that didn't answer this time
  $changes = @()
  foreach ($h in ($now.Keys | Sort-Object)) {
    $n = $now[$h]; $p = $prev[$h]
    if ($n.State -eq 'NO-RESPONSE' -and $p) {
      $known = if ($p.State -eq 'NO-RESPONSE' -and $p.LastKnown) { $p.LastKnown } elseif ($p.State -ne 'NO-RESPONSE') { $p.State } else { '' }
      $n | Add-Member -NotePropertyName LastKnown -NotePropertyValue $known -Force
    }
    if (-not $p) { if ($run -eq 1) { continue } ; $changes += "  $h : (new) -> $($n.State)"; continue }
    $bits = @()
    if ($p.State -ne $n.State) { $bits += "$($p.State) -> $($n.State)" }
    if ($n.State -ne 'NO-RESPONSE' -and $p.OOBBuild -and $p.OOBBuild -ne $n.OOBBuild) { $bits += "OOBBuild $($p.OOBBuild) -> $($n.OOBBuild)" }
    if ($n.State -ne 'NO-RESPONSE' -and $p.LastBoot -and $p.LastBoot -ne $n.LastBoot) { $bits += "restarted $($n.LastBoot)" }
    if ($bits.Count) { $changes += "  $h : " + ($bits -join '; ') + $(if ($n.LastKnown) { " (last known $($n.LastKnown))" } else { '' }) }
  }

  # burn-down
  $counts = [ordered]@{}
  foreach ($s in $Order) { $counts[$s] = @($now.Values | Where-Object { $_.State -eq $s }).Count }
  $line = ($Order | Where-Object { $counts[$_] } | ForEach-Object { "$_ $($counts[$_])" }) -join ' | '
  Write-Host ""
  Write-Host "[$stamp] run $run, $($now.Count) servers: $line"
  if ($run -eq 1 -and -not $prev.Count) {
    $now.GetEnumerator() | Where-Object { $_.Value.State -ne 'DONE' } | Sort-Object { [array]::IndexOf($Order, $_.Value.State) }, Name |
      ForEach-Object { Write-Host ("  {0} : {1}  {2}" -f $_.Name, $_.Value.State, $_.Value.OOBBuild) }
  } elseif ($changes.Count) { $changes | ForEach-Object { Write-Host $_ } }
  else { Write-Host '  no changes' }
  Write-Host "  full detail: $path"

  $logRow = [ordered]@{ Time = $stamp; Run = $run; Servers = $now.Count }
  foreach ($s in $Order) { $logRow[$s] = $counts[$s] }
  [pscustomobject]$logRow | Export-Csv -Path $logFile -NoTypeInformation -Encoding UTF8 -Append -WarningAction SilentlyContinue

  $save = [ordered]@{}; foreach ($h in ($now.Keys | Sort-Object)) { $save[$h] = $now[$h] }
  $save | ConvertTo-Json -Depth 3 | Set-Content -Path $StateFile -Encoding UTF8
  $prev = @{}; foreach ($h in $now.Keys) { $prev[$h] = $now[$h] }

  $open = @($now.Values | Where-Object { $_.State -in 'EXPOSED', 'NEEDS-PATCH', 'PENDING-REBOOT', 'NO-RESPONSE' }).Count
  if ($StopWhenClean -and $open -eq 0) { Write-Host 'All servers are DONE or REVIEW; stopping.'; break }
  if ($MaxRuns -gt 0 -and $run -ge $MaxRuns) { break }
  Write-Host "  next run at $((Get-Date).AddMinutes($IntervalMinutes).ToString('HH:mm')) (Ctrl+C to stop)"
  Start-Sleep -Seconds ($IntervalMinutes * 60)
}
