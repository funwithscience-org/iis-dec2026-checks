<#
  Runs the 'IIS-Dec2026-Prereqs' RTR custom script on a list of servers and writes one CSV.
  Requires: PSFalcon module (Install-Module PSFalcon), an API client with
            Hosts: Read, Real time response (admin): Write, Real time response: Read/Write,
            and the custom script already uploaded to Falcon (see -Upload).
  Usage:
    .\Run-IISPrereqs-Falcon.ps1 -HostListFile .\servers.txt                # servers.txt = one hostname per line
    .\Run-IISPrereqs-Falcon.ps1 -HostListFile .\servers.txt -Upload        # upload/refresh the script first
    .\Run-IISPrereqs-Falcon.ps1 -HostListFile .\servers.txt -Full -Upload  # integrated version (adds RebootPending)
  Read-only on the targets. Check parameter names against your PSFalcon version (written for 2.x).
#>
#Requires -Modules PSFalcon
param(
  [Parameter(Mandatory)][string]$HostListFile,
  [string]$ScriptName = 'IIS-Dec2026-Prereqs',
  [string]$ScriptPath = (Join-Path $PSScriptRoot 'IIS-Dec2026-Prereqs-RTR.ps1'),
  [string]$OutCsv     = ".\iis-dec2026-prereqs-$(Get-Date -Format yyyyMMdd-HHmm).csv",
  [int]$TimeoutSec    = 120,
  [switch]$Upload,
  [switch]$Full        # use IIS-Dec2026-Prereqs-Full.ps1 (rows by default, so it is told -Format json)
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
$names = Get-Content $HostListFile | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Sort-Object -Unique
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

# Run as an RTR batch (offline hosts are skipped, not queued; rerun later for them)
$arg = "-CloudFile=`"$ScriptName`" -Timeout=$TimeoutSec"
if ($Full) { $arg = "-CloudFile=`"$ScriptName`" -CommandLine=`"-Format json`" -Timeout=$TimeoutSec" }
$results = Invoke-FalconRtr -Command runscript -Argument $arg -HostId $win.device_id -Timeout $TimeoutSec

$rows = foreach ($r in $results) {
  $hn = $byId[$r.aid]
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
$cols = 'FalconHost','Host','OSBuild','LastBoot','NetRelease','SysWeb4','SysWeb2','NetKB','OOBKB','HTTP2','HTTP3',
        'Site','App','PoolCLR','FormsAuth','AuthzRules','TargetFW','LegacyPath','MachineKey','WebCfg83',
        'V105519','VNemesIIS','VIIS2Bleed','RebootPending','OOBBuild','KeyRotation'   # RebootPending is blank unless -Full
$rows | Select-Object -Property $cols | Export-Csv -Path $OutCsv -NoTypeInformation -Encoding UTF8
Write-Host "Wrote $(@($rows).Count) rows to $OutCsv"
$rows | Group-Object V105519, VNemesIIS | Sort-Object Count -Descending |
  Select-Object Count, Name | Format-Table -AutoSize
