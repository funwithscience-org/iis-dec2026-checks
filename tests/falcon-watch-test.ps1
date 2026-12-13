# Runs Run-IISPrereqs-Falcon.ps1 in -Watch mode against mocked PSFalcon cmdlets (no Falcon tenant needed).
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$work = Join-Path ([IO.Path]::GetTempPath()) ("iis-watch-test-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
try {
  Get-Content (Join-Path $root 'scripts/Run-IISPrereqs-Falcon.ps1') | Where-Object { $_ -notmatch '^#Requires' } | Set-Content (Join-Path $work 'runner.ps1')
  'SRV-A', 'SRV-B', 'SRV-C' | Set-Content (Join-Path $work 'servers.txt')
  Push-Location $work
  . (Join-Path $PSScriptRoot 'falcon-mock.ps1')
  $out = & ./runner.ps1 -HostListFile ./servers.txt -Full -Watch -IntervalMinutes 0 -MaxRuns 3 -StateFile ./state.json 6>&1 3>$null | Out-String
  $log = Import-Csv ./state.json.log.csv
  $state = Get-Content ./state.json -Raw | ConvertFrom-Json
  Pop-Location
  $checks = [ordered]@{
    'run 1 lists the open servers'               = ($out -match 'SRV-B : EXPOSED')
    'run 2 reports NEEDS-PATCH -> PENDING-REBOOT' = ($out -match 'SRV-A : NEEDS-PATCH -> PENDING-REBOOT')
    'offline server keeps its last known state'   = ($out -match 'SRV-B : EXPOSED -> NO-RESPONSE \(last known EXPOSED\)')
    'run 3 reports the restart and new build'     = ($out -match 'SRV-A : PENDING-REBOOT -> DONE; OOBBuild .* -> met\(')
    'burn-down log has one line per run'          = (@($log).Count -eq 3)
    'state file holds the final states'           = ($state.'SRV-A'.State -eq 'DONE' -and $state.'SRV-B'.State -eq 'PENDING-REBOOT')
  }
  $fail = 0
  foreach ($k in $checks.Keys) { if ($checks[$k]) { "  ok    $k" } else { "  FAIL  $k"; $fail++ } }
  if ($fail) { exit 1 }
} finally {
  Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
}
