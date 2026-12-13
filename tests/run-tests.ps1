# Runs the parser check and mock-server scenarios. PowerShell 7 on Linux or macOS: pwsh -File tests/run-tests.ps1
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$scripts = Join-Path $root 'scripts'
$h = Join-Path $PSScriptRoot 'harness.ps1'
$fail = 0
function Check($name, $cond) { if ($cond) { "  ok    $name" } else { "  FAIL  $name"; $script:fail++ } }
function Run([string]$file, [string[]]$extra) { & pwsh -NoProfile -File $h -Script (Join-Path $scripts $file) @extra }
function App($rows, $app) { foreach ($r in $rows) { $c = $r -split '\|'; if ($c[11] -eq $app) { return ,$c } } }

'Parser'
foreach ($f in Get-ChildItem $scripts -Filter *.ps1) {
  $t = $null; $e = $null; [void][System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$t, [ref]$e)
  Check "$($f.Name) parses" ($e.Count -eq 0)
}
'PowerShell 2.0 audit (2008 script)'
$audit = & (Join-Path $PSScriptRoot 'ps2-audit.ps1') -Files (Join-Path $scripts 'IIS-Dec2026-Prereqs-2008.ps1') | Where-Object { $_ -notmatch '^(==|  cmdlets:)' }
Check 'no PowerShell 3.0+ constructs' (-not $audit)

'Scenarios (Full script; app "Default Web Site/" has Forms auth, deny rules, legacy paths and an explicit key)'
$full = 'IIS-Dec2026-Prereqs-Full.ps1'
$a = App (Run $full @('-Build','20348','-UBR','6019')) 'Default Web Site/'
Check '2022 at OOB build: 105519 patched'          ($a[19] -eq 'in-scope,patched')
Check '2022 at OOB build: OOBBuild met'             ($a[23] -like 'met(*')
Check '2022 at OOB build: IIS2Bleed patched(build)' ($a[21] -like 'patched(build)*')
Check '2022: KeyRotation CANDIDATE-HIGH'            ($a[24] -like 'CANDIDATE-HIGH*')
Check '25 columns'                                  ($a.Count -eq 25)
$b = App (Run $full @('-Build','17763','-UBR','9600','-KBs','none')) 'Default Web Site/'
Check '2019 below OOB, no KB: IN-SCOPE-UNPATCHED'   ($b[19] -eq 'IN-SCOPE-UNPATCHED')
Check '2019 below OOB: OOBBuild below'              ($b[23] -like 'below(*')
$c = App (Run $full @('-Build','17763','-UBR','9600','-KBs','KB5143582')) 'Default Web Site/'
Check '2019 KB installed, build below: pending reboot' ($c[19] -eq 'in-scope,PATCHED-PENDING-REBOOT')
$d = App (Run $full @('-Build','9600','-UBR','21000','-KBs','none')) 'Default Web Site/'
Check '2012 R2: 105519 review (no public fix)'      ($d[19] -like 'IN-SCOPE-REVIEW(no public fix*')
Check '2012 R2: NemesIIS EXPOSED-UNLESS-PRIVATE-PATCH' ($d[20] -eq 'EXPOSED-UNLESS-PRIVATE-PATCH')
Check '2012 R2: no HTTP/2 or 3'                     ($d[21] -eq 'h2/h3-off')
$e = App (Run $full @('-Build','26100','-UBR','30000','-KBs','KB5143588')) 'Default Web Site/'
Check '2025 hotpatch KB counts as patched'          ($e[23] -like 'hotpatch-KB*' -and $e[19] -eq 'in-scope,patched')
$n = Run $full @('-NoIIS','-Format','json') | ConvertFrom-Json
Check 'no IIS: one NoIIS row'                       (@($n).Count -eq 1 -and $n[0].V105519 -eq 'NoIIS')

'Variants'
$t = App (Run 'IIS-Dec2026-Prereqs.ps1' @('-Build','17763','-UBR','9625')) 'Default Web Site/'
Check 'Tanium sensor: 24 columns'                   ($t.Count -eq 24)
$j = Run 'IIS-Dec2026-Prereqs-RTR.ps1' @('-Build','17763','-UBR','9625') | ConvertFrom-Json
Check 'Falcon RTR: JSON, 24 fields'                 (@($j[0].PSObject.Properties).Count -eq 24)
foreach ($fmt in 'rows', 'json') {
  $x = (Run $full @('-Build','7601','-UBR','24500','-KBs','none','-Format',$fmt)) -join "`n"
  $y = (Run 'IIS-Dec2026-Prereqs-2008.ps1' @('-Build','7601','-UBR','24500','-KBs','none','-Format',$fmt)) -join "`n"
  Check "2008 script output identical to Full ($fmt)" ($x -eq $y)
}
$i = Run 'RebootPending-Insert.ps1' @()
Check 'reboot insert: standalone row with PFRO signal' ($i -like '*PFRO:System.Web*')

'Falcon runner watch mode (mocked PSFalcon)'
& pwsh -NoProfile -File (Join-Path $PSScriptRoot 'falcon-watch-test.ps1')
if ($LASTEXITCODE -ne 0) { $fail++ }

if ($fail) { "`n$fail check(s) failed"; exit 1 } else { "`nAll checks passed" }
