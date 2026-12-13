<#
  IIS December 2026 exposure check for Windows Server 2008 / 2008 R2  (READ-ONLY, PowerShell 2.0)
  Use this on 2008-era servers, which ship with PowerShell 2.0; use IIS-Dec2026-Prereqs-Full.ps1 everywhere else.
  Same checks and the same 25 columns as the Full script, so results merge with its output.
    Tanium sensor   : run as-is (default -Format rows)
    Falcon RTR      : runscript -CloudFile="IIS-Dec2026-Prereqs-2008" -CommandLine="-Format json"
  No PowerShell 3.0 features: no [ordered], [pscustomobject], ConvertTo-Json or Get-Content -Raw.
  On Server 2008 (not R2) PowerShell 2.0 is an optional feature and must be installed.
  A 0patch micropatch does not change System.Web.dll on disk, so 0patched servers still read
  EXPOSED-UNLESS-PRIVATE-PATCH: confirm those in 0patch Central.
  Covers:
    CVE-2026-105519  IIS path-equivalence access bypass (Windows out-of-band update, 2026-12-10)
                     prereq: ASP.NET Forms auth + config-based authorization rules
    CVE-2026-142748  NemesIIS, classic ASP.NET on .NET Framework (fixed by the 12-08 .NET update)
                     prereq: classic ASP.NET app + unpatched System.Web + legacy path handling
    CVE-2026-145705  IIS2Bleed, HTTP.sys range over-read (fixed by the 12-08 Windows update)
                     leak shape: HTTP/2 or HTTP/3 on + 8.3 name for web.config + explicit machineKey

  Fields (rows: in this order; json: as property names):
    Host|OSBuild|LastBoot|NetRelease|SysWeb4|SysWeb2|NetKB|OOBKB|HTTP2|HTTP3|Site|App|PoolCLR|
    FormsAuth|AuthzRules|TargetFW|LegacyPath|MachineKey|WebCfg83|V105519|VNemesIIS|VIIS2Bleed|RebootPending|OOBBuild|KeyRotation

  How patch state is decided:
    CVE-2026-105519 / IIS2Bleed: by the running OS build (OSBuild revision vs the OOB minimum, column OOBBuild).
      A later cumulative update drops the OOB KB from the installed list, so KB presence is supporting evidence only.
    NemesIIS: by the System.Web.dll file version, both the 64-bit and 32-bit copies (worst one wins).
    Server 2012 / 2012 R2 / 2008 R2 have no public fix. If you have a private fix package, fill in $PrivateFix
    below from one fully rebooted server; until then those apps read EXPOSED-UNLESS-PRIVATE-PATCH / REVIEW.
  KeyRotation flags apps whose configuration let an attacker take the machine key while unpatched
    (CANDIDATE-HIGH / CANDIDATE-REVIEW / LOW). It is not evidence that a key was taken: check IIS logs and EDR.
    Rotating logs users out, must reach every web-farm node at once, and breaks data an app encrypted with the key.

  Changes nothing. Never prints key values, connection strings or file contents.
  Thresholds and KB numbers come from secondary reporting (2026-12-08..10);
  verify against Microsoft's advisories before acting on a PATCHED/UNPATCHED call.
#>
param([ValidateSet('rows', 'json')][string]$Format = 'rows')
$ErrorActionPreference = 'SilentlyContinue'
$D  = '|'
$sw = [Diagnostics.Stopwatch]::StartNew()
$BudgetSec = 45            # stop deep web.config scanning after this; rows marked 'partial'
$WithReboot = $true

# ---------- fix tables (as reported 8-10 Dec 2026; verify against Microsoft) ----------
# Out-of-band update for CVE-2026-105519: minimum OS revision (UBR) per server build.
# The OOB update is cumulative, so a server at or above this revision also has the 12-08 Windows fixes (IIS2Bleed).
$OobMin = @{ 14393 = 9784; 17763 = 9625; 20348 = 6019; 26100 = 34034 }
$OobHotpatchKBs = 'KB5143587', 'KB5143588'   # hotpatch servers run a different revision line
# Fixes outside Microsoft's public list, e.g. a privately supplied 2012 / 2012 R2 package.
# Read the values from one server that has finished all its reboots, then add a line like:
#   9600 = @{ OobRev = 12345; SysWeb4 = '4.8.4813.0'; SysWeb2 = '2.0.50727.9999' }
# (9200 = Server 2012, 9600 = 2012 R2, 7601 = 2008 R2). Leave a value out if it isn't known.
$PrivateFix = @{
}

function Format-Field([string]$s) { if ($null -eq $s) { return '' }; return ($s -replace '[\|\r\n]', ' ').Trim() }

# Registry read in the 64-bit view, so a 32-bit agent on 64-bit Windows sees the real keys
# (falls back to the normal provider on .NET 2.0 or in Constrained Language mode)
function Get-Reg64 {
  param([string]$SubKey, [string]$Name, [switch]$Exists)
  $base = $null; $k = $null
  try {
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
    $k = $base.OpenSubKey($SubKey)
    if ($Exists) { return ($null -ne $k) }
    if ($null -eq $k) { return $null }
    return $k.GetValue($Name)
  } catch {
    if ($Exists) {
      if ($env:PROCESSOR_ARCHITEW6432 -and (Test-Path "$env:windir\Sysnative\reg.exe")) {
        & "$env:windir\Sysnative\reg.exe" query "HKLM\$SubKey" 2>$null | Out-Null
        return ($LASTEXITCODE -eq 0)
      }
      return (Test-Path "HKLM:\$SubKey")
    }
    return (Get-ItemProperty "HKLM:\$SubKey" -ErrorAction SilentlyContinue).$Name
  } finally {
    if ($k) { $k.Close() }
    if ($base) { $base.Close() }
  }
}

# ---------- host facts ----------
$hostName = $env:COMPUTERNAME
$os = Get-WmiObject Win32_OperatingSystem
$buildNum = 0; [void][int]::TryParse(($os.BuildNumber), [ref]$buildNum)
$isServer = ($os.ProductType -eq 2 -or $os.ProductType -eq 3)
$ubrNum = -1
$ubr = Get-Reg64 -SubKey 'SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name 'UBR'
if ($null -ne $ubr) { [void][int]::TryParse([string]$ubr, [ref]$ubrNum) }
$osBuild = Format-Field $os.Version
if ($ubrNum -ge 0) { $osBuild = "$osBuild.$ubrNum" }
$lastBoot = ''
$lastBootDt = $null
try { $lastBootDt = [Management.ManagementDateTimeConverter]::ToDateTime($os.LastBootUpTime); $lastBoot = $lastBootDt.ToString('yyyy-MM-dd HH:mm') } catch {}

$pf = $PrivateFix[$buildNum]
if ($pf -and $pf.OobRev) { $OobMin[$buildNum] = [int]$pf.OobRev }
$noPublicFix = ($buildNum -gt 0 -and $buildNum -lt 14393)   # 2008 / 2008 R2 / 2012 / 2012 R2

$netRel = Get-Reg64 -SubKey 'SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -Name 'Release'
$netRelTxt = if ($netRel) { "$netRel" } else { 'none' }

function Get-FVer($p) {
  if (-not (Test-Path $p)) { return $null }
  $v = (Get-Item $p).VersionInfo
  return [version]("{0}.{1}.{2}.{3}" -f $v.FileMajorPart, $v.FileMinorPart, $v.FileBuildPart, $v.FilePrivatePart)
}

# Compare within one servicing branch only (same major.minor; same build for 2.0.50727)
function Test-Min($v, [string]$min) {
  $m = [version]$min
  if ($v.Major -ne $m.Major -or $v.Minor -ne $m.Minor -or ($m.Major -eq 2 -and $v.Build -ne $m.Build)) { return 'CHECK' }
  if ($v -ge $m) { return 'patched' } else { return 'UNPATCHED' }
}
# Minimum fixed System.Web builds for CVE-2026-142748
function Status4($v) {
  if (-not $v) { return 'n/a' }
  if ($pf -and $pf.SysWeb4) { return (Test-Min $v $pf.SysWeb4) }
  if ($noPublicFix) { return 'NO-PUBLIC-FIX' }
  if ($v.Major -ne 4) { return 'CHECK' }
  if ($v.Minor -eq 7) { if ($v.Build -ge 4152) { return 'patched' } else { return 'UNPATCHED' } }
  if ($v.Minor -eq 8) {
    if ($v.Build -ge 10000) { if ($v.Build -ge 10011) { return 'patched' } else { return 'UNPATCHED' } }
    if ($v.Build -ge 9000)  { if ($v.Build -ge 9366)  { return 'patched' } else { return 'UNPATCHED' } }
    if ($v.Build -ge 4813) { return 'patched' } else { return 'UNPATCHED' }
  }
  return 'CHECK'
}
function Status2($v) {
  if (-not $v) { return 'n/a' }
  if ($pf -and $pf.SysWeb2) { return (Test-Min $v $pf.SysWeb2) }
  if ($noPublicFix) { return 'NO-PUBLIC-FIX' }
  $need = 9192                                         # fixed .NET 3.5 System.Web revision differs by OS
  if ($buildNum -eq 14393) { $need = 8990 } elseif ($buildNum -eq 17763) { $need = 9077 }
  if ($v.Revision -ge $need) { return 'patched' } else { return 'UNPATCHED' }
}
# Worst of several statuses
function Get-Worst([string[]]$list) {
  foreach ($w in 'UNPATCHED', 'NO-PUBLIC-FIX', 'CHECK', 'patched') { if ($list -contains $w) { return $w } }
  return 'n/a'
}

# Both copies: 64-bit app pools load Framework64, 32-bit app pools load Framework
$arches = @()
if (Test-Path "$env:windir\Microsoft.NET\Framework64") { $arches += 'x64' }
$arches += 'x86'
$swv = @{}; $st4s = @(); $st2s = @(); $t4 = @(); $t2 = @()
foreach ($a in $arches) {
  $dir = if ($a -eq 'x64') { "$env:windir\Microsoft.NET\Framework64" } else { "$env:windir\Microsoft.NET\Framework" }
  $v4 = Get-FVer "$dir\v4.0.30319\System.Web.dll"; $v2 = Get-FVer "$dir\v2.0.50727\System.Web.dll"
  $swv["4$a"] = $v4
  if ($v4) { $s = Status4 $v4; $st4s += $s; $t4 += "$a $v4 $s" }
  if ($v2) { $s = Status2 $v2; $st2s += $s; $t2 += "$a $v2 $s" }
}
$st4 = Get-Worst $st4s; $st2 = Get-Worst $st2s
$sw4Txt = if ($t4.Count) { $t4 -join '; ' } else { 'n/a' }
$sw2Txt = if ($t2.Count) { $t2 -join '; ' } else { 'n/a' }

# KB presence (supporting evidence only: a later cumulative update drops these from the list)
$hfObj = @(Get-HotFix)
$hf = @($hfObj | ForEach-Object { $_.HotFixID })
$netKBs = 'KB5137282','KB5137284','KB5137285','KB5137287','KB5137288','KB5137289','KB5137290','KB5137295','KB5137297','KB5137299','KB5138063','KB5134786'
$oobKBs = 'KB5143578','KB5143579','KB5143580','KB5143581','KB5143582','KB5143583','KB5143584','KB5143587','KB5143588'
$netHit = @($netKBs | Where-Object { $hf -contains $_ }); $oobHit = @($oobKBs | Where-Object { $hf -contains $_ })
$netKBTxt = if ($netHit.Count) { $netHit -join ';' } else { 'none-found' }
$oobKBTxt = if ($oobHit.Count) { $oobHit -join ';' } else { 'none-found' }

# Out-of-band fix by running OS build (the revision moves only once the update completes at restart)
$oobMapped = $false; $oobMet = $false
if (-not $isServer) { $oobBuild = 'unmapped(not a server OS)' }
elseif (-not $OobMin.ContainsKey($buildNum)) {
  $oobBuild = 'unmapped' + $(if ($noPublicFix) { '(no public fix; see PrivateFix)' } else { '' })
}
elseif ($ubrNum -lt 0) { $oobBuild = 'unknown(UBR unreadable)'; $oobMapped = $true }
else {
  $oobMapped = $true
  $need = $OobMin[$buildNum]
  if ($ubrNum -ge $need) { $oobBuild = "met($buildNum.$ubrNum>=$need)"; $oobMet = $true }
  elseif (@($OobHotpatchKBs | Where-Object { $hf -contains $_ }).Count) { $oobBuild = "hotpatch-KB($buildNum.$ubrNum)"; $oobMet = $true }
  else { $oobBuild = "below($buildNum.$ubrNum<$need)" }
}

function Get-PatchRebootState {
  # SysWebDisk = 64-bit System.Web.dll version on disk, SysWebDisk32 = 32-bit copy (either may be $null)
  param($SysWebDisk, [string[]]$NetKBs = @(), [string[]]$OobKBs = @(), $LastBoot, [object[]]$HotFixes, $SysWebDisk32)
  $sig = New-Object System.Collections.ArrayList
  $st  = @{ Net = $false; Win = $false; HttpSys = $false; W3wpOld = $false; Generic = $false }

  # 1. Files queued for replacement at boot: legacy rename list + servicing-stack pending.xml
  $sm   = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -ErrorAction SilentlyContinue
  $pfro = @(@($sm.PendingFileRenameOperations) + @($sm.PendingFileRenameOperations2) | Where-Object { $_ })
  if ($pfro.Count) { $st.Generic = $true }
  if (@($pfro -match '\\System\.Web\.dll$').Count) { $st.Net = $true;     [void]$sig.Add('PFRO:System.Web') }
  if (@($pfro -match '\\http\.sys$').Count)        { $st.HttpSys = $true; [void]$sig.Add('PFRO:http.sys') }

  $px = "$env:windir\WinSxS\pending.xml"
  if (Test-Path $px) {
    $st.Generic = $true; [void]$sig.Add('CBS:pending.xml')
    if (Select-String -Path $px -Pattern 'System\.Web\.dll(["\s]|$)' -Quiet -ErrorAction SilentlyContinue) { $st.Net = $true;     [void]$sig.Add('CBS:System.Web') }
    if (Select-String -Path $px -Pattern '\\http\.sys(["\s]|$)' -Quiet -ErrorAction SilentlyContinue)       { $st.HttpSys = $true; [void]$sig.Add('CBS:http.sys') }
  }

  # 2. Matched KB installed after the last boot (InstalledOn is a date, not a time)
  if (-not $HotFixes) { $HotFixes = @(Get-HotFix -ErrorAction SilentlyContinue) }
  if ($LastBoot) {
    foreach ($h in @($HotFixes | Where-Object { ($NetKBs + $OobKBs) -contains $_.HotFixID })) {
      $d = $h.InstalledOn
      if (-not $d) { continue }
      if ($d -isnot [datetime]) { try { $d = [datetime]$d } catch { continue } }
      if ($d.Date -gt $LastBoot.Date) {
        if ($NetKBs -contains $h.HotFixID) { $st.Net = $true } else { $st.Win = $true }
        [void]$sig.Add("$($h.HotFixID):after-boot")
      } elseif ($d.Date -eq $LastBoot.Date) {
        [void]$sig.Add("$($h.HotFixID):same-day?")
      }
    }
  }

  # 3. Running IIS workers still holding an older System.Web than the matching copy on disk
  if ($SysWebDisk -or $SysWebDisk32) {
    foreach ($proc in @(Get-Process w3wp -ErrorAction SilentlyContinue)) {
      $mods = $null; try { $mods = $proc.Modules } catch {}
      foreach ($m in @($mods | Where-Object { $_.ModuleName -match '^System\.Web(\.ni)?\.dll$' })) {
        $disk = if ($m.FileName -match '_64|Framework64') { $SysWebDisk } else { $SysWebDisk32 }
        if (-not $disk) { $disk = $SysWebDisk }
        if (-not $disk) { continue }
        $fv = $m.FileVersionInfo
        $lv = [version]("{0}.{1}.{2}.{3}" -f $fv.FileMajorPart, $fv.FileMinorPart, $fv.FileBuildPart, $fv.FilePrivatePart)
        if ($lv.Major -eq $disk.Major -and $lv -lt $disk) { $st.W3wpOld = $true }
      }
    }
    if ($st.W3wpOld) { [void]$sig.Add('w3wp-old-System.Web') }
  }

  # 4. Generic "a reboot is owed" flags (not tied to a specific update); read in the 64-bit registry view
  if (Get-Reg64 -SubKey 'SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending' -Exists) {
    $st.Generic = $true; [void]$sig.Add('CBS:RebootPending') }
  if (Get-Reg64 -SubKey 'SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired' -Exists) {
    $st.Generic = $true; [void]$sig.Add('WU:RebootRequired') }
  try {
    $cc = Invoke-WmiMethod -Namespace 'root\ccm\ClientSDK' -Class CCM_ClientUtilities -Name DetermineIfRebootPending -ErrorAction Stop
    if ($cc.RebootPending -or $cc.IsHardRebootPending) { $st.Generic = $true; [void]$sig.Add('SCCM:RebootPending') }
  } catch {}

  $signals = if ($sig.Count) { ($sig | Select-Object -Unique) -join ';' } else { 'none' }
  return New-Object PSObject -Property @{ Signals = $signals; Net = $st.Net; Win = $st.Win; HttpSys = $st.HttpSys
                            W3wpOld = $st.W3wpOld; Generic = $st.Generic }
}

$rb = Get-PatchRebootState -SysWebDisk $swv['4x64'] -SysWebDisk32 $swv['4x86'] -NetKBs $netKBs -OobKBs $oobKBs -LastBoot $lastBootDt -HotFixes $hfObj

# HTTP.sys protocol settings (absent value = OS default)
$hp = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters'
if ($buildNum -lt 14393) { $h2 = 'off(pre-2016)' }
elseif ($hp.EnableHttp2Tls -eq 0) { $h2 = 'off' } else { $h2 = 'on' + $(if ($null -eq $hp.EnableHttp2Tls) { '(default)' } else { '' }) }
if ($null -eq $hp.EnableHttp3) { $h3 = 'default' } elseif ($hp.EnableHttp3 -eq 1) { $h3 = 'on' } else { $h3 = 'off' }
if ($buildNum -gt 0 -and $buildNum -lt 20348) { $h3 = 'off(pre-2022)' }   # HTTP.sys has no HTTP/3 before Server 2022
$h2or3 = ($h2 -like 'on*') -or ($h3 -eq 'on')

$Cols = @('Host','OSBuild','LastBoot','NetRelease','SysWeb4','SysWeb2','NetKB','OOBKB','HTTP2','HTTP3','Site','App','PoolCLR',
          'FormsAuth','AuthzRules','TargetFW','LegacyPath','MachineKey','WebCfg83','V105519','VNemesIIS','VIIS2Bleed')
if ($WithReboot) { $Cols += 'RebootPending' }
$Cols += 'OOBBuild', 'KeyRotation'
$Rows = New-Object System.Collections.ArrayList
function Emit($vals, $keyRot) {
  $vals = @($vals)
  if ($WithReboot) { $vals += $rb.Signals }
  $vals += $oobBuild, $keyRot
  if ($Format -eq 'rows') { Write-Output (($vals | ForEach-Object { Format-Field ([string]$_) }) -join $D); return }
  [void]$Rows.Add(@($vals))
}
# JSON by hand: ConvertTo-Json needs PowerShell 3.0
function ConvertTo-JsonText($s) {
  $sb = New-Object System.Text.StringBuilder
  foreach ($ch in ([string]$s).ToCharArray()) {
    $n = [int]$ch
    if ($ch -eq [char]34) { [void]$sb.Append('\"') }
    elseif ($ch -eq [char]92) { [void]$sb.Append('\\') }
    elseif ($n -lt 32) { [void]$sb.Append(('\u{0:x4}' -f $n)) }
    else { [void]$sb.Append($ch) }
  }
  return ('"' + $sb.ToString() + '"')
}
function Get-JsonArray {
  $objs = foreach ($v in $Rows) {
    $pairs = for ($i = 0; $i -lt $Cols.Count; $i++) { (ConvertTo-JsonText $Cols[$i]) + ':' + (ConvertTo-JsonText $v[$i]) }
    '{' + (@($pairs) -join ',') + '}'
  }
  return ('[' + (@($objs) -join ',') + ']')
}
function Flush { if ($Format -eq 'json') { Write-Output (Get-JsonArray) } }

$hostCols = @($hostName, $osBuild, $lastBoot, $netRelTxt, $sw4Txt, $sw2Txt, $netKBTxt, $oobKBTxt, $h2, $h3)

# ---------- IIS present? ----------
# a 32-bit host process on 64-bit Windows is redirected away from System32\inetsrv; use Sysnative
$sys32 = if ($env:PROCESSOR_ARCHITEW6432) { "$env:windir\Sysnative" } else { "$env:windir\System32" }   # set only in a 32-bit process on 64-bit Windows
$ahPath = "$sys32\inetsrv\config\applicationHost.config"
if (-not (Get-Service W3SVC)) {
  Emit (@($hostCols) + @('-', '-', '-', '-', '-', '-', '-', '-', '-', 'NoIIS', 'NoIIS', 'NoIIS')) '-'
  Flush
  return
}
if (-not (Test-Path $ahPath)) {
  # IIS service exists but its config can't be seen (for example a 32-bit agent without the Sysnative alias)
  Emit (@($hostCols) + @('-', '-', '-', '-', '-', '-', '-', '-', '-', 'ahconfig-not-found', 'CHECK', 'CHECK')) 'CHECK'
  Flush
  return
}
try { [xml]$ah = ((Get-Content $ahPath) -join "`n") } catch { $ah = $null }
if (-not $ah) {
  Emit (@($hostCols) + @('-', '-', '-', '-', '-', '-', '-', '-', '-', 'ahconfig-unreadable', 'CHECK', 'CHECK')) 'CHECK'
  Flush
  return
}
$sah = $ah.configuration.'system.applicationHost'

# App pool -> CLR version ('' = No Managed Code)
$poolDefaultClr = $sah.applicationPools.applicationPoolDefaults.managedRuntimeVersion
if ($null -eq $poolDefaultClr) { $poolDefaultClr = 'v4.0' }
$pools = @{}
foreach ($p in @($sah.applicationPools.add)) {
  if (-not $p) { continue }
  $clr = $p.GetAttribute('managedRuntimeVersion')
  if (-not $p.HasAttribute('managedRuntimeVersion')) { $clr = $poolDefaultClr }
  $pools[$p.name] = $clr
}
$siteDefaultPool = $sah.sites.applicationDefaults.applicationPool
if (-not $siteDefaultPool) { $siteDefaultPool = 'DefaultAppPool' }

# Restrictive authorization only: a system.web <deny>, or an IIS URL Authorization rule that
# denies, or allows only specific users/roles (a bare allow-all rule does not count)
function Test-Authz($scope) {
  if (-not $scope) { return $false }
  if ($scope.'system.web'.authorization.deny) { return $true }
  foreach ($a in @($scope.'system.webServer'.security.authorization.add)) {
    if (-not $a) { continue }
    if ($a.accessType -eq 'Deny') { return $true }
    if ($a.roles -or ($a.users -and $a.users -ne '*')) { return $true }
  }
  return $false
}

# Authorization rules declared centrally in applicationHost <location> blocks
$ahAuthz = @{}
foreach ($loc in @($ah.configuration.location)) {
  if (-not $loc) { continue }
  if (Test-Authz $loc) { $ahAuthz[($loc.path -split '/')[0]] = $true }
}

$fso = New-Object -ComObject Scripting.FileSystemObject
function Test-Short83([string]$file) {
  # ShortName returns the 8.3 alias (e.g. WEB~1.CON) if one exists, else the long name
  try { $sn = $fso.GetFile($file).ShortName } catch { return '?' }
  if (-not $sn) { return '?' }
  if ($sn -ne 'web.config' -and $sn -like '*~*') { return 'Y' } else { return 'N' }
}

function Scan-App([string]$root) {
  $r = @{ Forms = 'N'; Authz = 'N'; TFW = 'none'; Legacy = '?'; MK = 'N'; Short = 'N'; Note = '' }
  if (-not (Test-Path $root)) { $r.Note = 'path-missing'; return $r }
  $rootWc = Join-Path $root 'web.config'
  $files = New-Object System.Collections.ArrayList
  if (Test-Path $rootWc) { [void]$files.Add($rootWc); $r.Short = Test-Short83 $rootWc }
  if ($sw.Elapsed.TotalSeconds -lt $BudgetSec) {
    Get-ChildItem -Path $root -Filter web.config -Recurse -Force |
      Select-Object -First 150 | ForEach-Object { if ($_.FullName -ne $rootWc) { [void]$files.Add($_.FullName) } }
  } else { $r.Note = 'partial' }
  $override = $null
  foreach ($f in $files) {
    try { [xml]$x = ((Get-Content $f) -join "`n") } catch { $r.Note = 'parse-err'; continue }
    if (-not $x) { continue }
    $c = $x.configuration; $sysw = $c.'system.web'
    if ($sysw.authentication.mode -eq 'Forms') { $r.Forms = 'Y' }
    if (Test-Authz $c) { $r.Authz = 'Y' }
    foreach ($loc in @($c.location)) {
      if (-not $loc) { continue }
      if (Test-Authz $loc) { $r.Authz = 'Y' }
      if ($loc.'system.web'.authentication.mode -eq 'Forms') { $r.Forms = 'Y' }
    }
    if ($f -eq $rootWc) {
      $t = $sysw.httpRuntime.targetFramework; if (-not $t) { $t = $sysw.compilation.targetFramework }
      if ($t) { $r.TFW = $t }
      $ov = $c.runtime.AppContextSwitchOverrides.value
      if ($ov -match 'UseLegacyPathHandling\s*=\s*(true|false)') { $override = $Matches[1] }
      $mk = $sysw.machineKey
      if ($mk -and $mk.configProtectionProvider) { $r.MK = 'enc?' }
      elseif ($mk) {
        $vk = $mk.validationKey
        if ($vk -and $vk -notlike 'AutoGenerate*') { $r.MK = 'Y(explicit)' } else { $r.MK = 'N(auto)' }
      } elseif ($sysw.EncryptedData -or $c.'system.web'.configProtectionProvider) { $r.MK = 'enc?' }
    }
  }
  if ($override -eq 'false') { $r.Legacy = 'N(override)' }
  elseif ($override -eq 'true') { $r.Legacy = 'Y(override)' }
  else {
    $tv = $null
    if ($r.TFW -match '(\d+(\.\d+){1,3})') { try { $tv = [version]$Matches[1] } catch {} }
    if ($tv -and $tv -ge [version]'4.6.2') { $r.Legacy = 'N' } else { $r.Legacy = 'Y' }
  }
  return $r
}

# Machine-key rotation candidates, from configuration only. Says nothing about whether a key was taken:
# that needs logs and EDR evidence. Patch state is ignored on purpose - every server was exposed until it was patched.
function Get-KeyRotation($s, [string]$clr) {
  if ($clr -eq '') { return '-' }
  if ($s.Legacy -eq '?') { return 'REVIEW(config unreadable)' }
  $nem   = ($s.Legacy -like 'Y*')                 # NemesIIS: code execution as the app pool can read any key
  $bleed = ($h2or3 -and $s.Short -eq 'Y')        # IIS2Bleed: can leak web.config, so only keys written in it
  $why = @()
  if ($s.MK -like 'Y*') {
    if ($nem) { $why += 'NemesIIS' }
    if ($bleed) { $why += 'IIS2Bleed' }
    if ($why.Count) { return 'CANDIDATE-HIGH(' + ($why -join '+') + ' shape, explicit key)' }
  } elseif ($nem) {
    return 'CANDIDATE-REVIEW(NemesIIS shape, ' + $(if ($s.MK -eq 'enc?') { 'encrypted key section' } else { 'auto-generated key' }) + ')'
  }
  return 'LOW(preconditions not met)'
}

foreach ($site in @($sah.sites.site)) {
  if (-not $site) { continue }
  foreach ($app in @($site.application)) {
    if (-not $app) { continue }
    $vd = @($app.virtualDirectory) | Where-Object { $_.path -eq '/' } | Select-Object -First 1
    if (-not $vd) { continue }
    $root = [Environment]::ExpandEnvironmentVariables($vd.physicalPath)
    $poolName = $app.applicationPool; if (-not $poolName) { $poolName = $site.applicationDefaults.applicationPool }
    if (-not $poolName) { $poolName = $siteDefaultPool }
    $clr = $pools[$poolName]; if ($null -eq $clr) { $clr = $poolDefaultClr }
    $clrTxt = if ($clr -eq '') { 'NoManaged' } else { $clr }

    $s = Scan-App $root
    if ($ahAuthz[$site.name]) { $s.Authz = 'Y' }
    if ($clr -eq 'v2.0') { $s.Legacy = 'Y(3.5)' }
    if ($clr -eq '') { $s.Legacy = '-' }

    # CVE-2026-105519 (decided by the running OS build; the KB list is only supporting evidence)
    if ($clr -eq '') { $v1 = 'no-aspnet' }
    elseif ($s.Forms -eq 'Y' -and $s.Authz -eq 'Y') {
      if ($oobMet) { $v1 = 'in-scope,patched' }
      elseif (-not $oobMapped) { $v1 = 'IN-SCOPE-REVIEW(' + $(if ($noPublicFix) { 'no public fix; check private patch' } else { 'OS build not mapped' }) + ')' }
      elseif ($ubrNum -lt 0) { $v1 = 'IN-SCOPE-REVIEW(OS revision unreadable)' }
      elseif ($oobHit.Count -or $rb.Win) { $v1 = 'in-scope,PATCHED-PENDING-REBOOT' }
      else { $v1 = 'IN-SCOPE-UNPATCHED' }
    }
    else { $v1 = 'not-in-scope' }

    # CVE-2026-142748 NemesIIS
    $stx = if ($clr -eq 'v2.0') { $st2 } else { $st4 }
    if ($clr -eq '') { $v2 = 'no-aspnet' }
    elseif ($stx -eq 'NO-PUBLIC-FIX') {
      $v2 = if ($s.Legacy -like 'Y*') { 'EXPOSED-UNLESS-PRIVATE-PATCH' } else { 'REVIEW(legacy-off; no public fix)' } }
    elseif ($stx -eq 'patched' -and $rb.W3wpOld -and $clr -eq 'v4.0') { $v2 = 'PATCHED-PENDING-REBOOT(old code still in w3wp)' }
    elseif ($stx -eq 'patched') { $v2 = 'patched' }
    elseif ($stx -eq 'UNPATCHED' -and $rb.Net) {
      $v2 = 'PATCHED-PENDING-REBOOT' + $(if ($s.Legacy -like 'Y*') { '(EXPOSED until restart)' } else { '' }) }
    elseif ($stx -eq 'UNPATCHED' -and $s.Legacy -like 'Y*') { $v2 = 'EXPOSED' }
    elseif ($stx -eq 'UNPATCHED') { $v2 = 'UNPATCHED(legacy-off)' }
    else { $v2 = 'CHECK' }

    # CVE-2026-145705 IIS2Bleed (fixed by the 12-08 Windows update; the cumulative OOB build includes it)
    $shape = ($s.Short -eq 'Y' -and $s.MK -like 'Y*')
    if (-not $h2or3) { $v3 = 'h2/h3-off' }
    elseif ($oobMet) { $v3 = 'patched(build)' + $(if ($shape) { ' [was LOOT-SHAPE]' } else { '' }) }
    elseif ($shape) { $v3 = 'LOOT-SHAPE:check-Dec-CU' }
    else { $v3 = 'leak-possible:check-Dec-CU' }
    if ($h2or3 -and -not $oobMet -and $rb.HttpSys) { $v3 = $v3 + ' [http.sys update staged: PENDING-REBOOT]' }

    $appName = $site.name + $app.path
    $row = @($hostCols) + @((Format-Field $site.name), (Format-Field $appName), $clrTxt, $s.Forms, $s.Authz, (Format-Field $s.TFW),
                            $s.Legacy, $s.MK, $s.Short, $v1, $v2, ($v3 + $(if ($s.Note) { ' [' + $s.Note + ']' } else { '' })))
    Emit $row (Get-KeyRotation $s $clr)
  }
}
Flush
