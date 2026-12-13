<#
  RebootPending-Insert.ps1  -  "patched but not yet rebooted" checks (READ-ONLY)

  Two ways to use it:
  1. Standalone (Tanium sensor or Falcon RTR runscript): run as-is. Prints one line:
       Host|LastBoot|SysWeb4Disk|RebootPending|NetFixPending|WinUpdatePending|HttpSysPending|W3wpOldCode
  2. Insert into another script: paste the Get-Reg64 and Get-PatchRebootState functions (not the standalone block)
     and call  Get-PatchRebootState -SysWebDisk <64-bit System.Web version> -SysWebDisk32 <32-bit version>
     -NetKBs <.NET KBs> -OobKBs <OOB KBs> -LastBoot <datetime>.  IIS-Dec2026-Prereqs-Full.ps1 already does this.

  Signals reported (strongest first):
    PFRO:System.Web / PFRO:http.sys   file queued in PendingFileRenameOperations for replacement at boot
    CBS:System.Web  / CBS:http.sys    file staged in WinSxS\pending.xml (servicing stack) for boot
    KBxxxxxxx:after-boot              a matched KB's install date is after the last boot
    KBxxxxxxx:same-day?               installed the same day as the last boot (date only; can't tell order)
    w3wp-old-System.Web               a running IIS worker has an older System.Web loaded than the matching copy on disk
    CBS:pending.xml / CBS:RebootPending / WU:RebootRequired / SCCM:RebootPending   generic: some reboot owed
  Registry flags are read in the 64-bit view, so a 32-bit agent on 64-bit Windows still sees them.
#>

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
  return [pscustomobject]@{ Signals = $signals; Net = $st.Net; Win = $st.Win; HttpSys = $st.HttpSys
                            W3wpOld = $st.W3wpOld; Generic = $st.Generic }
}

# ---------- standalone mode (skipped when this file is dot-sourced) ----------
if ($MyInvocation.InvocationName -ne '.') {
  $ErrorActionPreference = 'SilentlyContinue'
  $os = Get-WmiObject Win32_OperatingSystem
  $boot = $null; try { $boot = [Management.ManagementDateTimeConverter]::ToDateTime($os.LastBootUpTime) } catch {}
  $disk = @{}
  foreach ($d in @(@('x64', 'Framework64'), @('x86', 'Framework'))) {
    $p = "$env:windir\Microsoft.NET\$($d[1])\v4.0.30319\System.Web.dll"
    if (Test-Path $p) {
      $v = (Get-Item $p).VersionInfo
      $disk[$d[0]] = [version]("{0}.{1}.{2}.{3}" -f $v.FileMajorPart, $v.FileMinorPart, $v.FileBuildPart, $v.FilePrivatePart)
    }
  }
  # KB lists as reported 8-10 Dec 2026 (NemesIIS .NET updates / CVE-2026-105519 OOB updates); verify with Microsoft
  $net = 'KB5137282','KB5137284','KB5137285','KB5137287','KB5137288','KB5137289','KB5137290','KB5137295','KB5137297','KB5137299','KB5138063','KB5134786'
  $oob = 'KB5143578','KB5143579','KB5143580','KB5143581','KB5143582','KB5143583','KB5143584','KB5143587','KB5143588'
  $rb = Get-PatchRebootState -SysWebDisk $disk['x64'] -SysWebDisk32 $disk['x86'] -NetKBs $net -OobKBs $oob -LastBoot $boot
  $yn = { param($b) if ($b) { 'Y' } else { 'N' } }
  $bootTxt = if ($boot) { $boot.ToString('yyyy-MM-dd HH:mm') } else { '' }
  $diskTxt = if ($disk['x64']) { "$($disk['x64'])" } else { "$($disk['x86'])" }
  Write-Output (@($env:COMPUTERNAME, $bootTxt, $diskTxt, $rb.Signals, (& $yn $rb.Net), (& $yn ($rb.Win -or $rb.Generic)),
                  (& $yn $rb.HttpSys), (& $yn $rb.W3wpOld)) -join '|')
}
