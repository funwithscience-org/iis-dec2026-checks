# Mock Windows host for testing the scripts on PowerShell 7 under Linux or macOS (not Windows:
# there the scripts would read the real registry and .NET files instead of the mocks).
# Usage: pwsh -File harness.ps1 -Script ../scripts/IIS-Dec2026-Prereqs-Full.ps1 [-Format json] [-Build 17763] [-UBR 9625]
#        [-ProductType 3] [-KBs KB5143582,...] [-NoIIS]
param($Script, $Format, $Build = '20348', $UBR = '6019', $ProductType = 3, [string[]]$KBs = @('KB5143584'), [switch]$NoIIS)
$env:windir = Join-Path $PSScriptRoot 'mock/fakewin'
$env:FAKEROOT = Join-Path $PSScriptRoot 'mock/root'
$env:COMPUTERNAME = 'TESTSRV01'
$global:MockBuild = $Build; $global:MockUBR = $UBR; $global:MockPT = $ProductType; $global:MockKBs = $KBs; $global:MockNoIIS = [bool]$NoIIS
function global:Get-WmiObject { [pscustomobject]@{ Version = "10.0.$global:MockBuild"; BuildNumber = $global:MockBuild; ProductType = $global:MockPT; LastBootUpTime = '20261201000000.000000+000' } }
function global:Get-HotFix { foreach ($k in $global:MockKBs) { if ($k -ne 'none') { [pscustomobject]@{ HotFixID = $k; InstalledOn = (Get-Date '2026-12-10') } } } }
function global:Get-Service { param($Name) if (-not $global:MockNoIIS) { [pscustomobject]@{ Name = $Name } } }
function global:Invoke-WmiMethod { throw 'no SCCM client' }
function global:Get-ItemProperty {
  param($Path)
  switch -Wildcard ($Path) {
    '*NET Framework Setup*'      { [pscustomobject]@{ Release = 528040 } }
    '*Windows NT\CurrentVersion' { if ($global:MockUBR -ne '') { [pscustomobject]@{ UBR = [int]$global:MockUBR } } }
    '*HTTP\Parameters'           { [pscustomobject]@{ EnableHttp3 = 1 } }
    '*Session Manager'           { [pscustomobject]@{ PendingFileRenameOperations = @('\??\C:\Windows\tmp1.tmp', '!\??\C:\Windows\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll') } }
  }
}
if ($Format) { & $Script -Format $Format } else { & $Script }
