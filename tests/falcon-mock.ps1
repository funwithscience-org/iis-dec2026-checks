# Stand-ins for the PSFalcon cmdlets the runner uses, with three servers whose state changes over three runs.
$global:Call = 0
function global:Request-FalconToken { }
function global:Test-FalconToken { [pscustomobject]@{ Token = $true } }
function global:Get-FalconHost { param($Filter, [switch]$Detailed)
  'SRV-A','SRV-B','SRV-C' | ForEach-Object { [pscustomobject]@{ device_id = "id-$_"; hostname = $_; platform_name = 'Windows'; last_seen = '' } } }
function global:Invoke-FalconRtr { param($Command, $Argument, $HostId, $Timeout)
  $global:Call++
  function J($o) { ConvertTo-Json -InputObject @($o) -Compress }
  $A = switch ($global:Call) {
    1 { @{ V105519='IN-SCOPE-UNPATCHED'; VNemesIIS='patched'; VIIS2Bleed='leak-possible:check-Dec-CU'; OOBBuild='below(17763.9600<9625)'; LastBoot='2026-12-01 02:00'; RebootPending='none' } }
    2 { @{ V105519='in-scope,PATCHED-PENDING-REBOOT'; VNemesIIS='patched'; VIIS2Bleed='leak-possible:check-Dec-CU [http.sys update staged: PENDING-REBOOT]'; OOBBuild='below(17763.9600<9625)'; LastBoot='2026-12-01 02:00'; RebootPending='KB5143582:after-boot' } }
    default { @{ V105519='in-scope,patched'; VNemesIIS='patched'; VIIS2Bleed='patched(build)'; OOBBuild='met(17763.9625>=9625)'; LastBoot='2026-12-13 03:10'; RebootPending='none' } } }
  $B = switch ($global:Call) {
    1 { @{ V105519='not-in-scope'; VNemesIIS='EXPOSED'; VIIS2Bleed='h2/h3-off'; OOBBuild='met(20348.6019>=6019)'; LastBoot='2026-12-11 01:00'; RebootPending='none' } }
    2 { $null }
    default { @{ V105519='not-in-scope'; VNemesIIS='PATCHED-PENDING-REBOOT(EXPOSED until restart)'; VIIS2Bleed='h2/h3-off'; OOBBuild='met(20348.6019>=6019)'; LastBoot='2026-12-11 01:00'; RebootPending='PFRO:System.Web' } } }
  $C = @{ V105519='not-in-scope'; VNemesIIS='patched'; VIIS2Bleed='patched(build)'; OOBBuild='met(20348.6019>=6019)'; LastBoot='2026-12-10 01:00'; RebootPending='none' }
  [pscustomobject]@{ aid='id-SRV-A'; stdout=(J ([pscustomobject]$A)) }
  if ($B) { [pscustomobject]@{ aid='id-SRV-B'; stdout=(J ([pscustomobject]$B)) } }
  # two apps on SRV-C, one fine one CHECK
  [pscustomobject]@{ aid='id-SRV-C'; stdout=(ConvertTo-Json -Compress -InputObject @([pscustomobject]$C, [pscustomobject]@{ V105519='not-in-scope'; VNemesIIS='CHECK'; VIIS2Bleed='patched(build)'; OOBBuild='met(20348.6019>=6019)'; LastBoot='2026-12-10 01:00'; RebootPending='none' })) }
}
