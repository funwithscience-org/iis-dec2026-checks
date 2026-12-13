# Column reference

The Tanium sensor and the Falcon RTR script output **24 columns**. The Full and Server 2008 scripts output **25**, adding `RebootPending`. Every script writes one row per IIS application. `Host` to `HTTP3` describe the server and repeat on every row; `Site` onwards describe the application. The Falcon runner's CSV adds `FalconHost` at the front.

| Column | Meaning | Values / how to read |
|---|---|---|
| `Host` | Server name as the machine reports it. | |
| `OSBuild` | Windows version, build and revision (UBR). | e.g. `10.0.17763.9625` = Server 2019 at revision 9625. |
| `LastBoot` | Last restart, server local time. | All three fixes need a restart. |
| `NetRelease` | .NET Framework 4.x `Release` registry value. | 528040+ = 4.8, 533320+ = 4.8.1, `none` = no 4.x. |
| `SysWeb4` | System.Web.dll for .NET 4.x, 64-bit and 32-bit copies, each with a status. | `patched`, `UNPATCHED`, `CHECK` (version not mapped to a known fix), `NO-PUBLIC-FIX` (Server 2012 and older). The worse copy decides the verdict. |
| `SysWeb2` | Same for .NET 3.5 (the 2.0 runtime). | Fixed level depends on the OS: .8990 on 2016, .9077 on 2019, .9192 on later versions. |
| `NetKB` | NemesIIS .NET update KBs found by Get-HotFix. | Supporting evidence only: Get-HotFix often misses .NET updates. |
| `OOBKB` | CVE-2026-105519 out-of-band update KBs found. | Supporting evidence only: a later cumulative update replaces the KB. |
| `HTTP2` | HTTP/2 over TLS in HTTP.sys. | `on(default)`, `on`, `off`, `off(pre-2016)`. |
| `HTTP3` | HTTP/3 in HTTP.sys. | `on`, `off`, `default`, `off(pre-2022)`. |
| `Site` | IIS site name. | |
| `App` | Site plus application path. | e.g. `Default Web Site/admin`. |
| `PoolCLR` | .NET runtime of the application pool. | `v4.0`, `v2.0`, `NoManaged` (no ASP.NET: not affected by NemesIIS or CVE-2026-105519). |
| `FormsAuth` | Any web.config in the app uses Forms authentication. | `Y` / `N` |
| `AuthzRules` | A restrictive authorization rule exists: a `<deny>`, or an IIS URL Authorization rule that denies or allows only named users or roles. Checks the app's web.config files, including subfolders, and applicationHost.config. | `Y` / `N`. An allow-all rule does not count. |
| `TargetFW` | `targetFramework` in the app's root web.config. | e.g. `4.8`; `none` = not set. |
| `LegacyPath` | .NET legacy path handling. NemesIIS needs it on. | `Y` = targetFramework missing or below 4.6.2; `N`; `Y(override)` / `N(override)` = set explicitly; `Y(3.5)` = 2.0-runtime app; `-` = no ASP.NET. |
| `MachineKey` | How the app's ASP.NET machine key is set in the root web.config. The value is never read out. | `Y(explicit)`; `N(auto)` = auto-generated; `enc?` = section encrypted; `N` = not set. |
| `WebCfg83` | The root web.config has an 8.3 short name (e.g. `WEB~1.CON`). | `Y` / `N` / `?` (could not check). IIS2Bleed's web.config leak route needs `Y`. |
| `V105519` | Verdict for CVE-2026-105519. | See below. |
| `VNemesIIS` | Verdict for CVE-2026-142748. | See below. |
| `VIIS2Bleed` | Verdict for CVE-2026-145705. A bracketed suffix is a scan note: `[partial]` time budget hit, `[parse-err]` a web.config could not be read, `[path-missing]`. | See below. |
| `RebootPending` | Full and 2008 scripts only. Signals that a fix is installed but not active yet. | `PFRO:` / `CBS:` file staged for boot, `KBxxxxxxx:after-boot`, `w3wp-old-System.Web`, generic flags (`CBS:RebootPending`, `WU:RebootRequired`, `SCCM:RebootPending`), or `none`. |
| `OOBBuild` | Running OS revision against the out-of-band minimum. This decides CVE-2026-105519 and IIS2Bleed. | `met(17763.9625>=9625)`, `below(...)`, `hotpatch-KB(...)`, `unmapped` (no known minimum for this OS), `unknown(UBR unreadable)`. |
| `KeyRotation` | Whether the app's configuration would have let an attacker take its machine key while the server was unpatched. **Not evidence that a key was taken.** | `CANDIDATE-HIGH(...)` = key written in web.config on an app with the NemesIIS or IIS2Bleed shape; `CANDIDATE-REVIEW(...)` = auto-generated or encrypted key on an app with the NemesIIS shape; `LOW(...)`; `REVIEW(config unreadable)`; `-` = no ASP.NET. |

## Verdicts

| Verdict | Meaning | Action |
|---|---|---|
| **V105519** `IN-SCOPE-UNPATCHED` | Forms auth + restrictive rules, and the OS is below the out-of-band build. | Install the out-of-band update and restart. Check IIS logs for anonymous 200s on protected paths. |
| `in-scope,PATCHED-PENDING-REBOOT` | The update is installed but the build hasn't moved: no restart yet. | Restart. |
| `in-scope,patched` | The app has the vulnerable shape; the OS is at or above the fixed build. | None for this CVE. |
| `IN-SCOPE-REVIEW(...)` | No known fixed build for this OS (2012 and older, or unmapped). | Check for a private fix; isolate or filter at the edge. |
| `not-in-scope` / `no-aspnet` | No Forms auth with rules, or not ASP.NET. | None for this CVE. |
| **VNemesIIS** `EXPOSED` | Unpatched System.Web + legacy path handling on. | Highest priority: install the .NET update, restart, check for compromise, review KeyRotation. |
| `PATCHED-PENDING-REBOOT(EXPOSED until restart)` | The update is staged but not active, and legacy paths are on. | Restart now. |
| `PATCHED-PENDING-REBOOT(old code still in w3wp)` | Fixed on disk, but a running worker still has the old System.Web loaded. | Recycle the app pool or restart. |
| `EXPOSED-UNLESS-PRIVATE-PATCH` | Server 2012 or older with legacy paths on; Microsoft lists no public fix. | Confirm any private patch (see below); otherwise isolate, filter, migrate. |
| `UNPATCHED(legacy-off)` / `REVIEW(legacy-off; ...)` | Unpatched, but the known technique needs legacy path handling. | Patch on emergency cadence. |
| `patched` / `CHECK` | Fixed, or version not mapped to a known fix level. | `CHECK`: confirm against Microsoft's build list for that OS. |
| **VIIS2Bleed** `patched(build)` | The OS is at or above the out-of-band build, which includes the December fix. | None. `[was LOOT-SHAPE]` means the app had the leak shape: see KeyRotation. |
| `LOOT-SHAPE:check-Dec-CU` | HTTP/2 or 3 on, 8.3 web.config name, explicit machine key, and the OS is below the out-of-band build. | Confirm the 8 December Windows update is installed; review KeyRotation. |
| `leak-possible:check-Dec-CU` | HTTP/2 or 3 on, OS below the out-of-band build. | Confirm the 8 December Windows update. |
| `h2/h3-off` | Neither protocol is on in HTTP.sys. | Not reachable through this route. |
| All three: `NoIIS` | IIS not installed. | None. |

## Servers with a private fix

Microsoft lists no public fix for Server 2012, 2012 R2 or 2008 R2. If you have a privately supplied package, read the values from one server that has finished all its restarts and add them to the `$PrivateFix` table at the top of each script:

```powershell
$PrivateFix = @{
  9600 = @{ OobRev = 12345; SysWeb4 = '4.8.4813.0'; SysWeb2 = '2.0.50727.9999' }   # example values
}
```

`OobRev` is the `UBR` value under `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`. `SysWeb4` and `SysWeb2` are the file versions of `System.Web.dll` under `Microsoft.NET\Framework64\v4.0.30319` and `\v2.0.50727`. Build numbers: 9200 = 2012, 9600 = 2012 R2, 7601 = 2008 R2. Leave out any value you don't know.

A third-party micropatch (for example 0patch) changes code in memory, not System.Web.dll on disk, so the scripts can't see it. Confirm those servers in the vendor's console.

## Falcon watch mode

`Run-IISPrereqs-Falcon.ps1 -Watch` reduces each server to one state per run. Each app's three verdicts map to a state, and the server takes the worst state across all its apps:

| State (worst first) | Comes from |
|---|---|
| `NO-RESPONSE` | No RTR output this run (offline, timed out, or unreadable output). The last known state is kept and shown. |
| `EXPOSED` | `VNemesIIS` starting `EXPOSED`, including `EXPOSED-UNLESS-PRIVATE-PATCH`. |
| `NEEDS-PATCH` | `V105519 = IN-SCOPE-UNPATCHED`, `VNemesIIS` starting `UNPATCHED`, or `VIIS2Bleed` starting `LOOT-SHAPE` or `leak-possible`. |
| `PENDING-REBOOT` | Any verdict containing `PENDING-REBOOT`. |
| `REVIEW` | `IN-SCOPE-REVIEW`, `REVIEW(...)`, `CHECK`, or an unreadable applicationHost.config. |
| `DONE` | Everything else: patched, not in scope, no ASP.NET, or no IIS. |

`NEEDS-PATCH` outranks `PENDING-REBOOT`: a server with one fix waiting for a restart and another still missing shows as `NEEDS-PATCH`. `-StopWhenClean` stops once no server is `EXPOSED`, `NEEDS-PATCH`, `PENDING-REBOOT` or `NO-RESPONSE`; `REVIEW` counts as clean because it needs a person, not a patch.

Each run prints the servers whose state, `OOBBuild` or `LastBoot` changed, and writes three files:

| File | Contents |
|---|---|
| `iis-dec2026-prereqs-<time>.csv` | The full per-app detail for that run (the same columns as a single run). |
| `iis-dec2026-watch-state.json` (`-StateFile`) | The last state per server: `State`, `OOBBuild`, `LastBoot`, `Reboot` (RebootPending signals), `Seen`, and `LastKnown` for servers that didn't answer. Rerunning with the same file resumes the comparison. |
| `<StateFile>.log.csv` | One burn-down line per run: `Time`, `Run`, `Servers`, then a count for each state. |

## Wiz columns

Wiz scans agentlessly, so it can't read server configuration. Its output covers patch state from Wiz findings, optionally joined with a Tanium or Falcon CSV:

| Column | Meaning |
|---|---|
| `Host` | Short host name (upper case) from your list. |
| `WizAsset` / `AssetType` / `OS` | The matching asset in Wiz. |
| `CVE` | Which of the three CVEs the finding is for; `(no finding)` = Wiz has nothing for this host (patched, not affected, or not scanned: confirm the asset exists in Wiz). |
| `Status` | Wiz finding status: `OPEN`, `IN_PROGRESS`, `RESOLVED`, `REJECTED`. |
| `Component` / `Version` / `FixedVersion` | Affected product, installed and fixed versions as Wiz reports them. |
| `FirstDetected` / `LastDetected` | When Wiz first and last saw the finding. |
| `Cfg_V105519` / `Cfg_VNemesIIS` / `Cfg_VIIS2Bleed` / `Cfg_KeyRotation` | The worst value for that host across its apps, from the joined CSV (`--config-csv`). Blank if none joined. |
