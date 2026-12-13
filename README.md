# IIS December 2026 checks

Read-only PowerShell scripts that check Windows servers for three IIS issues from December 2026, and report per application whether each one applies:

| CVE | Name | Fixed by | Needs |
|---|---|---|---|
| CVE-2026-142748 | NemesIIS: unauthenticated code execution in classic ASP.NET | .NET Framework update, 8 Dec | Unpatched System.Web + legacy path handling |
| CVE-2026-105519 | IIS path-equivalence access bypass | Windows out-of-band update, 10 Dec | Forms auth + config-based authorization rules |
| CVE-2026-145705 | IIS2Bleed: HTTP.sys range over-read | Windows update, 8 Dec | HTTP/2 or HTTP/3 on (leaks web.config via its 8.3 name) |

Patch dashboards tell you whether the update is installed. These scripts also tell you which apps actually have the configuration each bug needs, whether a fix is waiting for a restart, and which apps' machine keys are rotation candidates.

**The scripts change nothing. They never output key values, connection strings or file contents.**

## Which script

| Script | Use it for | Output |
|---|---|---|
| `scripts/IIS-Dec2026-Prereqs.ps1` | Tanium sensor | Pipe-delimited rows, 24 columns |
| `scripts/IIS-Dec2026-Prereqs-RTR.ps1` | CrowdStrike Falcon RTR custom script | JSON, 24 fields per app |
| `scripts/Run-IISPrereqs-Falcon.ps1` | Runs the RTR script across a server list with PSFalcon and writes one CSV; `-Watch` reruns on a timer and reports what changed | CSV, plus a burn-down log in watch mode |
| `scripts/IIS-Dec2026-Prereqs-Full.ps1` | Either tool, adding the "patched but not restarted" check | rows (default) or `-Format json`, 25 columns |
| `scripts/IIS-Dec2026-Prereqs-2008.ps1` | Server 2008 / 2008 R2 (PowerShell 2.0) | Same 25 columns as Full |
| `scripts/RebootPending-Insert.ps1` | Just the restart-pending check, standalone or to paste into other scripts | one row per host |
| `scripts/wiz_iis_dec2026.py` | Wiz: pulls findings for the three CVEs and joins a Tanium/Falcon CSV | CSV |

Every column and verdict is explained in [docs/COLUMNS.md](docs/COLUMNS.md).

## Quick start

**Tanium:** create a sensor from `IIS-Dec2026-Prereqs.ps1` (or the Full script), with `|` as the delimiter and the columns in the order in [docs/COLUMNS.md](docs/COLUMNS.md). Scope the 2008 script to a group of 2008-era servers.

**Falcon:**

```powershell
Install-Module PSFalcon
.\Run-IISPrereqs-Falcon.ps1 -HostListFile .\servers.txt -Upload          # 24-column version
.\Run-IISPrereqs-Falcon.ps1 -HostListFile .\servers.txt -Full -Upload    # adds RebootPending
```

To follow a remediation, add `-Watch`. The runner reruns every `-IntervalMinutes` (default 30), prints only the servers whose state changed, and keeps a one-line burn-down per run:

```powershell
.\Run-IISPrereqs-Falcon.ps1 -HostListFile .\servers.txt -Full -Watch -IntervalMinutes 30 -StopWhenClean
```

```
[2026-12-13 10:30] run 3, 120 servers: NO-RESPONSE 2 | NEEDS-PATCH 4 | PENDING-REBOOT 9 | REVIEW 6 | DONE 99
  SRV-A : PENDING-REBOOT -> DONE; OOBBuild below(17763.9600<9625) -> met(17763.9625>=9625); restarted 2026-12-13 03:10
  SRV-B : NO-RESPONSE -> PENDING-REBOOT
```

Each server gets one state, worst first: `EXPOSED`, `NEEDS-PATCH`, `PENDING-REBOOT`, `REVIEW`, `DONE`, plus `NO-RESPONSE` for servers that were offline that run (the last known state is kept). The state is saved to `iis-dec2026-watch-state.json`, so stopping with Ctrl+C and rerunning picks up where it left off. The burn-down history goes to `iis-dec2026-watch-state.json.log.csv`, and each run also writes the full CSV. Use `-Full` with `-Watch`, so servers waiting for a restart are recognised.

**By hand on one server:** `powershell -ExecutionPolicy Bypass -File .\IIS-Dec2026-Prereqs-Full.ps1`

**Wiz:** see the header of `wiz_iis_dec2026.py`. Credentials come from environment variables only.

## How patch state is decided

- **CVE-2026-105519 and IIS2Bleed** are judged by the running OS build. The revision (UBR) is compared with the out-of-band update's minimum: 14393.9784, 17763.9625, 20348.6019, 26100.34034. The out-of-band update is cumulative, so it includes the 8 December fix. The installed-updates list is only supporting evidence, because the next cumulative update replaces the KB.
- **NemesIIS** is judged by the System.Web.dll file version, checking both the 64-bit and 32-bit copies; the worse one wins.
- **Server 2012, 2012 R2 and 2008 R2** have no public fix, so their apps read `EXPOSED-UNLESS-PRIVATE-PATCH` or `IN-SCOPE-REVIEW`. If you have a private fix package, fill in the `$PrivateFix` table at the top of the script ([details](docs/COLUMNS.md#servers-with-a-private-fix)).
- **Registry reads use the 64-bit view**, so a 32-bit agent on 64-bit Windows still sees the real keys.

## About KeyRotation

`KeyRotation` flags apps whose configuration would have let an attacker take the ASP.NET machine key while the server was unpatched. It looks only at configuration and ignores current patch state on purpose: a server patched yesterday was still exposed until then. **It is not evidence that a key was taken.** For that, look at IIS logs and your EDR.

The level depends on where the key lives, because the two bugs can reach different places:

- **NemesIIS** gives code execution as the app pool, so an attacker can read any key the app can use, wherever it is stored.
- **IIS2Bleed** leaks file contents from memory, so it can only expose a key written in web.config. Its route also needs HTTP/2 or HTTP/3 on and an 8.3 short name for web.config.

| Value | When | Why |
|---|---|---|
| `CANDIDATE-HIGH(<bug> shape, explicit key)` | The key is written in web.config (`MachineKey = Y(explicit)`), and the app had the NemesIIS shape (legacy path handling on), the IIS2Bleed shape (HTTP/2 or 3 on + `WebCfg83 = Y`), or both. | Both bugs can reach a key in web.config. Explicit keys are usually shared across a web farm, rarely changed, and often copied into deployment pipelines, so a stolen one stays useful for a long time. |
| `CANDIDATE-REVIEW(NemesIIS shape, auto-generated key)` or `(..., encrypted key section)` | The key is auto-generated by Windows, or the machineKey section is encrypted, and the app had the NemesIIS shape. | IIS2Bleed can't recover these, since the file holds no usable key, but code execution can. An attacker who had code execution has much more than the key, so look for evidence of compromise first and decide rotation as part of that response. |
| `LOW(preconditions not met)` | Legacy path handling off, and no IIS2Bleed leak route to an explicit key. | Neither bug had a known route to the key. |
| `REVIEW(config unreadable)` | The app's web.config couldn't be read. | No basis to judge. |
| `-` | No ASP.NET (No Managed Code pool). | No machine key in play. |

Before rotating, check whether the app encrypts stored data with the key (for example persisted `MachineKey.Protect` output or encrypted membership passwords), because rotating breaks it. Plan the change across every web-farm node at once. Rotation also signs every user out.

## Testing and limits

`tests/run-tests.ps1` parses every script, checks the 2008 script for PowerShell 3.0+ features, runs the scripts against a mock IIS server in a range of scenarios, and runs the Falcon runner's watch mode against stand-ins for the PSFalcon cmdlets. Run it with PowerShell 7 on Linux or macOS. On Windows the scripts would read the real registry instead of the mocks.

The mock can't exercise real file versions, the real registry, the 8.3 name lookup or the SCCM query. **Run the Full script by hand on one server you know is patched and one you know isn't before running it fleet-wide.**

Fixed-build thresholds and KB numbers come from public reporting of 8 to 12 December 2026, including Microsoft's advisories as summarised by [nemesiis.org](https://nemesiis.org/), [Tenable](https://www.tenable.com/blog/cve-2026-142748-nemesiis-faq-remote-code-execution-in-microsoft-iis-asp-net-framework) and [CentralCSP](https://centralcsp.com/en/blog/iis-cve-2026-105519). Confirm against Microsoft's own advisories before relying on a patched or UNPATCHED call.

## Licence

MIT; see [LICENSE](LICENSE). Provided as is, with no warranty. Not affiliated with Microsoft, Tanium, CrowdStrike or Wiz.
