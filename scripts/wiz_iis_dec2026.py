#!/usr/bin/env python3
"""
Wiz version of the IIS December 2026 check (read-only, uses the Wiz GraphQL API).

Wiz scans agentlessly, so it cannot run the host-side config checks the Tanium / Falcon
scripts do (web.config Forms auth + authorization rules, legacy path handling, 8.3 names,
HTTP.sys settings). What Wiz CAN give you, and what this script pulls:
  - vulnerability findings for the three CVEs on the servers in your list
    (CVE-2026-105519 IIS OOB, CVE-2026-142748 NemesIIS, CVE-2026-145705 IIS2Bleed)
  - which listed servers have no finding at all (patched, not affected, OR not scanned by Wiz)
Optionally it joins a Tanium/Falcon CSV (--config-csv) so one sheet shows patch state from Wiz
next to config shape from the host scan (worst verdict per host, plus the KeyRotation flag).

Setup:
  export WIZ_CLIENT_ID=...  WIZ_CLIENT_SECRET=...
  export WIZ_API_URL=https://api.<your-region>.app.wiz.io/graphql      (Settings > Tenant info)
  # optional: WIZ_AUTH_URL (default https://auth.app.wiz.io/oauth/token)
  python3 wiz_iis_dec2026.py --hosts servers.txt [--config-csv iis-dec2026-prereqs.csv] [--out wiz-iis.csv]

Service account needs the read:vulnerabilities scope (and read:resources).
The GraphQL field names below follow Wiz's documented vulnerabilityFindings query; schemas change,
so run QUERY once in Wiz's API explorer (Settings > Service accounts > API docs) if you get errors.
"""
import argparse, csv, json, os, sys, urllib.parse, urllib.request

CVES = ["CVE-2026-105519", "CVE-2026-142748", "CVE-2026-145705"]

QUERY = """
query IISDec2026($filterBy: VulnerabilityFindingFilters, $first: Int, $after: String) {
  vulnerabilityFindings(filterBy: $filterBy, first: $first, after: $after) {
    nodes {
      name
      detailedName
      version
      fixedVersion
      status
      firstDetectedAt
      lastDetectedAt
      vulnerableAsset {
        ... on VulnerableAssetBase { id name type }
        ... on VulnerableAssetVirtualMachine { operatingSystem }
      }
    }
    pageInfo { hasNextPage endCursor }
  }
}
"""

def token():
    url = os.environ.get("WIZ_AUTH_URL", "https://auth.app.wiz.io/oauth/token")
    body = urllib.parse.urlencode({
        "grant_type": "client_credentials", "audience": "wiz-api",
        "client_id": os.environ["WIZ_CLIENT_ID"], "client_secret": os.environ["WIZ_CLIENT_SECRET"],
    }).encode()
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/x-www-form-urlencoded"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.load(r)["access_token"]

def gql(tok, variables):
    req = urllib.request.Request(os.environ["WIZ_API_URL"],
                                 data=json.dumps({"query": QUERY, "variables": variables}).encode(),
                                 headers={"Content-Type": "application/json", "Authorization": f"Bearer {tok}"})
    with urllib.request.urlopen(req, timeout=120) as r:
        out = json.load(r)
    if out.get("errors"):
        sys.exit("Wiz API error (check field names in the API explorer): " + json.dumps(out["errors"])[:800])
    return out["data"]["vulnerabilityFindings"]

def short(n):
    return (n or "").strip().split(".")[0].upper()

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--hosts", required=True, help="file with one hostname per line")
    ap.add_argument("--config-csv", help="optional Tanium/Falcon CSV to join on host name")
    ap.add_argument("--out", default="wiz-iis-dec2026.csv")
    a = ap.parse_args()

    wanted = {short(l) for l in open(a.hosts, encoding="utf-8") if l.strip()}
    tok = token()
    findings, after = [], None
    while True:
        page = gql(tok, {"filterBy": {"vulnerabilityExternalId": CVES}, "first": 500, "after": after})
        for n in page["nodes"]:
            asset = n.get("vulnerableAsset") or {}
            if short(asset.get("name")) in wanted:
                findings.append({
                    "Host": short(asset.get("name")), "WizAsset": asset.get("name"), "AssetType": asset.get("type"),
                    "OS": asset.get("operatingSystem"), "CVE": n.get("name"), "Status": n.get("status"),
                    "Component": n.get("detailedName"), "Version": n.get("version"), "FixedVersion": n.get("fixedVersion"),
                    "FirstDetected": n.get("firstDetectedAt"), "LastDetected": n.get("lastDetectedAt"),
                })
        if not page["pageInfo"]["hasNextPage"]:
            break
        after = page["pageInfo"]["endCursor"]

    # Optional join with host-side config results (Tanium '|'-split CSV export or Falcon runner CSV)
    cfg = {}
    if a.config_csv:
        with open(a.config_csv, newline="", encoding="utf-8-sig") as f:
            for row in csv.DictReader(f):
                h = short(row.get("Host") or row.get("FalconHost"))
                cfg.setdefault(h, []).append(row)

    # Worst verdict per host across its IIS apps, in priority order (prefix match on the verdict text)
    WORST = {
        "Cfg_V105519":    ("V105519",    ["IN-SCOPE-UNPATCHED", "IN-SCOPE-REVIEW", "in-scope,PATCHED-PENDING-REBOOT"]),
        "Cfg_VNemesIIS":  ("VNemesIIS",  ["EXPOSED", "PATCHED-PENDING-REBOOT(EXPOSED", "UNPATCHED", "PATCHED-PENDING-REBOOT",
                                          "REVIEW", "CHECK"]),
        "Cfg_VIIS2Bleed": ("VIIS2Bleed", ["LOOT-SHAPE", "leak-possible"]),
        "Cfg_KeyRotation": ("KeyRotation", ["CANDIDATE-HIGH", "CANDIDATE-REVIEW", "REVIEW"]),
    }

    def cfg_summary(h):
        rows = cfg.get(h, [])
        out = {}
        for key, (col, order) in WORST.items():
            val = rows[0].get(col, "") if rows else ""
            for prefix in order:
                hit = next((r.get(col, "") for r in rows if (r.get(col) or "").startswith(prefix)), None)
                if hit is not None:
                    val = hit
                    break
            out[key] = val
        return out

    seen = {f["Host"] for f in findings}
    out_rows = [dict(f, **cfg_summary(f["Host"])) for f in findings]
    for h in sorted(wanted - seen):
        out_rows.append(dict({"Host": h, "CVE": "(no finding)",
                              "Status": "patched, not affected, or NOT SCANNED by Wiz - confirm the asset exists in Wiz"},
                             **cfg_summary(h)))

    cols = ["Host", "WizAsset", "AssetType", "OS", "CVE", "Status", "Component", "Version", "FixedVersion",
            "FirstDetected", "LastDetected", "Cfg_V105519", "Cfg_VNemesIIS", "Cfg_VIIS2Bleed", "Cfg_KeyRotation"]
    with open(a.out, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=cols, extrasaction="ignore")
        w.writeheader(); w.writerows(out_rows)

    open_by_cve = {}
    for f in findings:
        if (f.get("Status") or "").upper() in ("OPEN", "IN_PROGRESS"):
            open_by_cve.setdefault(f["CVE"], set()).add(f["Host"])
    print(f"Wrote {len(out_rows)} rows to {a.out}")
    for c in CVES:
        print(f"  {c}: {len(open_by_cve.get(c, ()))} listed hosts with open findings")
    print(f"  listed hosts with no finding at all: {len(wanted - seen)} of {len(wanted)}")

if __name__ == "__main__":
    main()
