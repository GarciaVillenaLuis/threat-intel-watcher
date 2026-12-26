#!/usr/bin/env python3
"""FIRST EPSS lookup and transparent prioritisation.

Queries the public FIRST EPSS API (https://api.first.org/data/v1/epss) for a
list of CVE IDs and ranks them by exploit probability. Standard library only.
"""
import argparse, json, sys, urllib.parse, urllib.request

API = "https://api.first.org/data/v1/epss"

def priority_band(epss: float, percentile: float) -> str:
    """Transparent band from the two public EPSS signals only."""
    if epss >= 0.5 or percentile >= 0.99:
        return "critical"
    if epss >= 0.1 or percentile >= 0.95:
        return "high"
    if epss >= 0.01 or percentile >= 0.80:
        return "medium"
    return "low"

def rank(rows):
    """rows: iterable of dicts with cve/epss/percentile. Returns sorted list."""
    out = []
    for row in rows:
        epss = float(row["epss"]); pct = float(row["percentile"])
        out.append({"cve": row["cve"], "epss": epss, "percentile": pct,
                    "priority": priority_band(epss, pct)})
    return sorted(out, key=lambda r: r["epss"], reverse=True)

def fetch(cves, timeout=10):
    query = urllib.parse.urlencode({"cve": ",".join(cves)})
    req = urllib.request.Request(f"{API}?{query}",
                                 headers={"User-Agent": "threat-intel-watcher/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        payload = json.loads(resp.read().decode("utf-8"))
    return payload.get("data", [])

def main(argv=None):
    p = argparse.ArgumentParser(description="Rank CVEs by FIRST EPSS exploit probability")
    p.add_argument("cves", nargs="+", help="CVE IDs, e.g. CVE-2024-3400")
    p.add_argument("--format", choices=["table", "json"], default="table")
    args = p.parse_args(argv)
    try:
        rows = rank(fetch(args.cves))
    except Exception as exc:  # network/API errors are reported, not hidden
        print(f"Error querying EPSS API: {exc}", file=sys.stderr)
        return 1
    if args.format == "json":
        print(json.dumps(rows, indent=2))
    else:
        for r in rows:
            print(f"{r['cve']:<18} EPSS {r['epss']:.4f}  percentile {r['percentile']:.4f}  {r['priority']}")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
