"""
enrichment.py

Enriches flagged IPs with context using IPinfo.io:
country, region, city, and ISP/organization.

Requires IPINFO_API_TOKEN to be set in a .env file at the project root.
"""

import os
import requests
from dotenv import load_dotenv

load_dotenv()

IPINFO_TOKEN = os.getenv("IPINFO_API_TOKEN")
IPINFO_URL = "https://ipinfo.io/{ip}/json"


def enrich_ip(ip):
    """Look up a single IP. Returns a dict, or an 'error' key on failure."""
    if not IPINFO_TOKEN:
        return {"error": "IPINFO_API_TOKEN not set in .env"}

    try:
        resp = requests.get(
            IPINFO_URL.format(ip=ip),
            params={"token": IPINFO_TOKEN},
            timeout=5
        )
        resp.raise_for_status()
        data = resp.json()
        return {
            "country": data.get("country", "N/A"),
            "region": data.get("region", "N/A"),
            "city": data.get("city", "N/A"),
            "org": data.get("org", "N/A"),
        }
    except requests.exceptions.RequestException as e:
        return {"error": str(e)}


def enrich_alerts(alerts):
    """Add an 'enrichment' key to each alert, caching repeat IP lookups."""
    cache = {}
    enriched = []

    for alert in alerts:
        ip = alert["src_ip"]
        if ip not in cache:
            cache[ip] = enrich_ip(ip)
        alert = dict(alert)
        alert["enrichment"] = cache[ip]
        enriched.append(alert)

    return enriched


if __name__ == "__main__":
    import sys
    sys.path.insert(0, ".")
    from src.parser import parse_log_file
    from src.detectors import run_all_detectors

    df = parse_log_file("data/sample_auth.log")
    alerts = run_all_detectors(df)
    enriched = enrich_alerts(alerts)

    for a in enriched:
        print(a)
        print()
