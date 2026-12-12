"""This file asks AbuseIPDB about an IP address.

AbuseIPDB is a free website. It tells us: is this IP known for bad
work? What is its abuse score (0 to 100)? Which country and which
internet company (ISP) is it from?

This part is extra help only. If there is no API key, or the IP is a
private IP, or AbuseIPDB is slow or gives an error, nothing breaks.
We just save the incident without this extra information, and we
write a small note why the information is empty.
"""

import ipaddress
import logging
from datetime import datetime, timezone

import requests

from . import store
from .config import env, env_int

log = logging.getLogger("soc.enrichment")

ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"


def _is_public_ip(ip):
    """True only for a real internet IP. Private IPs return False."""
    try:
        address = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return False
    # Private IPs (like 192.168.x.x) are only inside a home or office
    # network. AbuseIPDB knows nothing about them, so we skip them.
    return not (
        address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_reserved
        or address.is_unspecified
    )


def _cache_is_fresh(cached):
    """Is our saved answer still new? Default: good for 24 hours."""
    ttl_hours = env_int("ABUSEIPDB_CACHE_TTL_HOURS", 24)
    try:
        checked_at = datetime.fromisoformat(cached["checked_at"])
    except (KeyError, TypeError, ValueError):
        return False
    age = datetime.now(timezone.utc) - checked_at
    return age.total_seconds() < ttl_hours * 3600


def enrich_ip(ip):
    """Get information about one IP. Return (information, note).

    Information looks like this:
    {"abuse_score": 87, "country": "NL", "isp": "..."}

    We save every answer in the database for 24 hours. So if the same
    scanner comes 500 times, we ask AbuseIPDB only one time. The free
    account gives limited questions per day, so this saves our limit.
    """
    ip = str(ip or "").strip()
    if not ip:
        return None, "no source IP in log event"
    if not _is_public_ip(ip):
        return None, "private/reserved IP, AbuseIPDB lookup skipped"

    cached = store.get_cached_ip(ip)
    if cached and _cache_is_fresh(cached):
        return {
            "abuse_score": cached["abuse_score"],
            "country": cached["country"],
            "isp": cached["isp"],
        }, None

    api_key = env("ABUSEIPDB_API_KEY")
    if not api_key:
        return None, "ABUSEIPDB_API_KEY not configured, enrichment skipped"

    try:
        response = requests.get(
            ABUSEIPDB_URL,
            params={"ipAddress": ip, "maxAgeInDays": 90},
            headers={"Key": api_key, "Accept": "application/json"},
            timeout=5,
        )
        response.raise_for_status()
        data = response.json().get("data", {})
    except Exception as exc:  # network error, bad JSON, HTTP error, ...
        log.warning("AbuseIPDB lookup failed for %s: %s", ip, exc)
        return None, f"AbuseIPDB lookup failed: {exc}"

    intel = {
        "abuse_score": data.get("abuseConfidenceScore"),
        # The API returns a country code; some plans also give a name.
        "country": data.get("countryName") or data.get("countryCode"),
        "isp": data.get("isp"),
    }
    try:
        store.cache_ip(ip, intel["abuse_score"], intel["country"], intel["isp"])
    except Exception as exc:  # saving in cache is extra, not must
        log.warning("Could not cache AbuseIPDB result for %s: %s", ip, exc)
    return intel, None
