"""Resolve network metadata from a locally configured, trusted CIDR inventory."""
import ipaddress
import json
import os
from functools import lru_cache
from pathlib import Path

@lru_cache(maxsize=4)
def inventory(raw):
    entries = json.loads(raw)
    return sorted(
        [(ipaddress.ip_network(cidr), metadata["country"], str(metadata["asn"]))
         for cidr, metadata in entries.items()],
        key=lambda entry: entry[0].prefixlen, reverse=True,
    )

@lru_cache(maxsize=2)
def database(kind):
    import maxminddb

    path = Path(__file__).resolve().parents[2] / "instance" / "geoip" / f"{kind}.mmdb"
    return maxminddb.open_database(str(path))

def lookup(kind, address):
    try:
        return database(kind).get(str(address)) or {}
    except (OSError, ValueError, ImportError):
        return {}

def metadata(address):
    try:
        address = ipaddress.ip_address(address)
        entries = inventory(os.getenv("SESSIONLOCK_NETWORK_INVENTORY", "{}"))
        override = next(((country, asn) for prefix, country, asn in entries if address in prefix), None)
        if override:
            return override
        if not address.is_global:
            return None, None
        country = lookup("country", address).get("country", {}).get("iso_code")
        asn = lookup("asn", address).get("autonomous_system_number")
        return country, f"AS{asn}" if asn is not None else None
    except (ValueError, TypeError, KeyError, AttributeError):
        return None, None

def compare(before, after):
    previous_country, previous_asn = metadata(before)
    country, asn = metadata(after)
    return {
        "country_changed": bool(previous_country and country and previous_country != country),
        "asn_changed": bool(previous_asn and asn and previous_asn != asn),
        "baseline_country": previous_country, "observed_country": country,
        "baseline_asn": previous_asn, "observed_asn": asn,
    }
