"""Reconcile the public CSV, STIX and MISP export set offline.

Checks are specific to this release, not general STIX/MISP schema validators.
"""
from pathlib import Path
from collections import Counter
from datetime import datetime
import csv
import hashlib
import json
import re
import uuid

ROOT = Path(__file__).resolve().parent
EXPECTED = {"hostname": 18, "sha256": 10}
FILES = {"README.md", "indicators.csv", "stix-2.1.json", "misp-event.json", "validate.py"}

def require(ok, message):
    if not ok:
        raise ValueError(message)

def no_duplicate_keys(pairs):
    obj = {}
    for key, value in pairs:
        require(key not in obj, f"Duplicate JSON key: {key}")
        obj[key] = value
    return obj

def load(name):
    return json.loads((ROOT / name).read_text(), object_pairs_hook=no_duplicate_keys)

def v4(value):
    parsed = uuid.UUID(value)
    require(parsed.version == 4 and str(parsed) == value, "Invalid UUIDv4")

def utc(value):
    require(value.endswith("Z"), "Expected UTC timestamp")
    return datetime.fromisoformat(value.replace("Z", "+00:00"))

def pattern(row):
    if row["type"] == "hostname":
        return "[domain-name:value = '%s']" % row["value"]
    return "[file:hashes.'SHA-256' = '%s']" % row["value"]

def main():
    with (ROOT / "indicators.csv").open(newline="") as f:
        rows = list(csv.DictReader(f))
    require(Counter(r["type"] for r in rows) == EXPECTED, "Unexpected type counts")
    require(len({(r["type"], r["value"]) for r in rows}) == len(rows), "Duplicate indicator")
    by_id = {r["uuid"]: r for r in rows}
    require(len(by_id) == len(rows), "Duplicate CSV UUID")
    for r in rows:
        v4(r["uuid"])
        require(r["handling"] == "historical hunt only", "Incorrect handling")
        require(r["current_status"] == "not newly verified", "Incorrect status")
        require(r["source"].startswith("https://github.com/mtb0x0/Cross-Platform-Tech-Support-Scareware-Kit-Technical-Writeup/blob/"), "Unexpected provenance")
        require(all(not v.startswith(("=", "+", "-", "@", "\t", "\r", "\n")) for v in r.values()), "Potential spreadsheet formula")
        value = r["value"]
        if r["type"] == "hostname":
            require(len(value) <= 253 and len(value.split(".")) >= 3 and all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", x) for x in value.split(".")), "Invalid hostname")
            require(r["display_value"] == value.replace(".", "[.]"), "Defang mismatch")
        else:
            require(re.fullmatch(r"[0-9a-f]{64}", value), "Invalid SHA-256")
            require(r["display_value"] == value, "Hash display mismatch")
    bundle = load("stix-2.1.json")
    require(bundle["type"] == "bundle" and bundle["id"].startswith("bundle--"), "Invalid bundle")
    v4(bundle["id"].split("--", 1)[1])
    seen = set()
    for obj in bundle["objects"]:
        require(obj["type"] == "indicator" and obj["spec_version"] == "2.1", "Invalid STIX indicator type/version")
        require(obj["id"].startswith("indicator--"), "Invalid STIX ID")
        ident = obj["id"].split("--", 1)[1]
        v4(ident)
        require(ident in by_id and ident not in seen, "Unexpected/duplicate STIX UUID")
        seen.add(ident)
        row = by_id[ident]
        require(obj["pattern"] == pattern(row) and obj["pattern_type"] == "stix" and obj["pattern_version"] == "2.1", "STIX pattern mismatch")
        require(utc(obj["created"]) <= utc(obj["modified"]) and utc(obj["valid_from"]) == utc(obj["created"]), "Unexpected STIX timestamps")
        require("historical-hunt-only" in obj["labels"], "Missing STIX handling")
        require(obj["external_references"][0]["url"] == row["source"], "STIX source mismatch")
    require(seen == set(by_id), "STIX missing records")
    event = load("misp-event.json")["Event"]
    v4(event["uuid"])
    require(event["published"] is False and event["distribution"] == "0" and event["publish_timestamp"] == "0", "Unsafe event defaults")
    require(event["threat_level_id"] == "4" and event["analysis"] == "1", "Unexpected MISP assessment")
    require(event["date"] == "2026-12-18" and event["timestamp"].isdigit(), "Unexpected MISP dates")
    seen = set()
    for a in event["Attribute"]:
        ident = a["uuid"]
        v4(ident)
        require(ident in by_id and ident not in seen, "Unexpected/duplicate MISP UUID")
        seen.add(ident)
        row = by_id[ident]
        require(a["type"] == row["type"] and a["value"] == row["value"], "MISP value mismatch")
        require(a["category"] == ("Network activity" if row["type"] == "hostname" else "External analysis"), "MISP category mismatch")
        require(a["to_ids"] is False and a["distribution"] == "5" and a["deleted"] is False, "Unsafe attribute defaults")
        require(row["source"] in a["comment"], "MISP source mismatch")
    require(seen == set(by_id), "MISP missing records")
    verified = set()
    for line in (ROOT / "SHA256SUMS.txt").read_text().splitlines():
        digest, name = line.split("  ", 1)
        require(name in FILES and name not in verified, "Unexpected manifest entry")
        require(hashlib.sha256((ROOT / name).read_bytes()).hexdigest() == digest, "Manifest mismatch")
        verified.add(name)
    require(verified == FILES, "Missing manifest entries")
    print("PASS: 28 unique records (18 hostnames, 10 SHA-256), all three formats agree; hunt-only defaults and manifest verified.")

if __name__ == "__main__":
    main()
