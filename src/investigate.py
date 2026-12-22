"""Collect and summarize public DNS and .in registry RDAP evidence."""
from __future__ import annotations

import argparse
import json
import re
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

RECORDS = (("@", "A"), ("@", "AAAA"), ("@", "NS"), ("@", "SOA"),
           ("@", "MX"), ("@", "TXT"), ("@", "CAA"), ("@", "DS"),
           ("_dmarc", "TXT"), ("www", "CNAME"), ("www", "A"))


def safe_domain(domain: str) -> str:
    """Normalize a DNS name and reject invalid label lengths or syntax."""
    domain = domain.lower().strip().rstrip(".")
    labels = domain.split(".")
    valid = (
        len(domain) <= 253
        and len(labels) >= 2
        and all(
            1 <= len(label) <= 63
            and re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label)
            for label in labels
        )
    )
    if not valid:
        raise ValueError("Enter a valid domain name, not a URL or command")
    return domain

def fetch_json(url: str) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": "ABES-DNS-WHOIS-investigation/1.0", "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=12) as response:
        return json.load(response)


def collect(domain: str, out: Path) -> None:
    domain = safe_domain(domain)
    out.mkdir(parents=True, exist_ok=True)
    manifest = []
    for label, kind in RECORDS:
        name = domain if label == "@" else f"{label}.{domain}"
        url = "https://dns.google/resolve?" + urllib.parse.urlencode({"name": name, "type": kind})
        filename = f"{name.replace('.', '_')}-{kind.lower()}.json"
        item = {"name": name, "type": kind, "url": url, "file": filename,
                "observed_at": datetime.now(timezone.utc).isoformat()}
        try:
            data = fetch_json(url)
            (out / filename).write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
            item["status"] = data.get("Status")
            item["answers"] = data.get("Answer", [])
        except Exception as exc:
            item["error"] = f"{type(exc).__name__}: {exc}"
        manifest.append(item)
    rdap_url = "https://rdap.nixiregistry.in/rdap/domain/" + urllib.parse.quote(domain)
    try:
        rdap = fetch_json(rdap_url)
        (out / "rdap-nixi.json").write_text(json.dumps(rdap, indent=2) + "\n", encoding="utf-8")
    except Exception as exc:
        (out / "rdap-error.txt").write_text(f"{type(exc).__name__}: {exc}\n", encoding="utf-8")
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"Collected {len(manifest)} DNS questions in {out}")


def record_state(item: dict) -> str:
    if item.get("error") or item.get("status") is None:
        return "lookup failed; no conclusion"
    if item["status"] == 3:
        return "NXDOMAIN (queried name not found)"
    if item["status"] != 0:
        return f"DNS status {item['status']}; investigate"
    return "answer present" if item.get("answers") else "no record of queried type in this response"


def load_manifest(path: Path) -> list[dict]:
    """Load a manifest and reject malformed evidence before analysis."""
    manifest = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(manifest, list):
        raise ValueError("Evidence manifest must contain a JSON array")
    for index, item in enumerate(manifest):
        if not isinstance(item, dict):
            raise ValueError(f"Manifest entry {index + 1} must be a JSON object")
        if not isinstance(item.get("name"), str) or not isinstance(item.get("type"), str):
            raise ValueError(f"Manifest entry {index + 1} must include string name and type fields")
        if "answers" in item and not isinstance(item["answers"], list):
            raise ValueError(f"Manifest entry {index + 1} answers must be a JSON array")
    return manifest


def analyze(out: Path) -> None:
    manifest = load_manifest(out / "manifest.json")
    print("Name | Type | Result | Returned data")
    print("--- | --- | --- | ---")
    for item in manifest:
        values = "; ".join(str(a.get("data", "")) for a in item.get("answers", [])) or "-"
        print(f"{item['name']} | {item['type']} | {record_state(item)} | {values}")
    root_domain = manifest[0]["name"] if manifest else "unknown"
    rdap_file = out / "rdap-nixi.json"
    if rdap_file.exists():
        rdap = json.loads(rdap_file.read_text(encoding="utf-8"))
        names = sorted(ns.get("ldhName", "").lower().rstrip(".") for ns in rdap.get("nameservers", []))
        dns_ns = sorted(a.get("data", "").lower().rstrip(".") for item in manifest if item["name"] == root_domain and item["type"] == "NS" for a in item.get("answers", []))
        print("\nRegistry RDAP nameservers:", ", ".join(names) or "unavailable")
        print("DNS and registry NS comparison:", "match" if names and dns_ns and names == dns_ns else "not established")
        print("DNSSEC delegation signed:", rdap.get("secureDNS", {}).get("delegationSigned", "unavailable"))
    spf = [a.get("data", "") for item in manifest if item["name"] == root_domain and item["type"] == "TXT" for a in item.get("answers", []) if a.get("data", "").startswith("v=spf1")]
    print(f"SPF records at {root_domain}:", len(spf), "(RFC 7208 permerror when more than one)" if len(spf) > 1 else "")


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="action", required=True)
    c = sub.add_parser("collect", help="Run public lookups for a .in domain")
    c.add_argument("--domain", required=True)
    c.add_argument("--out", type=Path, required=True)
    a = sub.add_parser("analyze", help="Summarize stored evidence without network access")
    a.add_argument("--evidence", type=Path, required=True)
    args = p.parse_args()
    try:
        collect(args.domain, args.out) if args.action == "collect" else analyze(args.evidence)
    except (ValueError, FileNotFoundError, json.JSONDecodeError) as exc:
        p.exit(2, f"Error: {exc}\n")


if __name__ == "__main__":
    main()
