"""Collect and summarize public DNS and .in registry RDAP evidence."""
from __future__ import annotations

import argparse
import csv
import io
import json
from contextlib import redirect_stdout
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
    domain = domain.lower().strip()
    if domain.endswith(".."):
        raise ValueError("Enter a valid domain name, not a URL or command")
    domain = domain.removesuffix(".")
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
        payload = json.load(response)
    if not isinstance(payload, dict):
        raise ValueError(f"Expected a JSON object from {url}")
    return payload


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
    if domain.endswith(".in"):
        rdap_url = "https://rdap.nixiregistry.in/rdap/domain/" + urllib.parse.quote(domain)
        try:
            rdap = fetch_json(rdap_url)
            (out / "rdap-nixi.json").write_text(json.dumps(rdap, indent=2) + "\n", encoding="utf-8")
        except Exception as exc:
            (out / "rdap-error.txt").write_text(f"{type(exc).__name__}: {exc}\n", encoding="utf-8")
    else:
        (out / "rdap-notice.txt").write_text(
            "The configured registry RDAP endpoint only supports .in domains; RDAP lookup was skipped.\n",
            encoding="utf-8",
        )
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
        if "status" in item and item["status"] is not None and type(item["status"]) is not int:
            raise ValueError(f"Manifest entry {index + 1} status must be an integer or null")
        if "error" in item and not isinstance(item["error"], str):
            raise ValueError(f"Manifest entry {index + 1} error must be a string")
        if "answers" in item:
            if not isinstance(item["answers"], list):
                raise ValueError(f"Manifest entry {index + 1} answers must be a JSON array")
            for answer_index, answer in enumerate(item["answers"]):
                if not isinstance(answer, dict):
                    raise ValueError(
                        f"Manifest entry {index + 1} answer {answer_index + 1} must be a JSON object"
                    )
                if "data" in answer and not isinstance(answer["data"], str):
                    raise ValueError(
                        f"Manifest entry {index + 1} answer {answer_index + 1} data must be a string"
                    )
    return manifest


def load_rdap(path: Path) -> dict:
    """Load RDAP evidence and validate the fields used by the report."""
    rdap = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(rdap, dict):
        raise ValueError("RDAP evidence must contain a JSON object")

    nameservers = rdap.get("nameservers", [])
    if not isinstance(nameservers, list):
        raise ValueError("RDAP nameservers must be a JSON array")
    for index, nameserver in enumerate(nameservers):
        if not isinstance(nameserver, dict):
            raise ValueError(f"RDAP nameserver {index + 1} must be a JSON object")
        if "ldhName" in nameserver and not isinstance(nameserver["ldhName"], str):
            raise ValueError(f"RDAP nameserver {index + 1} ldhName must be a string")

    secure_dns = rdap.get("secureDNS", {})
    if secure_dns is not None and not isinstance(secure_dns, dict):
        raise ValueError("RDAP secureDNS must be a JSON object")
    if isinstance(secure_dns, dict):
        if "delegationSigned" in secure_dns and not isinstance(secure_dns["delegationSigned"], bool):
            raise ValueError("RDAP secureDNS delegationSigned must be a boolean")
        if "dsData" in secure_dns and not isinstance(secure_dns["dsData"], list):
            raise ValueError("RDAP secureDNS dsData must be a JSON array")
    return rdap


def summarize_records(records: list[dict]) -> dict:
    """Count DNS outcomes without treating missing records as lookup failures."""
    counts = {
        "answer_present": 0,
        "no_record": 0,
        "nxdomain": 0,
        "lookup_failed": 0,
        "other_status": 0,
    }
    for record in records:
        result = record["result"]
        if result == "answer present":
            counts["answer_present"] += 1
        elif result == "no record of queried type in this response":
            counts["no_record"] += 1
        elif result == "NXDOMAIN (queried name not found)":
            counts["nxdomain"] += 1
        elif result == "lookup failed; no conclusion":
            counts["lookup_failed"] += 1
        else:
            counts["other_status"] += 1
    counts["total"] = len(records)
    return counts


def build_report(out: Path) -> dict:
    """Build a machine-readable summary from previously collected evidence."""
    manifest = load_manifest(out / "manifest.json")
    root_domain = manifest[0]["name"] if manifest else "unknown"
    records = [
        {
            "name": item["name"],
            "type": item["type"],
            "result": record_state(item),
            "returned_data": [answer.get("data", "") for answer in item.get("answers", [])],
        }
        for item in manifest
    ]

    rdap_summary = None
    rdap_file = out / "rdap-nixi.json"
    if rdap_file.exists():
        rdap = load_rdap(rdap_file)
        names = sorted(
            ns.get("ldhName", "").lower().rstrip(".")
            for ns in rdap.get("nameservers", [])
        )
        dns_ns = sorted(
            answer.get("data", "").lower().rstrip(".")
            for item in manifest
            if item["name"] == root_domain and item["type"] == "NS"
            for answer in item.get("answers", [])
        )
        rdap_summary = {
            "nameservers": names,
            "dns_nameservers": dns_ns,
            "nameservers_match": bool(names and dns_ns and names == dns_ns),
            "dnssec_delegation_signed": (rdap.get("secureDNS") or {}).get(
                "delegationSigned", "unavailable"
            ),
        }

    spf = [
        answer.get("data", "")
        for item in manifest
        if item["name"] == root_domain and item["type"] == "TXT"
        for answer in item.get("answers", [])
        if answer.get("data", "").lower().startswith("v=spf1")
    ]
    return {
        "domain": root_domain,
        "summary": summarize_records(records),
        "records": records,
        "rdap": rdap_summary,
        "spf": {
            "record_count": len(spf),
            "records": spf,
            "multiple_records_warning": len(spf) > 1,
        },
    }


def spreadsheet_safe(value: str) -> str:
    """Prefix spreadsheet formula-leading characters to keep CSV cells inert."""
    if value.startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + value
    return value


def render_csv(report: dict) -> str:
    """Render the per-record summary as CSV for spreadsheets and scripts."""
    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer)
    writer.writerow(("name", "type", "result", "returned_data"))
    for item in report["records"]:
        values = (
            item["name"],
            item["type"],
            item["result"],
            "; ".join(str(value) for value in item["returned_data"]),
        )
        writer.writerow(tuple(spreadsheet_safe(str(value)) for value in values))
    return buffer.getvalue()


def analyze(
    out: Path,
    output_format: str = "text",
    output_file: Path | None = None,
    fail_on_lookup_error: bool = False,
) -> int:
    """Render stored evidence to the terminal or save it to a report file."""
    report = build_report(out)
    if output_format == "json":
        rendered = json.dumps(report, indent=2) + "\n"
    elif output_format == "csv":
        rendered = render_csv(report)
    else:
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            print("Name | Type | Result | Returned data")
            print("--- | --- | --- | ---")
            for item in report["records"]:
                values = "; ".join(str(value) for value in item["returned_data"]) or "-"
                print(f"{item['name']} | {item['type']} | {item['result']} | {values}")
            summary = report["summary"]
            print("\nDNS outcome summary:", ", ".join(f"{key}={value}" for key, value in summary.items()))
            rdap = report["rdap"]
            if rdap is not None:
                print("\nRegistry RDAP nameservers:", ", ".join(rdap["nameservers"]) or "unavailable")
                print(
                    "DNS and registry NS comparison:",
                    "match" if rdap["nameservers_match"] else "not established",
                )
                print("DNSSEC delegation signed:", rdap["dnssec_delegation_signed"])
            spf = report["spf"]
            warning = " (RFC 7208 permerror when more than one)" if spf["multiple_records_warning"] else ""
            print(f"SPF records at {report['domain']}:", spf["record_count"], warning)
        rendered = buffer.getvalue()

    if output_file is None:
        print(rendered, end="")
    else:
        output_file.parent.mkdir(parents=True, exist_ok=True)
        output_file.write_text(rendered, encoding="utf-8")
        print(f"Report written to {output_file}")

    lookup_failed = any(
        item["result"] == "lookup failed; no conclusion"
        for item in report["records"]
    )
    return 1 if fail_on_lookup_error and lookup_failed else 0

def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="action", required=True)
    c = sub.add_parser("collect", help="Run public lookups for a .in domain")
    c.add_argument("--domain", required=True)
    c.add_argument("--out", type=Path, required=True)
    a = sub.add_parser("analyze", help="Summarize stored evidence without network access")
    a.add_argument("--evidence", type=Path, required=True)
    a.add_argument("--output", type=Path, help="Write the report to this file instead of stdout")
    a.add_argument("--fail-on-lookup-error", action="store_true", help="Exit with status 1 if any DNS lookup failed")
    a.add_argument("--format", choices=("text", "json", "csv"), default="text",
                   help="Output format for the evidence summary (default: text)")
    args = p.parse_args()
    try:
        if args.action == "collect":
            collect(args.domain, args.out)
        else:
            exit_code = analyze(args.evidence, args.format, args.output, args.fail_on_lookup_error)
            if exit_code:
                raise SystemExit(exit_code)
    except (ValueError, FileNotFoundError, json.JSONDecodeError) as exc:
        p.exit(2, f"Error: {exc}\n")


if __name__ == "__main__":
    main()
