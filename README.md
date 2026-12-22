# DNS and WHOIS Information Gathering

Project 1 | Naved Rais | ABES Engineering College

**GitHub repository:** https://github.com/navedrais0948/dns-whois-investigation

**Domain examined:** `abes.ac.in`  
**Report:** [`report/Project_1_DNS_WHOIS_Submission_Naved_Rais.pdf`](report/Project_1_DNS_WHOIS_Submission_Naved_Rais.pdf)

This repository documents a point-in-time examination of public DNS records and the .in registry RDAP record. ABES Engineering College appears as the registrant organization in the public RDAP response.

## Findings

- The DNS and RDAP nameservers both identify `chris.ns.cloudflare.com` and `lina.ns.cloudflare.com`.
- Root A and AAAA records were returned. The MX answer is `0 abes-ac-in.mail.protection.outlook.com.`
- The root TXT answer contains two distinct `v=spf1` records. Under RFC 7208 section 4.5, this leads to `permerror` when both are selected. This should be reviewed by the domain administrator. No live email delivery test was made.
- `_dmarc.abes.ac.in` TXT returned status 3 (NXDOMAIN). CAA and DS returned status 0 with no Answer. The RDAP `delegationSigned` value is `false`.
- Personal contact information was redacted or blank in the public RDAP response.

## Files

- `report/`: submission PDF with results, discussion and five genuine browser screenshots.
- `evidence/`: raw JSON responses, five screenshots, query URLs and UTC timestamps in `manifest.json`.
- `src/investigate.py`: repeatable collector and offline summary command.

## Reproduce

Python 3, with standard library only:

```sh
python3 src/investigate.py analyze --evidence evidence
python3 src/investigate.py analyze --evidence evidence --format json
python3 src/investigate.py analyze --evidence evidence --format csv
python3 src/investigate.py analyze --evidence evidence --format json --output reports/summary.json
python3 src/investigate.py analyze --evidence evidence --fail-on-lookup-error
python3 src/investigate.py collect --domain abes.ac.in --out fresh-evidence
```

SPF version matching is case-insensitive, so records beginning with `V=SPF1` are included just like lowercase `v=spf1`; unrelated version strings are excluded. The `--format json` option prints a structured report containing per-record outcomes, an aggregate `summary` count for answers, absent records, NXDOMAIN, failed lookups and other DNS statuses, returned values, RDAP nameserver/DNSSEC details when available, and an SPF multiple-record warning. The text report also prints the aggregate DNS outcome summary. The `--format csv` option exports one row per DNS question with its result and returned data, ready for spreadsheet analysis. Values beginning with spreadsheet formula characters are prefixed with an apostrophe to prevent them from being evaluated as formulas when opened in spreadsheet software. Add `--output path/to/report.json` to save any format to a file instead of stdout; parent directories are created automatically. Use `--fail-on-lookup-error` in scripts to return exit status 1 when at least one DNS lookup failed. The default output remains human-readable text.

A later collection can differ from the saved 15 December 2026 snapshot. The collector queries Google Public DNS for any valid domain and queries the .in registry RDAP service only for `.in` domains; for other suffixes it records an `rdap-notice.txt` explaining why registry lookup was skipped.

Sources: [DNS JSON API](https://developers.google.com/speed/public-dns/docs/doh/json), [.in registry RDAP](https://rdap.nixiregistry.in/rdap/domain/abes.ac.in), [RFC 7208](https://www.rfc-editor.org/rfc/rfc7208).

## Run the automated tests

The analyzer includes standard-library unit tests for domain input validation (including DNS label limits and trailing-root-dot handling), DNS result classification, JSON API response shapes, domain-specific SPF analysis, and RDAP DNSSEC metadata types.

```sh
python3 -m unittest discover -s tests -v
```

No third-party Python packages are required.
