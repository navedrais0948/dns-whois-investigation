"""Unit tests for the DNS/WHOIS evidence analyzer."""
import csv
import json
import sys
import tempfile
import unittest
from unittest.mock import patch
from contextlib import redirect_stdout
from io import BytesIO, StringIO
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from investigate import analyze, build_report, collect, load_manifest, load_rdap, record_state, safe_domain, summarize_records, fetch_json, render_csv  # noqa: E402


class SafeDomainTests(unittest.TestCase):
    def test_normalizes_domain(self):
        self.assertEqual(safe_domain(" Example.ORG. "), "example.org")

    def test_rejects_url_and_command_like_input(self):
        for value in ("https://example.org", "example.org;whoami", "-example.org"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                safe_domain(value)

    def test_rejects_labels_longer_than_dns_limit(self):
        with self.assertRaises(ValueError):
            safe_domain("a" * 64 + ".example")

    def test_accepts_maximum_length_domain_name(self):
        domain = ".".join(("a" * 63, "b" * 63, "c" * 63, "d" * 61))
        self.assertEqual(len(domain), 253)
        self.assertEqual(safe_domain(domain), domain)

    def test_rejects_domain_name_over_total_length_limit(self):
        domain = ".".join(("a" * 63, "b" * 63, "c" * 63, "d" * 62))
        with self.assertRaises(ValueError):
            safe_domain(domain)

    def test_rejects_empty_labels(self):
        with self.assertRaises(ValueError):
            safe_domain("example..org")

    def test_rejects_multiple_trailing_root_dots(self):
        with self.assertRaises(ValueError):
            safe_domain("example.org..")


class RecordStateTests(unittest.TestCase):
    def test_distinguishes_dns_outcomes(self):
        self.assertEqual(record_state({"error": "timeout"}), "lookup failed; no conclusion")
        self.assertEqual(record_state({"status": 3}), "NXDOMAIN (queried name not found)")
        self.assertEqual(record_state({"status": 0, "answers": []}), "no record of queried type in this response")
        self.assertEqual(record_state({"status": 0, "answers": [{"data": "1.2.3.4"}]}), "answer present")


class FetchJsonTests(unittest.TestCase):
    def test_rejects_json_arrays_from_lookup_endpoints(self):
        with patch("investigate.urllib.request.urlopen", return_value=BytesIO(b"[]")):
            with self.assertRaisesRegex(ValueError, "Expected a JSON object"):
                fetch_json("https://dns.example.test/lookup")

    def test_accepts_json_objects_from_lookup_endpoints(self):
        with patch("investigate.urllib.request.urlopen", return_value=BytesIO(b'{"Status": 0}')):
            self.assertEqual(fetch_json("https://dns.example.test/lookup"), {"Status": 0})


class CollectTests(unittest.TestCase):
    def test_collect_writes_dns_manifest_and_rdap_evidence(self):
        def fake_fetch(url):
            if "rdap.nixiregistry.in" in url:
                return {"ldhName": "example.in", "nameservers": []}
            return {"Status": 0, "Answer": []}

        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "evidence"
            with patch("investigate.fetch_json", side_effect=fake_fetch):
                collect("example.in", output)

            manifest = json.loads((output / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(len(manifest), 11)
            self.assertTrue(all(item["status"] == 0 for item in manifest))
            self.assertTrue((output / "rdap-nixi.json").exists())

    def test_collect_skips_in_registry_rdap_for_other_suffixes(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "evidence"
            with patch("investigate.fetch_json", return_value={"Status": 0, "Answer": []}) as mocked:
                collect("example.org", output)

            self.assertEqual(mocked.call_count, 11)
            self.assertTrue((output / "rdap-notice.txt").exists())
            self.assertFalse((output / "rdap-nixi.json").exists())

    def test_collect_records_rdap_failure_without_losing_dns_results(self):
        def fake_fetch(url):
            if "rdap.nixiregistry.in" in url:
                raise TimeoutError("registry timeout")
            return {"Status": 0, "Answer": []}

        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "evidence"
            with patch("investigate.fetch_json", side_effect=fake_fetch):
                collect("example.in", output)

            manifest = json.loads((output / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(len(manifest), 11)
            self.assertTrue((output / "rdap-error.txt").exists())
            self.assertTrue((output / "example_in-a.json").exists())


class ManifestValidationTests(unittest.TestCase):
    def test_rejects_non_array_manifest(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "manifest.json"
            path.write_text(json.dumps({"name": "example.org"}), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "JSON array"):
                from investigate import load_manifest
                load_manifest(path)

    def test_rejects_malformed_manifest_entry(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "manifest.json"
            path.write_text(json.dumps(["not-an-object"]), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "JSON object"):
                from investigate import load_manifest
                load_manifest(path)

    def test_rejects_non_integer_dns_status(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "manifest.json"
            path.write_text(
                json.dumps([{"name": "example.org", "type": "A", "status": "0"}]),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "status must be an integer or null"):
                load_manifest(path)

    def test_rejects_non_string_lookup_error(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "manifest.json"
            path.write_text(
                json.dumps([{"name": "example.org", "type": "A", "error": 504}]),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "error must be a string"):
                load_manifest(path)

    def test_rejects_non_array_answers(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "manifest.json"
            path.write_text(json.dumps([{"name": "example.org", "type": "A", "answers": {}}]), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "answers"):
                from investigate import load_manifest
                load_manifest(path)

    def test_rejects_non_object_dns_answer(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "manifest.json"
            path.write_text(
                json.dumps([{"name": "example.org", "type": "A", "answers": ["bad"]}]),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "answer 1 must be a JSON object"):
                load_manifest(path)

    def test_rejects_non_string_dns_answer_data(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "manifest.json"
            path.write_text(
                json.dumps([{"name": "example.org", "type": "A", "answers": [{"data": 42}]}]),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "data must be a string"):
                load_manifest(path)

    def test_rejects_invalid_rdap_nameservers_shape(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "rdap.json"
            path.write_text(json.dumps({"nameservers": {}}), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "nameservers must be a JSON array"):
                load_rdap(path)

    def test_rejects_non_boolean_rdap_delegation_signed(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "rdap.json"
            path.write_text(
                json.dumps({"secureDNS": {"delegationSigned": "false"}}),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "delegationSigned must be a boolean"):
                load_rdap(path)

    def test_rejects_non_array_rdap_ds_data(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "rdap.json"
            path.write_text(
                json.dumps({"secureDNS": {"dsData": {}}}),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "dsData must be a JSON array"):
                load_rdap(path)

    def test_rejects_non_object_rdap_nameserver(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "rdap.json"
            path.write_text(json.dumps({"nameservers": ["ns.example.org"]}), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "nameserver 1 must be a JSON object"):
                load_rdap(path)


class RecordSummaryTests(unittest.TestCase):
    def test_counts_each_dns_outcome_separately(self):
        records = [
            {"result": "answer present"},
            {"result": "no record of queried type in this response"},
            {"result": "NXDOMAIN (queried name not found)"},
            {"result": "lookup failed; no conclusion"},
            {"result": "DNS status 2; investigate"},
        ]
        self.assertEqual(
            summarize_records(records),
            {
                "answer_present": 1,
                "no_record": 1,
                "nxdomain": 1,
                "lookup_failed": 1,
                "other_status": 1,
                "total": 5,
            },
        )

    def test_empty_summary_has_zero_counts(self):
        self.assertEqual(summarize_records([])["total"], 0)
        self.assertEqual(summarize_records([])["lookup_failed"], 0)


class AnalyzeTests(unittest.TestCase):
    def test_build_report_returns_machine_readable_dns_and_spf_summary(self):
        with tempfile.TemporaryDirectory() as directory:
            evidence = Path(directory)
            manifest = [
                {
                    "name": "example.org",
                    "type": "TXT",
                    "status": 0,
                    "answers": [
                        {"data": "v=spf1 include:mail.example.org ~all"},
                        {"data": "v=spf1 include:backup.example.org ~all"},
                    ],
                }
            ]
            (evidence / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
            report = build_report(evidence)

            self.assertEqual(report["domain"], "example.org")
            self.assertEqual(report["records"][0]["result"], "answer present")
            self.assertEqual(report["summary"]["answer_present"], 1)
            self.assertEqual(report["summary"]["total"], 1)
            self.assertEqual(report["spf"]["record_count"], 2)
            self.assertTrue(report["spf"]["multiple_records_warning"])
            self.assertIsNone(report["rdap"])

    def test_spf_version_identifier_is_case_insensitive(self):
        with tempfile.TemporaryDirectory() as directory:
            evidence = Path(directory)
            manifest = [{
                "name": "example.org",
                "type": "TXT",
                "status": 0,
                "answers": [
                    {"data": "V=SPF1 include:mail.example.org ~all"},
                    {"data": "v=spf1 -all"},
                    {"data": "v=spf2 not-an-spf-record"},
                ],
            }]
            (evidence / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

            report = build_report(evidence)

            self.assertEqual(report["spf"]["record_count"], 2)
            self.assertEqual(report["spf"]["records"], [
                "V=SPF1 include:mail.example.org ~all",
                "v=spf1 -all",
            ])
            self.assertTrue(report["spf"]["multiple_records_warning"])

    def test_analyze_csv_escapes_fields_for_spreadsheet_readers(self):
        with tempfile.TemporaryDirectory() as directory:
            evidence = Path(directory)
            manifest = [{
                "name": "example.org",
                "type": "TXT",
                "status": 0,
                "answers": [{"data": "v=spf1 include:mail.example.org,backup.example.org ~all"}],
            }]
            (evidence / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
            output = StringIO()
            with redirect_stdout(output):
                self.assertEqual(analyze(evidence, "csv"), 0)

            rows = list(csv.reader(StringIO(output.getvalue())))
            self.assertEqual(rows[0], ["name", "type", "result", "returned_data"])
            self.assertEqual(rows[1][0:3], ["example.org", "TXT", "answer present"])
            self.assertEqual(rows[1][3], "v=spf1 include:mail.example.org,backup.example.org ~all")

    def test_build_report_handles_null_rdap_secure_dns(self):
        with tempfile.TemporaryDirectory() as directory:
            evidence = Path(directory)
            (evidence / "manifest.json").write_text("[]", encoding="utf-8")
            (evidence / "rdap-nixi.json").write_text(
                json.dumps({"nameservers": [], "secureDNS": None}),
                encoding="utf-8",
            )

            report = build_report(evidence)

            self.assertIsNotNone(report["rdap"])
            self.assertEqual(report["rdap"]["dnssec_delegation_signed"], "unavailable")

    def test_csv_prefixes_formula_like_dns_values(self):
        dangerous_values = (
            "=formula",
            "+formula",
            "-formula",
            "@formula",
            "\tformula",
            "\rformula",
        )
        for value in dangerous_values:
            with self.subTest(value=value):
                report = {
                    "records": [{
                        "name": "example.org",
                        "type": "TXT",
                        "result": "answer present",
                        "returned_data": [value],
                    }]
                }
                rows = list(csv.reader(StringIO(render_csv(report))))
                self.assertEqual(rows[1][3], "'" + value)

    def test_analyze_can_print_json(self):
        with tempfile.TemporaryDirectory() as directory:
            evidence = Path(directory)
            (evidence / "manifest.json").write_text("[]", encoding="utf-8")
            output = StringIO()
            with redirect_stdout(output):
                analyze(evidence, "json")
            parsed = json.loads(output.getvalue())
            self.assertEqual(parsed["domain"], "unknown")
            self.assertEqual(parsed["records"], [])


    def test_strict_mode_returns_nonzero_when_a_lookup_failed(self):
        with tempfile.TemporaryDirectory() as directory:
            evidence = Path(directory)
            manifest = [{
                "name": "example.org",
                "type": "A",
                "error": "TimeoutError: DNS lookup timed out",
            }]
            (evidence / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
            with redirect_stdout(StringIO()):
                self.assertEqual(analyze(evidence, fail_on_lookup_error=True), 1)
                self.assertEqual(analyze(evidence), 0)

    def test_strict_mode_passes_when_dns_lookup_succeeded(self):
        with tempfile.TemporaryDirectory() as directory:
            evidence = Path(directory)
            manifest = [{
                "name": "example.org",
                "type": "A",
                "status": 0,
                "answers": [{"data": "192.0.2.10"}],
            }]
            (evidence / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
            with redirect_stdout(StringIO()):
                self.assertEqual(analyze(evidence, fail_on_lookup_error=True), 0)

    def test_analyze_can_write_json_report_to_file(self):
        with tempfile.TemporaryDirectory() as directory:
            evidence = Path(directory) / "evidence"
            evidence.mkdir()
            (evidence / "manifest.json").write_text("[]", encoding="utf-8")
            report_path = Path(directory) / "exports" / "report.json"
            output = StringIO()
            with redirect_stdout(output):
                analyze(evidence, "json", report_path)
            self.assertIn("Report written to", output.getvalue())
            report = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(report["domain"], "unknown")

    def test_analyze_can_print_csv(self):
        with tempfile.TemporaryDirectory() as directory:
            evidence = Path(directory)
            manifest = [{
                "name": "example.org",
                "type": "A",
                "status": 0,
                "answers": [{"data": "192.0.2.10"}],
            }]
            (evidence / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
            output = StringIO()
            with redirect_stdout(output):
                analyze(evidence, "csv")
            rows = list(__import__("csv").reader(StringIO(output.getvalue())))
            self.assertEqual(rows[0], ["name", "type", "result", "returned_data"])
            self.assertEqual(rows[1], ["example.org", "A", "answer present", "192.0.2.10"])

    def test_empty_manifest_with_rdap_does_not_crash(self):
        with tempfile.TemporaryDirectory() as directory:
            evidence = Path(directory)
            (evidence / "manifest.json").write_text("[]", encoding="utf-8")
            (evidence / "rdap-nixi.json").write_text(
                json.dumps({"nameservers": [], "secureDNS": {}}), encoding="utf-8"
            )
            output = StringIO()
            with redirect_stdout(output):
                analyze(evidence)
            self.assertIn("SPF records at unknown: 0", output.getvalue())

    def test_spf_summary_uses_domain_from_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            evidence = Path(directory)
            manifest = [
                {
                    "name": "example.org",
                    "type": "A",
                    "status": 0,
                    "answers": [{"data": "192.0.2.1"}],
                },
                {
                    "name": "example.org",
                    "type": "TXT",
                    "status": 0,
                    "answers": [
                        {"data": "v=spf1 include:mail.example.org ~all"},
                        {"data": "v=spf1 include:backup.example.org ~all"},
                    ],
                },
            ]
            (evidence / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
            output = StringIO()
            with redirect_stdout(output):
                analyze(evidence)
            self.assertIn("SPF records at example.org: 2", output.getvalue())
            self.assertIn("RFC 7208 permerror", output.getvalue())


if __name__ == "__main__":
    unittest.main()
