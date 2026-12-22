"""Unit tests for the DNS/WHOIS evidence analyzer."""
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from investigate import analyze, record_state, safe_domain  # noqa: E402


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

    def test_rejects_empty_labels(self):
        with self.assertRaises(ValueError):
            safe_domain("example..org")


class RecordStateTests(unittest.TestCase):
    def test_distinguishes_dns_outcomes(self):
        self.assertEqual(record_state({"error": "timeout"}), "lookup failed; no conclusion")
        self.assertEqual(record_state({"status": 3}), "NXDOMAIN (queried name not found)")
        self.assertEqual(record_state({"status": 0, "answers": []}), "no record of queried type in this response")
        self.assertEqual(record_state({"status": 0, "answers": [{"data": "1.2.3.4"}]}), "answer present")


class AnalyzeTests(unittest.TestCase):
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
