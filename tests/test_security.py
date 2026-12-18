from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from agent_engineering_toolkit.cli import build_parser, main
from agent_engineering_toolkit.security import run_security_scan
from agent_engineering_toolkit.store import StateStore


class SecurityScanTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = StateStore(self.root)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def write(self, relative: str, source: str) -> None:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source.lstrip(), encoding="utf-8")

    def test_detects_risky_calls_and_direct_import_aliases(self) -> None:
        self.write("app.py", """
import subprocess as sp
import os as operating
import pickle as p
import yaml as y
import requests as http
import ssl as tls
import tempfile as temp
import hashlib as hashes
from builtins import eval as evaluate

def risky(data, url, cursor):
    evaluate(data)
    exec(data)
    sp.run("echo unsafe", shell=True)
    operating.system("echo unsafe")
    p.loads(data)
    y.load(data)
    y.load(data, Loader=y.SafeLoader)
    http.get(url, verify=False)
    tls._create_unverified_context()
    temp.mktemp()
    hashes.md5(data)
    cursor.execute(f"SELECT * FROM users WHERE id={data}")
    cursor.execute("SELECT * FROM users WHERE id = ?", (data,))
""")
        result = run_security_scan(self.store, ["app.py"])
        self.assertEqual(
            {f["rule_id"] for f in result["findings"]},
            {"AET001", "AET002", "AET003", "AET004", "AET005", "AET006", "AET007", "AET008", "AET009"},
        )
        self.assertEqual(result["exit_code"], 0)
        self.assertFalse(result["findings"][0]["confirmed"])
        self.assertEqual(self.store.findings()[0]["kind"], "static-security")
        self.assertEqual(len(result["file_manifest"]), 1)
        self.assertEqual(len(result["file_manifest"][0]["sha256"]), 64)


    def test_detects_hard_coded_credentials_without_disclosing_values(self) -> None:
        secrets = [
            "not-a-real-api-secret-123",
            "not-a-real-client-secret-456",
            "not-a-real-password-789",
            "ghp_012345678901234567890123456789",
            "AKIA1234567890ABCDEF",
        ]
        self.write("credentials.py", f"""
API_KEY = "{secrets[0]}"
config = {{"client_secret": "{secrets[1]}"}}
Client(password="{secrets[2]}")
opaque_label = "{secrets[3]}"
another_label = "{secrets[4]}"
PASSWORD = "replace_me"
""")
        result = run_security_scan(self.store, ["credentials.py"])
        self.assertEqual(result["finding_count"], 5)
        self.assertEqual({item["rule_id"] for item in result["findings"]}, {"AET010"})
        self.assertTrue(all(item["confirmed"] is False for item in result["findings"]))
        serialized = json.dumps(result) + json.dumps(self.store.findings())
        serialized += json.dumps(self.store.evidence())
        report_path = (
            self.root / ".aet" / "security-runs" / result["run_id"] / "report.json"
        )
        serialized += report_path.read_text(encoding="utf-8")
        for secret in secrets:
            self.assertNotIn(secret, serialized)

    def test_does_not_flag_placeholder_credential_literals(self) -> None:
        self.write("placeholders.py", """
API_KEY = "replace_me"
PASSWORD = "your_password_here"
CLIENT_SECRET = "example_secret"
TOKEN = "dummy-token-value"
""")
        result = run_security_scan(self.store, ["placeholders.py"], strict=True)
        self.assertEqual(result["finding_count"], 0)
        self.assertEqual(result["exit_code"], 0)
        self.assertTrue(result["complete"])

    def test_scans_supported_text_files_and_redacts_values(self) -> None:
        secrets = [
            "text-api-key-value-12345",
            "text-client-secret-value-67890",
            "text-database-password-abcde",
            "ghp_abcdefghijklmnopqrstuvwxyz123456",
            "AKIA1234567890ABCDEF",
        ]
        self.write(".env.production", f"API_KEY={secrets[0]}\n# PASSWORD=commented-out-secret-123\n")
        self.write("settings.json", f'{{"client_secret": "{secrets[1]}", "debug": false}}\n')
        self.write("app.yaml", f"database_password: '{secrets[2]}'\n")
        self.write("settings.toml", f'opaque = "{secrets[3]}"\n')
        self.write("src/config.ts", f'export const AWS_KEY = "{secrets[4]}";\n')
        result = run_security_scan(self.store, ["."])
        self.assertEqual(result["finding_count"], 5)
        self.assertEqual({item["rule_id"] for item in result["findings"]}, {"AET011"})
        self.assertEqual(result["python_files_scanned"], 0)
        self.assertEqual(result["text_files_scanned"], 5)
        self.assertEqual(result["files_scanned"], 5)
        serialized = json.dumps(result) + json.dumps(self.store.findings())
        serialized += json.dumps(self.store.evidence())
        report_path = (
            self.root / ".aet" / "security-runs" / result["run_id"] / "report.json"
        )
        serialized += report_path.read_text(encoding="utf-8")
        for secret in secrets:
            self.assertNotIn(secret, serialized)
        self.assertNotIn("commented-out-secret-123", serialized)

    def test_text_scanner_ignores_placeholders_comments_and_noncredential_fields(self) -> None:
        self.write(".env.example", """
API_KEY=your_api_key
PASSWORD=replace_me
# CLIENT_SECRET=real-looking-secret-12345
// TOKEN=real-looking-token-12345
SERVICE_NAME=production-api
PORT=8080
""")
        result = run_security_scan(self.store, [".env.example"], strict=True)
        self.assertEqual(result["finding_count"], 0)
        self.assertEqual(result["exit_code"], 0)
        self.assertTrue(result["complete"])

    def test_directory_scan_ignores_unsupported_documents(self) -> None:
        self.write("app.py", "value = 1\n")
        self.write("notes.md", "API_KEY = 'this-is-documentation-only-123'\n")
        self.write("archive.txt", "PASSWORD=this-is-not-an-enabled-format-123\n")
        result = run_security_scan(self.store)
        self.assertEqual(result["files_discovered"], 1)
        self.assertEqual(result["finding_count"], 0)
        self.assertTrue(result["complete"])

    def test_rejects_unsupported_file_as_explicit_scan_path(self) -> None:
        self.write("notes.md", "value = 1\n")
        with self.assertRaisesRegex(ValueError, "supported text"):
            run_security_scan(self.store, ["notes.md"])

    def test_security_baseline_suppresses_existing_and_fails_on_new_findings(self) -> None:
        self.write("app.py", "eval('first')\n")
        created = run_security_scan(
            self.store, ["app.py"], write_baseline_path="security-baseline.json"
        )
        baseline_file = self.root / "security-baseline.json"
        self.assertEqual(created["exit_code"], 0)
        self.assertTrue(created["baseline"]["written"])
        document = json.loads(baseline_file.read_text(encoding="utf-8"))
        self.assertEqual(document["schema_version"], 1)
        self.assertEqual(len(document["fingerprints"]), 1)

        unchanged = run_security_scan(
            self.store, ["app.py"], strict=True, baseline_path="security-baseline.json"
        )
        self.assertEqual(unchanged["finding_count"], 1)
        self.assertEqual(unchanged["new_finding_count"], 0)
        self.assertEqual(unchanged["exit_code"], 0)

        self.write("app.py", "eval('first')\neval('second')\n")
        changed = run_security_scan(
            self.store, ["app.py"], strict=True, baseline_path="security-baseline.json"
        )
        self.assertEqual(changed["finding_count"], 2)
        self.assertEqual(changed["new_finding_count"], 1)
        self.assertEqual(changed["baseline"]["suppressed_finding_count"], 1)
        self.assertEqual(changed["exit_code"], 1)

    def test_security_baseline_does_not_store_credential_values(self) -> None:
        secret = "baseline-secret-value-should-never-be-written-123"
        self.write("credentials.py", f'API_KEY = "{secret}"\n')
        run_security_scan(
            self.store, ["credentials.py"], write_baseline_path="security-baseline.json"
        )
        contents = (self.root / "security-baseline.json").read_text(encoding="utf-8")
        self.assertNotIn(secret, contents)
        self.assertNotIn("API_KEY", contents)

    def test_security_baseline_rejects_malformed_fingerprints(self) -> None:
        self.write("bad-fingerprints.json", '{"schema_version": 1, "fingerprints": ["not-a-hash"]}')
        with self.assertRaisesRegex(ValueError, "fingerprints are malformed"):
            run_security_scan(
                self.store, ["app.py"], baseline_path="bad-fingerprints.json"
            )

    def test_security_baseline_rejects_invalid_schema_and_outside_paths(self) -> None:
        self.write("bad-baseline.json", '{"schema_version": 7, "fingerprints": []}')
        with self.assertRaisesRegex(ValueError, "unsupported schema"):
            run_security_scan(self.store, ["app.py"], baseline_path="bad-baseline.json")
        outside_temp = tempfile.TemporaryDirectory()
        outside = Path(outside_temp.name) / "baseline.json"
        outside.write_text('{"schema_version": 1, "fingerprints": []}', encoding="utf-8")
        try:
            with self.assertRaisesRegex(ValueError, "outside the repository"):
                run_security_scan(self.store, ["app.py"], baseline_path=str(outside))
        finally:
            outside_temp.cleanup()

    def test_incomplete_scan_does_not_write_or_replace_a_security_baseline(self) -> None:
        original = '{"schema_version": 1, "fingerprints": ["' + ("a" * 64) + '"]}'
        self.write("security-baseline.json", original)
        self.write("broken.py", "def broken(:\n")
        result = run_security_scan(
            self.store, ["broken.py"], write_baseline_path="security-baseline.json"
        )
        self.assertFalse(result["complete"])
        self.assertFalse(result["baseline"]["written"])
        self.assertEqual(result["exit_code"], 2)
        self.assertEqual(
            (self.root / "security-baseline.json").read_text(encoding="utf-8"), original
        )

    def test_incomplete_baseline_comparison_never_reports_pass(self) -> None:
        self.write("baseline.json", '{"schema_version": 1, "fingerprints": []}')
        self.write("broken.py", "def broken(:\n")
        result = run_security_scan(
            self.store, ["broken.py"], strict=True, baseline_path="baseline.json"
        )
        self.assertFalse(result["complete"])
        self.assertFalse(result["baseline_passed"])
        self.assertFalse(result["baseline"]["passed"])
        self.assertEqual(result["exit_code"], 2)

    def test_safe_patterns_do_not_trigger(self) -> None:
        self.write("safe.py", """
import subprocess
import yaml
import requests
import hashlib
from yaml import SafeLoader
from tempfile import NamedTemporaryFile

def safe(data, url, cursor):
    subprocess.run(["echo", "safe"], shell=False)
    yaml.safe_load(data)
    yaml.load(data, Loader=SafeLoader)
    yaml.load(data, SafeLoader)
    requests.get(url, verify=True)
    hashlib.sha256(data)
    cursor.execute("SELECT * FROM users WHERE id = ?", (data,))
    NamedTemporaryFile()
""")
        result = run_security_scan(self.store, ["safe.py"])
        self.assertEqual(result["finding_count"], 0)
        self.assertEqual(result["exit_code"], 0)
        self.assertTrue(result["complete"])

    def test_ignored_directories_and_symlink_files_are_not_scanned(self) -> None:
        self.write("app.py", "value = 1\n")
        self.write(".venv/lib/site.py", "eval('ignored')\n")
        outside_temp = tempfile.TemporaryDirectory()
        outside = Path(outside_temp.name) / "outside.py"
        outside.write_text("eval('outside')\n", encoding="utf-8")
        try:
            (self.root / "linked.py").symlink_to(outside)
            result = run_security_scan(self.store)
            self.assertEqual(result["files_discovered"], 1)
            self.assertEqual(result["finding_count"], 0)
        finally:
            outside_temp.cleanup()

    def test_rejects_outside_and_symlink_scan_paths(self) -> None:
        outside_temp = tempfile.TemporaryDirectory()
        outside = Path(outside_temp.name) / "outside.py"
        outside.write_text("value = 1\n", encoding="utf-8")
        try:
            with self.assertRaises(ValueError):
                run_security_scan(self.store, [str(outside)])
            (self.root / "linked.py").symlink_to(outside)
            with self.assertRaises(ValueError):
                run_security_scan(self.store, ["linked.py"])
        finally:
            outside_temp.cleanup()

    def test_parse_error_marks_scan_incomplete(self) -> None:
        self.write("broken.py", "def broken(:\n")
        result = run_security_scan(self.store, ["broken.py"])
        self.assertEqual(result["parse_errors"][0]["path"], "broken.py")
        self.assertFalse(result["complete"])
        self.assertEqual(result["exit_code"], 2)
        self.assertEqual(result["files_scanned"], 0)


    def test_empty_scan_is_not_reported_as_clean(self) -> None:
        (self.root / "empty").mkdir()
        result = run_security_scan(self.store, ["empty"])
        self.assertFalse(result["complete"])
        self.assertTrue(result["no_python_sources"])
        self.assertEqual(result["exit_code"], 2)

    def test_file_count_limit_is_enforced(self) -> None:
        self.write("one.py", "value = 1\n")
        self.write("two.py", "value = 2\n")
        with self.assertRaises(ValueError):
            run_security_scan(self.store, max_files=1)


    def test_oversized_file_marks_scan_incomplete(self) -> None:
        (self.root / "large.py").write_bytes(b"x = 1\\n" + (b"# padding\\n" * (300_000)))
        result = run_security_scan(self.store, ["large.py"])
        self.assertFalse(result["complete"])
        self.assertEqual(result["exit_code"], 2)
        self.assertEqual(result["files_scanned"], 0)
        self.assertEqual(len(result["files_skipped"]), 1)

    def test_cli_strict_mode_fails_on_potential_findings(self) -> None:
        self.write("app.py", "eval('unsafe')\n")
        parsed = build_parser().parse_args([
            "--root", str(self.root), "security", "scan",
            "--path", "app.py", "--max-files", "9",
        ])
        self.assertEqual(parsed.command, "security")
        self.assertEqual(parsed.paths, ["app.py"])
        self.assertEqual(parsed.max_files, 9)
        baseline_parsed = build_parser().parse_args([
            "--root", str(self.root), "security", "scan", "--path", "app.py",
            "--baseline", "security-baseline.json",
        ])
        self.assertEqual(baseline_parsed.baseline, "security-baseline.json")
        with redirect_stdout(io.StringIO()):
            ordinary = main(["--root", str(self.root), "security", "scan", "--path", "app.py"])
            strict = main([
                "--root", str(self.root), "security", "scan", "--path", "app.py", "--strict",
            ])
        self.assertEqual(ordinary, 0)
        self.assertEqual(strict, 1)


if __name__ == "__main__":
    unittest.main()
