"""Tests for sensors/osquery/check_osquery_conf.py.

Run: python -m unittest discover -s sensors/osquery/tests
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
OSQUERY_DIR = os.path.dirname(HERE)
CHECK = os.path.join(OSQUERY_DIR, "check_osquery_conf.py")

if OSQUERY_DIR not in sys.path:
    sys.path.insert(0, OSQUERY_DIR)

from check_osquery_conf import validate_osquery_conf, validate_verification_queries  # noqa: E402


class OsqueryConfigTests(unittest.TestCase):
    def test_repo_osquery_conf_is_valid(self):
        errors = validate_osquery_conf(os.path.join(OSQUERY_DIR, "osquery.conf"))
        self.assertEqual(errors, [])

    def test_repo_verification_queries_are_valid(self):
        errors = validate_verification_queries(
            os.path.join(OSQUERY_DIR, "verification-queries.json")
        )
        self.assertEqual(errors, [])

    def test_cli_validator_passes_for_repo_configs(self):
        proc = subprocess.run(
            [sys.executable, "-I", CHECK],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("PASS", proc.stdout)

    def test_rejects_extra_or_mutating_queries(self):
        bad = {
            "options": {"logger_plugin": "filesystem", "logger_path": "/var/log/osquery", "utc": True},
            "schedule": {
                "listening_ports": {"query": "DELETE FROM processes;", "interval": 60},
                "processes": {"query": "SELECT pid FROM processes;", "interval": 0},
                "iptables": {"query": "SELECT bad_col FROM iptables;", "interval": 300},
                "extra": {"query": "SELECT 1;", "interval": 60},
            },
        }
        with tempfile.NamedTemporaryFile("w", suffix=".conf", delete=False, encoding="utf-8") as f:
            json.dump(bad, f)
            tmp_path = f.name
        try:
            errors = validate_osquery_conf(tmp_path)
            self.assertTrue(any("forbidden" in e or "SELECT" in e for e in errors))
            self.assertTrue(any("interval" in e for e in errors))
            self.assertTrue(any("unknown osquery columns" in e for e in errors))
            self.assertTrue(any("schedule keys" in e for e in errors))
        finally:
            os.unlink(tmp_path)


if __name__ == "__main__":
    unittest.main()
