"""Tests for sensors/falco/check_falco_conf.py.

Run: python -m unittest discover -s sensors/falco/tests -v
"""
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
FALCO_DIR = os.path.dirname(HERE)
CHECK = os.path.join(FALCO_DIR, "check_falco_conf.py")

if FALCO_DIR not in sys.path:
    sys.path.insert(0, FALCO_DIR)

from check_falco_conf import validate_falco_yaml, validate_phantom_rules  # noqa: E402


class FalcoConfigTests(unittest.TestCase):
    def test_repo_falco_yaml_is_valid(self):
        errors = validate_falco_yaml(os.path.join(FALCO_DIR, "falco.yaml"))
        self.assertEqual(errors, [])

    def test_repo_phantom_rules_are_valid(self):
        errors = validate_phantom_rules(os.path.join(FALCO_DIR, "rules.d", "phantom.yaml"))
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

    def test_rejects_response_outputs_and_disabled_json(self):
        bad_yaml = """
engine:
  kind: kmod
json_output: false
json_include_output_property: false
time_format_iso_8601: false
file_output:
  enabled: false
  filename: /tmp/other.log
program_output:
  enabled: true
http_output:
  enabled: true
"""
        with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False, encoding="utf-8") as f:
            f.write(bad_yaml)
            tmp_path = f.name
        try:
            errors = validate_falco_yaml(tmp_path)
            self.assertTrue(any("json_output" in e for e in errors))
            self.assertTrue(any("program_output" in e for e in errors))
            self.assertTrue(any("http_output" in e for e in errors))
            self.assertTrue(any("modern_ebpf" in e for e in errors))
        finally:
            os.unlink(tmp_path)

    def test_rejects_missing_honeypot_exception_and_bad_priority(self):
        bad_rules = """
- rule: PHANTOM Broken Rule
  desc: test
  condition: evt.type = execve
  output: bad
  priority: SUPER_HIGH
  tags: [phantom]
"""
        with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False, encoding="utf-8") as f:
            f.write(bad_rules)
            tmp_path = f.name
        try:
            errors = validate_phantom_rules(tmp_path)
            self.assertTrue(any("Terminal shell in container" in e for e in errors))
            self.assertTrue(any("invalid priority" in e for e in errors))
        finally:
            os.unlink(tmp_path)


if __name__ == "__main__":
    unittest.main()
