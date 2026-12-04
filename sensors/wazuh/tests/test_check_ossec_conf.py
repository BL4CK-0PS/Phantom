"""Tests for deploy/check_ossec_conf.py. Run: python3 -m unittest discover -s sensors/wazuh/tests"""
import os
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
CHECK = os.path.join(HERE, "..", "deploy", "check_ossec_conf.py")
DEPLOY = os.path.join(HERE, "..", "deploy")


def run(*args):
    p = subprocess.run([sys.executable, "-I", CHECK, *args], capture_output=True, text=True)
    return p.returncode, p.stdout


class AgentChecks(unittest.TestCase):
    def test_shipped_fragment_only_fails_on_placeholder(self):
        code, out = run("agent", os.path.join(DEPLOY, "agent", "ossec-agent-phantom.xml"))
        self.assertEqual(code, 1)
        fails = [l for l in out.splitlines() if l.startswith("FAIL")]
        self.assertEqual(fails, ["FAIL  manager address set"], out)

    def test_bad_agent_config(self):
        code, out = run("agent", os.path.join(HERE, "conf", "agent-bad.conf"))
        self.assertEqual(code, 1)
        self.assertIn("FAIL  active response disabled", out)
        self.assertIn("FAIL  no Suricata/Sysmon <localfile> (/var/log/suricata/eve.json)", out)
        self.assertIn("FAIL  UFW lines collected once (also read via: journald)", out)
        self.assertIn("FAIL  syscheck watches at least one directory", out)

    def test_kernel_dup_flag(self):
        _, out = run("agent", os.path.join(HERE, "conf", "agent-bad.conf"), "--kernel-dup-silenced")
        self.assertIn("PASS  UFW lines collected once", out)


class ManagerChecks(unittest.TestCase):
    def test_shipped_fragment_passes(self):
        code, out = run("manager", os.path.join(DEPLOY, "manager", "ossec-manager-phantom.xml"))
        self.assertEqual(code, 0, out)

    def test_bad_manager_config(self):
        code, out = run("manager", os.path.join(HERE, "conf", "manager-bad.conf"))
        self.assertEqual(code, 1)
        self.assertIn("FAIL  no enabled <active-response> binding (1 found)", out)
        self.assertIn("FAIL  jsonout_output yes", out)


class Usage(unittest.TestCase):
    def test_usage_and_parse_errors(self):
        self.assertEqual(run("bogus", "x")[0], 2)
        self.assertEqual(run("agent", "/nonexistent")[0], 2)
        self.assertEqual(run("agent", os.path.join(HERE, "conf", "agent-bad.conf"), "--nope")[0], 2)


if __name__ == "__main__":
    unittest.main()
