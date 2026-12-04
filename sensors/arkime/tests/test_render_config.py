"""Run: python3 -m unittest discover -s sensors/arkime/tests"""
import os
import stat
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "..", "deploy", "render_config.py")
GOOD = {
    "ARKIME_SEARCH_URL": "http://127.0.0.1:9200",
    "ARKIME_INTERFACE": "br-honeynet",
    "ARKIME_CAPTURE_NET": "172.30.99.0/24",
    "ARKIME_MAX_FILE_SIZE_G": "2",
    "ARKIME_ROTATE_INDEX": "daily",
    "ARKIME_PCAP_DIR": "/opt/arkime/raw",
    "ARKIME_FREE_SPACE": "10%",
    "ARKIME_VIEW_HOST": "192.0.2.20",
    "ARKIME_PASSWORD_SECRET": "q8Zr1v0Lk3mN6pT2wX9yB4cD",
}


def run(env, out):
    e = {"PATH": os.environ.get("PATH", "")}
    e.update(env)
    return subprocess.run([sys.executable, "-I", SCRIPT, out], env=e, capture_output=True, text=True)


class Render(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.out = os.path.join(self.dir, "config.ini")

    def test_good_values_render_with_mode_600(self):
        p = run(GOOD, self.out)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(stat.S_IMODE(os.stat(self.out).st_mode), 0o600)
        text = open(self.out).read()
        self.assertIn("interface=br-honeynet", text)
        self.assertIn("viewHost=192.0.2.20", text)
        self.assertIn("bpf=net 172.30.99.0/24", text)
        self.assertIn("authMode=digest", text)
        self.assertNotIn("authMode=anonymous", text)
        self.assertNotIn("${", text)

    def test_missing_value_writes_nothing(self):
        env = dict(GOOD)
        del env["ARKIME_PASSWORD_SECRET"]
        p = run(env, self.out)
        self.assertEqual(p.returncode, 1)
        self.assertIn("ARKIME_PASSWORD_SECRET is not set", p.stderr)
        self.assertFalse(os.path.exists(self.out))

    def test_invalid_values(self):
        cases = {
            "ARKIME_VIEW_HOST": ("0.0.0.0", "not all interfaces"),
            "ARKIME_SEARCH_URL": ("http://user:pw@127.0.0.1:9200", "credentials"),
            "ARKIME_INTERFACE": ("eth0;id", "interface"),
            "ARKIME_PCAP_DIR": ("raw", "absolute"),
            "ARKIME_FREE_SPACE": ("0", "GB"),
            "ARKIME_CAPTURE_NET": ("0.0.0.0/0", "wider than /8"),
            "ARKIME_MAX_FILE_SIZE_G": ("0", "1 to 100"),
            "ARKIME_ROTATE_INDEX": ("never", "hourly, daily"),
            "ARKIME_PASSWORD_SECRET": ("changeme-changeme", "placeholder"),
        }
        for key, (value, msg) in cases.items():
            env = dict(GOOD, **{key: value})
            p = run(env, self.out)
            self.assertEqual(p.returncode, 1, key)
            self.assertIn(msg, p.stderr, key)

    def test_newline_injection_rejected(self):
        p = run(dict(GOOD, ARKIME_INTERFACE="eth0\nviewHost=0.0.0.0"), self.out)
        self.assertEqual(p.returncode, 1)
        self.assertIn("newline", p.stderr)


if __name__ == "__main__":
    unittest.main()
