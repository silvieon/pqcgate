"""Unit tests for the UI's config editing (no GTK needed).

Run: PQCGATE_BIN=/path/to/pqcgate python3 -m unittest discover -s ui/tests
"""
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from pqcgate_ui import config_edit as ce  # noqa: E402

SAMPLE = """# top comment
timezone: UTC
log:
  file: ""   # keep
global:
  mode: off
allowlist:
  domains:
    - legacy.example
    - {name: "*.old.example", until: "2027-06-30", note: "deadline"}
switches:
  smtp_inbound:
    mode: report   # inbound comment
    schedule:
      phases:
        - {from: "2030-01-01", mode: enforce}
listeners:
  - {name: dns, protocol: dns, listen: "127.0.0.1:0", backend: "127.0.0.1:53"}
"""


class T(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.p = os.path.join(self.d, "pqcgate.yaml")
        with open(self.p, "w") as f:
            f.write(SAMPLE)
        self.bin = os.environ.get("PQCGATE_BIN")

    def tearDown(self):
        shutil.rmtree(self.d)

    @unittest.skipIf(os.name != "nt", "Windows search order")
    def test_windows_search(self):
        c = ce.config_candidates({"APPDATA": r"C:\u\AppData\Roaming", "ProgramData": r"D:\pd"})
        self.assertEqual(c, [r"C:\u\AppData\Roaming\pqcgate\pqcgate.yaml", r"D:\pd\pqcgate\pqcgate.yaml"])
        self.assertEqual(ce.config_candidates({"PQCGATE_CONFIG": r"C:\p.yaml"})[0], r"C:\p.yaml")
        os.makedirs(os.path.join(self.d, "pqcgate"))
        shutil.copy(self.p, os.path.join(self.d, "pqcgate", "pqcgate.yaml"))
        self.assertEqual(ce.find_config({"APPDATA": self.d}), os.path.join(self.d, "pqcgate", "pqcgate.yaml"))

    @unittest.skipIf(os.name == "nt", "XDG search order is POSIX-only; Windows uses APPDATA/ProgramData")
    def test_xdg_search(self):
        env = {"XDG_CONFIG_HOME": "/x/cfg", "XDG_CONFIG_DIRS": "/a:/b:relative"}
        c = ce.config_candidates(env)
        self.assertEqual(c, ["/x/cfg/pqcgate/pqcgate.yaml", "/a/pqcgate/pqcgate.yaml", "/b/pqcgate/pqcgate.yaml", "/etc/pqcgate/pqcgate.yaml"])
        self.assertEqual(ce.config_candidates({"PQCGATE_CONFIG": "/p.yaml"})[0], "/p.yaml")
        os.makedirs(os.path.join(self.d, "pqcgate"))
        shutil.copy(self.p, os.path.join(self.d, "pqcgate", "pqcgate.yaml"))
        self.assertEqual(ce.find_config({"XDG_CONFIG_HOME": self.d}), os.path.join(self.d, "pqcgate", "pqcgate.yaml"))

    def test_modes(self):
        d = ce.load(self.p)
        self.assertEqual(ce.get_mode(d, "smtp_inbound"), "report")
        self.assertEqual(ce.get_mode(d, "imap"), "off")
        self.assertEqual(ce.get_mode(d, "global"), "off", "off must stay a string (YAML 1.2)")
        self.assertTrue(ce.has_schedule(d, "smtp_inbound"))
        ce.set_mode(d, "smtp_inbound", "enforce")
        ce.set_mode(d, "imap", "report")
        ce.set_mode(d, "global", "report")
        ce.set_mode(d, "ldap", "off")
        with self.assertRaises(ValueError):
            ce.set_mode(d, "imap", "nuclear")
        ok, msg = ce.save(d, self.p, self.bin)
        self.assertTrue(ok, msg)
        d2 = ce.load(self.p)
        self.assertEqual(ce.get_mode(d2, "smtp_inbound"), "enforce")
        self.assertEqual(ce.get_mode(d2, "imap"), "report")
        self.assertEqual(ce.get_mode(d2, "global"), "report")
        self.assertEqual(ce.get_mode(d2, "ldap"), "off")
        self.assertTrue(ce.has_schedule(d2, "smtp_inbound"), "schedule kept")
        if ce.ROUND_TRIP:
            with open(self.p) as f:
                text = f.read()
            self.assertIn("# top comment", text)
            self.assertIn("# inbound comment", text)
        self.assertTrue(os.path.exists(self.p + ".bak"))

    def test_allowlist(self):
        d = ce.load(self.p)
        self.assertEqual(ce.allowlist(d, "domains")[1], "*.old.example  (until 2027-06-30)  # deadline")
        ce.allowlist_add(d, "domains", " .bank.example ")
        ce.allowlist_add(d, "cidrs", "192.0.2.0/24")
        ce.allowlist_remove(d, "domains", 0)
        self.assertEqual(ce.allowlist(d, "domains")[-1], ".bank.example")
        self.assertEqual(ce.allowlist(d, "cidrs"), ["192.0.2.0/24"])
        ok, msg = ce.save(d, self.p, self.bin)
        self.assertTrue(ok, msg)

    def test_log(self):
        d = ce.load(self.p)
        s = ce.log_settings(d)
        self.assertTrue(s["enabled"])
        self.assertEqual(s["reduction"], "none")
        ce.set_log(d, reduction="balanced", level="warn", batch_interval=90, batch_verdicts=["pass", "allowlisted"],
                   sample={"violation": 10, "pass": 1}, rate_per_second=200, burst=400)
        ok, msg = ce.save(d, self.p, self.bin)
        self.assertTrue(ok, msg)
        s = ce.log_settings(ce.load(self.p))
        self.assertEqual((s["reduction"], s["level"], s["batch_interval"]), ("balanced", "warn", 90))
        self.assertEqual(s["sample"], {"violation": 10})
        self.assertEqual((s["rate_per_second"], s["burst"]), (200, 400))
        d = ce.load(self.p)
        ce.set_log(d, enabled=False, batch_interval=-1, rate_per_second=-1, level="", sample={})
        ce.save(d, self.p, self.bin)
        s = ce.log_settings(ce.load(self.p))
        self.assertFalse(s["enabled"])
        self.assertIsNone(s["batch_interval"])
        self.assertIsNone(s["rate_per_second"])

    def test_durations(self):
        for v, want in (("90s", 90), ("5m", 300), ("1h", 3600), ("1m30s", 90), (45, 45), ("500ms", 0)):
            self.assertEqual(ce.parse_seconds(v), want, v)

    @unittest.skipUnless(os.environ.get("PQCGATE_BIN"), "needs PQCGATE_BIN")
    def test_invalid_rolled_back(self):
        d = ce.load(self.p)
        d["status"] = {"listen": "0.0.0.0:8787"}  # gateway refuses a non-loopback status endpoint
        with open(self.p) as f:
            before = f.read()
        ok, msg = ce.save(d, self.p, self.bin)
        self.assertFalse(ok)
        self.assertIn("loopback", msg)
        with open(self.p) as f:
            self.assertEqual(f.read(), before, "file untouched")
        self.assertEqual([f for f in os.listdir(self.d) if f.startswith(".pqcgate-ui-")], [], "no temp files left")


if __name__ == "__main__":
    unittest.main()
