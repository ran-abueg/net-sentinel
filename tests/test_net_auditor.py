import json
from pathlib import Path
import unittest
import pytest

from net_auditor import (DEMO_CONFIG, DemoSession, NetworkAuditor,
                         normalized_config, parse_errors, parse_interfaces)


class AuditorTests(unittest.TestCase):
    @pytest.fixture(autouse=True)
    def setup_auditor(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        for key in ("USERNAME", "PASSWORD", "SECRET"):
            monkeypatch.delenv("NET_AUDITOR_" + key, raising=False)
        self.root = tmp_path
        self.baseline = self.root / "baseline.cfg"
        self.baseline.write_text(DEMO_CONFIG, encoding="utf-8")
        self.session = DemoSession()
        self.auditor = NetworkAuditor(self.root / "devices.json", self.baseline,
                                      self.root / "backups", self.root / "results.json",
                                      connector=lambda _: self.session)
        self.device = dict(ip="192.0.2.1", username="dummy", password="sensitive-value",
                           ping_targets=["192.0.2.2"])

    def test_success_and_artifacts(self):
        self.assertEqual(self.auditor.run([self.device])["health"], "pass")
        backups = list((self.root / "backups").glob("*.cfg"))
        self.assertEqual(len(backups), 1)
        self.assertIn("192.0.2.1-1-", backups[0].name)
        self.assertEqual(backups[0].read_text(), DEMO_CONFIG)
        report = json.loads(self.auditor.results.read_text())
        self.assertEqual(report["summary"]["health"], "pass")
        self.assertNotIn("sensitive-value", self.auditor.results.read_text())

    def test_drift(self):
        self.baseline.write_text("hostname approved\n", encoding="utf-8")
        self.assertEqual(self.auditor.run([self.device])["health"], "fail")
        delta = next((self.root / "backups").glob("*.diff")).read_text()
        self.assertIn("-hostname approved", delta)
        self.assertIn("+hostname lab-router", delta)

    def test_missing_baseline_continues(self):
        self.baseline.unlink()
        self.assertEqual(self.auditor.run([self.device])["health"], "warn")
        self.assertTrue(any(e["check"] == "reachability" for e in self.auditor.events))

    def test_connection_failure_isolated(self):
        attempts = []
        def connect(options):
            attempts.append(options)
            if len(attempts) == 1:
                raise TimeoutError("sensitive-value")
            return self.session
        self.auditor.connector = connect
        self.assertEqual(self.auditor.run([self.device, dict(self.device, name="second")])["health"], "fail")
        self.assertEqual(len(attempts), 2)
        self.assertTrue(attempts[0]["ssh_strict"])
        self.assertEqual(self.auditor.summary()["devices"]["second"], "pass")
        self.assertNotIn("sensitive-value", self.auditor.results.read_text())

    def test_bad_command_continues_and_disconnects(self):
        class Broken(DemoSession):
            closed = False
            def send_command(self, command_string, **kwargs):
                if command_string == "show running-config":
                    return "% Invalid input detected"
                return super().send_command(command_string, **kwargs)
            def disconnect(self):
                self.closed = True
        self.session = Broken()
        self.assertEqual(self.auditor.run([self.device])["health"], "fail")
        self.assertTrue(self.session.closed)
        self.assertTrue(any(e["check"] == "reachability" for e in self.auditor.events))

    def test_expected_missing_interface(self):
        self.device["expected_interfaces"] = {"GigabitEthernet0/99": "up"}
        self.assertEqual(self.auditor.run([self.device])["health"], "fail")

    def test_parsing(self):
        self.assertEqual(parse_interfaces("Gi0/1 unassigned YES unset administratively down down")["Gi0/1"],
                         ("administratively down", "down"))
        self.assertEqual(parse_errors("Gi0/1 is up, line protocol is up\n12 input errors\n3 output errors")["Gi0/1"],
                         {"input": 12, "output": 3})
        with self.assertRaises(ValueError):
            parse_interfaces("unsupported output")
        self.assertEqual(normalized_config("Building configuration...\n\nCurrent configuration : 42 bytes\n" + DEMO_CONFIG), DEMO_CONFIG)

    def test_invalid_inventory(self):
        self.auditor.devices_file.write_text("not JSON")
        self.assertEqual(self.auditor.run()["health"], "fail")


if __name__ == "__main__":
    unittest.main()
