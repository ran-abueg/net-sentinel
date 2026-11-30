"""Scenario, report, and CLI integration coverage without network access."""
import json
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from net_auditor import (DEMO_CONFIG, SCENARIOS, DemoSession, NetworkAuditor,
                         connect_ssh, generate_report, load_devices, main,
                         prepare_device, resolve_credential, status_label)


@pytest.fixture(autouse=True)
def isolate_environment(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    for key in ("USERNAME", "PASSWORD", "SECRET"):
        monkeypatch.delenv("NET_AUDITOR_" + key, raising=False)


@pytest.fixture
def run_audit(tmp_path):
    def run(scenario="pass", pretty=False):
        baseline = tmp_path / "baseline.cfg"
        baseline.write_text(DEMO_CONFIG, encoding="utf-8")
        auditor = NetworkAuditor(baseline=baseline, backups=tmp_path / "backups",
                                 results=tmp_path / "results.json",
                                 connector=lambda _: DemoSession(scenario), pretty=pretty)
        auditor.run([dict(name="lab-router", ip="192.0.2.1", username="dummy",
                          password="dummy", error_threshold=10,
                          expected_interfaces={"GigabitEthernet0/0": "up"},
                          ping_targets=["192.0.2.2"])])
        return auditor
    return run


@pytest.mark.parametrize("scenario,health,faults", [
    ("pass", "pass", {}),
    ("drift", "fail", {"compliance": "fail"}),
    ("interface_down", "fail", {"interfaces": "fail"}),
    ("high_errors", "warn", {"interface_errors": "warn"}),
    ("unreachable", "fail", {"reachability": "fail"}),
    ("all_faults", "fail", {"compliance": "fail", "interfaces": "fail",
                            "interface_errors": "warn", "reachability": "fail"}),
])
def test_scenarios(run_audit, scenario, health, faults):
    auditor = run_audit(scenario)
    assert auditor.summary()["health"] == health
    events = {event["check"]: event for event in auditor.events}
    assert len(events) == 6
    assert auditor.summary()["checks"] == {
        "pass": 6 - len(faults), "warn": list(faults.values()).count("warn"),
        "fail": list(faults.values()).count("fail")}
    assert {key: e["status"] for key, e in events.items() if e["status"] != "pass"} == faults
    if "compliance" in faults:
        delta = Path(events["compliance"]["diff_path"]).read_text()
        assert "- ip address 192.0.2.1 " in delta
        assert "+ ip address 192.0.2.99 " in delta
    if "interfaces" in faults:
        assert events["interfaces"]["interfaces"]["GigabitEthernet0/0"] == ("down", "down")
    if "interface_errors" in faults:
        assert events["interface_errors"]["high_errors"]["GigabitEthernet0/0"]["input"] == 142
    if "reachability" in faults:
        assert events["reachability"]["success_percent"] == 0


@pytest.mark.parametrize("format", ["md", "txt"])
@pytest.mark.parametrize("scenario", SCENARIOS)
def test_reports(run_audit, tmp_path, format, scenario):
    auditor = run_audit(scenario)
    # Exercise the persisted JSON schema, including tuples converted to lists.
    data = json.loads(auditor.results.read_text())
    path = generate_report(data, format, tmp_path / "reports")
    text = path.read_text(encoding="utf-8")
    assert path.suffix == "." + format
    assert "lab-router" in text
    assert data["updated_at"] in text
    assert "Overall Health: " + data["summary"]["health"].upper() in text
    assert "CHECKS BREAKDOWN" in text.upper()
    assert "FAILED/WARNING ITEMS" in text.upper()
    if scenario in ("drift", "all_faults"):
        assert "+ ip address 192.0.2.99 " in text
        assert ("```diff" in text) == (format == "md")
    if scenario in ("interface_down", "all_faults"):
        assert "down/down" in text
    if scenario in ("high_errors", "all_faults"):
        assert "input errors=142" in text
    if scenario in ("unreachable", "all_faults"):
        assert "192.0.2.2: 0% ping success" in text
    if scenario == "pass":
        assert "None. All checks passed." in text


def test_missing_diff_and_invalid_format(run_audit, tmp_path):
    auditor = run_audit("drift")
    next((tmp_path / "backups").glob("*.diff")).unlink()
    path = generate_report(auditor.audit_data(), reports_dir=tmp_path / "reports")
    assert "Unified diff unavailable" in path.read_text()
    with pytest.raises(ValueError):
        generate_report(auditor.audit_data(), "html", tmp_path)
    with pytest.raises(ValueError):
        DemoSession("unknown")


def test_pretty_and_json(run_audit, capsys):
    auditor = run_audit()
    lines = capsys.readouterr().out.splitlines()
    assert len(lines) == 6
    assert all(json.loads(line)["status"] == "pass" for line in lines)
    auditor = run_audit("high_errors", pretty=True)
    output = capsys.readouterr().out
    assert "[WARN]" in output
    assert "input errors=142" in output
    assert "\033[" not in output
    assert json.loads(auditor.results.read_text())["summary"]["health"] == "warn"
    assert "\033[31m" in status_label("fail", color=True)


SCRIPT = Path(__file__).resolve().parents[1] / "net_auditor.py"


@pytest.mark.parametrize("scenario,code", [("pass", 0), ("high_errors", 1), ("all_faults", 2)])
def test_cli_exports_and_exit_codes(tmp_path, scenario, code):
    process = subprocess.run([sys.executable, str(SCRIPT), "--demo", "--scenario", scenario,
                              "--export-report"], cwd=tmp_path, capture_output=True, text=True)
    assert process.returncode == code, process.stderr
    lines = [json.loads(line) for line in process.stdout.splitlines()]
    assert "summary" in lines[-1]
    assert (tmp_path / "audit_results.json").is_file()
    report = tmp_path / next(line["report_path"] for line in lines if "report_path" in line)
    assert report.is_file()
    if scenario == "all_faults":
        assert list((tmp_path / "backups").glob("*.diff"))
        assert "```diff" in report.read_text()


def test_cli_pretty_text_and_demo_compatibility(tmp_path):
    process = subprocess.run([sys.executable, str(SCRIPT), "--demo", "--pretty", "--export-report", "txt"],
                             cwd=tmp_path, capture_output=True, text=True)
    assert process.returncode == 0
    assert "Overall Health: [PASS]" in process.stdout
    assert "Status | Checks" in process.stdout
    assert list((tmp_path / "reports").glob("*.txt"))


def test_scenario_requires_demo(tmp_path):
    process = subprocess.run([sys.executable, str(SCRIPT), "--scenario", "drift"],
                             cwd=tmp_path, capture_output=True, text=True)
    assert process.returncode == 2
    assert "requires --demo" in process.stderr
    assert not (tmp_path / "audit_results.json").exists()


@pytest.fixture
def inventory(tmp_path, monkeypatch):
    monkeypatch.setenv("NET_AUDITOR_USERNAME", "test-user")
    monkeypatch.setenv("NET_AUDITOR_PASSWORD", "never-log-this-password")
    path = tmp_path / "inventory" / "devices.json"
    path.parent.mkdir()
    (path.parent / "baseline.cfg").write_text(DEMO_CONFIG)
    path.write_text(json.dumps([dict(name="lab", ip="192.0.2.1", baseline="baseline.cfg",
                                    ping_targets=["192.0.2.2"])]))
    return path


def test_env_precedence_and_optional_secret(monkeypatch):
    monkeypatch.setenv("NET_AUDITOR_USERNAME", "global")
    monkeypatch.setenv("PER_DEVICE", "specific")
    assert resolve_credential({}, "username") == "global"
    assert resolve_credential({"username_env": "PER_DEVICE"}, "username") == "specific"
    assert resolve_credential({}, "secret", required=False) == ""
    monkeypatch.setenv("NET_AUDITOR_SECRET", "enable-secret")
    assert resolve_credential({}, "secret", required=False) == "enable-secret"
    with pytest.raises(ValueError, match="Missing environment"):
        resolve_credential({"username_env": "UNSET_TEST_CREDENTIAL"}, "username")
    with pytest.raises(ValueError, match="Invalid environment"):
        resolve_credential({"username_env": ["invalid"]}, "username")


def test_json_loading_and_safe_options(inventory):
    device = load_devices(inventory)[0]
    options = prepare_device(device, from_file=True)
    assert options["host"] == "192.0.2.1"
    assert options["ssh_strict"] and options["system_host_keys"]
    assert options["password"] == "never-log-this-password"
    assert "baseline" not in options


@pytest.mark.parametrize("content", ["[]", "{}", "null", "invalid json"])
def test_bad_inventory(tmp_path, content):
    path = tmp_path / "devices.json"
    path.write_text(content)
    with pytest.raises(ValueError):
        load_devices(path)


def test_missing_inventory_has_setup_guidance(tmp_path, capsys):
    config = tmp_path / "missing" / "devices.json"
    connector = Mock()
    auditor = NetworkAuditor(config, connector=connector, dry_run=True)
    assert auditor.run()["health"] == "fail"
    connector.assert_not_called()
    event = auditor.events[0]
    assert event["path"] == str(config.resolve())
    assert "Copy devices.example.json" in event["message"]
    assert event["error_type"] == "FileNotFoundError"
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("change", [
    {"ip": "not-an-ip"}, {"ip": 123}, {"port": True}, {"port": 65536},
    {"timeout": float("nan")}, {"timeout": 0}, {"error_threshold": -1},
    {"device_type": "linux"}, {"ping_targets": "192.0.2.2"},
    {"ping_targets": [123]}, {"ping_targets": ["192.0.2.2; reboot"]},
    {"expected_interfaces": {"Gi0": "invalid"}}, {"baseline": []},
    {"ssh_strict": False}, {"password": "never-log-this-password"},
])
def test_device_validation(inventory, change):
    device = load_devices(inventory)[0] | change
    with pytest.raises(ValueError):
        prepare_device(device, from_file=True)


def test_dry_run_no_connections_or_writes(inventory, tmp_path, capsys):
    connector = Mock(side_effect=AssertionError("SSH must not be called"))
    auditor = NetworkAuditor(inventory, results=tmp_path / "results.json", connector=connector, dry_run=True)
    before = {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}
    assert auditor.run()["health"] == "pass"
    connector.assert_not_called()
    after = {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}
    assert before == after
    assert "never-log-this-password" not in capsys.readouterr().out


@pytest.mark.parametrize("problem", ["baseline", "empty_baseline", "password", "invalid_entry"])
def test_dry_run_validation_failures(inventory, problem, monkeypatch):
    if problem == "baseline":
        inventory.with_name("baseline.cfg").unlink()
    elif problem == "empty_baseline":
        inventory.with_name("baseline.cfg").write_text("")
    elif problem == "password":
        monkeypatch.delenv("NET_AUDITOR_PASSWORD")
    else:
        inventory.write_text('[null]')
    auditor = NetworkAuditor(inventory, dry_run=True, connector=Mock())
    assert auditor.run()["health"] == "fail"
    auditor.connector.assert_not_called()


@pytest.mark.parametrize("alias", ["--config", "--devices"])
def test_cli_dry_run(inventory, monkeypatch, capsys, alias):
    monkeypatch.setattr(sys, "argv", ["net_auditor.py", alias, str(inventory), "--dry-run"])
    assert main() == 0
    assert json.loads(capsys.readouterr().out.splitlines()[-1])["summary"]["health"] == "pass"
    assert not Path("audit_results.json").exists()


@pytest.mark.parametrize("args", [[], ["--dry-run", "--demo"],
    ["--dry-run", "--export-report"], ["--dry-run", "--allow-live"], ["--demo", "--allow-live"]])
def test_cli_guards(args, monkeypatch, tmp_path):
    monkeypatch.setattr(sys, "argv", ["net_auditor.py", *args])
    with pytest.raises(SystemExit) as error:
        main()
    assert error.value.code == 2
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("exception_name", ["NetmikoTimeoutException", "NetmikoAuthenticationException"])
def test_mocked_netmiko_batch_errors(inventory, tmp_path, monkeypatch, capsys, exception_name):
    error_type = type(exception_name, (Exception,), {})
    factory = Mock(side_effect=[error_type("never-log-this-password"), DemoSession()])
    monkeypatch.setitem(sys.modules, "netmiko", SimpleNamespace(ConnectHandler=factory))
    devices = load_devices(inventory)
    inventory.write_text(json.dumps(devices + [devices[0] | {"name": "second"}]))
    auditor = NetworkAuditor(inventory, backups=tmp_path / "backups", results=tmp_path / "results.json")
    assert auditor.run()["health"] == "fail"
    assert factory.call_count == 2
    assert auditor.events[0]["error_type"] == exception_name
    assert auditor.summary()["devices"]["second"] == "pass"
    assert "never-log-this-password" not in auditor.results.read_text()
    assert "never-log-this-password" not in capsys.readouterr().out


def test_allow_live_adapter_and_cleanup(inventory, monkeypatch, capsys):
    session = Mock(wraps=DemoSession())
    factory = Mock(return_value=session)
    monkeypatch.setitem(sys.modules, "netmiko", SimpleNamespace(ConnectHandler=factory))
    monkeypatch.setattr(sys, "argv", ["net_auditor.py", "--config", str(inventory), "--allow-live"])
    assert main() == 0
    factory.assert_called_once()
    session.disconnect.assert_called_once()
    assert factory.call_args.kwargs["ssh_strict"]


@pytest.mark.parametrize("output", ["% Invalid input detected", "", "% Authorization failed"])
def test_command_errors_continue(inventory, tmp_path, output):
    session = Mock(wraps=DemoSession())
    session.send_command.side_effect = lambda command, **kw: output if command == "show running-config" else DemoSession().send_command(command)
    auditor = NetworkAuditor(inventory, backups=tmp_path / "backups", results=tmp_path / "results.json",
                             connector=lambda _: session)
    assert auditor.run()["health"] == "fail"
    assert any(e["check"] == "reachability" and e["status"] == "pass" for e in auditor.events)
    session.disconnect.assert_called_once()


def test_missing_baseline_live_warns(inventory, tmp_path):
    inventory.with_name("baseline.cfg").unlink()
    auditor = NetworkAuditor(inventory, backups=tmp_path / "backups", results=tmp_path / "results.json",
                             connector=lambda _: DemoSession())
    assert auditor.run()["health"] == "warn"
    assert auditor.events[-1]["check"] == "reachability"
