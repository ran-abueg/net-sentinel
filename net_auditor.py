#!/usr/bin/env python3
"""Read-only IOS/IOS-XE network auditor. Python 3.10+; see README.md."""
from __future__ import annotations

import argparse
import difflib
import ipaddress
import json
import logging
import os
from pathlib import Path
import re
import sys
import tempfile
from datetime import datetime, timezone
from typing import Any, Callable, Protocol
from uuid import uuid4

SCENARIOS = ("pass", "drift", "interface_down", "high_errors", "unreachable", "all_faults")


def event_details(event: dict[str, Any]) -> str:
    """Describe findings consistently in terminal and exported reports."""
    details = [event["message"]]
    details.extend(event.get("problems", []))
    for interface, counters in event.get("high_errors", {}).items():
        values = ", ".join(f"{key} errors={value}" for key, value in counters.items())
        details.append(f"{interface}: {values} (threshold={event['threshold']})")
    for interface in event.get("unavailable_counters", []):
        details.append(f"{interface}: counters unavailable")
    if "target" in event:
        details.append(f"{event['target']}: {event['success_percent']}% ping success")
    for key in ("path", "diff_path", "error_type"):
        if key in event:
            details.append(f"{key}: {event[key]}")
    return "; ".join(details)


def terminal_text(value: str) -> str:
    """Keep untrusted device names/details on one line without control codes."""
    return "".join(char if char.isprintable() else " " for char in value)


def status_label(status: str, color: bool = False) -> str:
    label = f"[{status.upper()}]"
    if color:
        return f"\033[{ {'pass': 32, 'warn': 33, 'fail': 31}[status]}m{label}\033[0m"
    return label


class PrettyFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        event = json.loads(record.getMessage())
        color = sys.stdout.isatty() and "NO_COLOR" not in os.environ
        return (f"{status_label(event['status'], color)} "
                f"{terminal_text(event['device'])} | {event['check']} | "
                f"{terminal_text(event_details(event))}")


def print_summary(summary: dict[str, Any]) -> None:
    """Print an ASCII-safe summary table, optionally colored on a terminal."""
    color = sys.stdout.isatty() and "NO_COLOR" not in os.environ
    print(f"\nOverall Health: {status_label(summary['health'], color)}")
    print("Status | Checks\n-------+-------")
    for status, count in summary["checks"].items():
        print(f"{status.upper():6} | {count}")
    print("\nDevice Hostname | Health\n----------------+-------")
    for name, status in sorted(summary["devices"].items()):
        print(f"{terminal_text(name)} | {status_label(status, color)}")


def generate_report(audit_data: dict[str, Any], format: str = "md",
                    reports_dir: Path = Path("reports")) -> Path:
    """Write a private Markdown/text report; return its unique persistent path.

    Accept the same document stored in audit_results.json. Diff paths must refer
    to trusted local audit artifacts. Missing diff files are explicitly reported.
    """
    if format not in ("md", "txt"):
        raise ValueError("Report format must be md or txt")
    markdown = format == "md"

    def escape(value: Any) -> str:
        value = terminal_text(str(value))
        if markdown:
            for char in ("\\", "`", "*", "_", "[", "]", "<", ">", "|", "#"):
                value = value.replace(char, "\\" + char)
        return value

    def heading(text: str, level: int = 2) -> str:
        return "#" * level + " " + text if markdown else text.upper()

    summary = audit_data["summary"]
    events = audit_data["events"]
    lines = [heading("Network Audit Report", 1), "", heading("Executive Summary"), "",
             f"Overall Health: {summary['health'].upper()}", "",
             f"Timestamp: {escape(audit_data['updated_at'])}", "",
             "Device Hostname: " + (", ".join(escape(n) for n in sorted(summary["devices"])) or "None"), "",
             heading("Checks Breakdown"), ""]
    if markdown:
        lines += ["| Device Hostname | Check Name | Status | Details |",
                  "| --- | --- | --- | --- |"]
    else:
        lines += ["Device Hostname | Check Name | Status | Details", "-" * 70]
    for event in events:
        cells = (event["device"], event["check"], event["status"].upper(), event_details(event))
        row = " | ".join(escape(cell) for cell in cells)
        lines.append(f"| {row} |" if markdown else row)
    lines += ["", heading("Configuration Drift"), ""]
    drift_events = [event for event in events if "diff_path" in event]
    if not drift_events:
        lines.append("No configuration drift recorded. See checks above for compliance failures or skipped checks.")
    for event in drift_events:
        lines += [f"Device: {escape(event['device'])}", ""]
        try:
            delta = Path(event["diff_path"]).read_text(encoding="utf-8")
        except (OSError, UnicodeError):
            lines += [f"Unified diff unavailable: {escape(event['diff_path'])}", ""]
            continue
        if markdown:
            # A configuration can itself contain Markdown fences.
            fence = "`" * max(3, 1 + max((len(m[0]) for m in re.finditer(r"`+", delta)), default=0))
            lines += [fence + "diff", delta.rstrip("\n"), fence, ""]
        else:
            lines += ["--- Unified diff ---", delta.rstrip("\n"), "--- End diff ---", ""]
    lines += [heading("Failed/Warning Items"), ""]
    findings = [event for event in events if event["status"] in ("warn", "fail")]
    for event in findings:
        lines.append(f"- [{event['status'].upper()}] {escape(event['device'])} / "
                     f"{escape(event['check'])}: {escape(event_details(event))}")
    if not findings:
        lines.append("None. All checks passed.")
    name = re.sub(r"[^a-zA-Z0-9_-]", "_", str(audit_data.get("run_id", "audit")))[:100]
    path = Path(reports_dir) / f"audit-{name}-{uuid4().hex[:8]}.{format}"
    private_write(path, "\n".join(lines) + "\n")
    return path


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def private_write(path: Path, content: str) -> None:
    """Atomically replace a file, with owner-only POSIX permissions."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, temporary = tempfile.mkstemp(dir=path.parent, prefix=".audit-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


class Session(Protocol):
    def send_command(self, command_string: str, **kwargs: Any) -> str: ...
    def enable(self) -> Any: ...
    def disconnect(self) -> Any: ...


def connect_ssh(options: dict[str, Any]) -> Session:
    """Import Netmiko lazily so demo/testing requires no third-party packages."""
    from netmiko import ConnectHandler
    return ConnectHandler(**options)


def normalized_config(text: str) -> str:
    """Remove IOS command preambles only; preserve configuration statements."""
    lines = text.replace("\r", "").splitlines()
    while lines and (not lines[0].strip() or re.fullmatch(
        r"(?:Building configuration\.\.\.|Current configuration\s*:\s*\d+ bytes)",
        lines[0].strip(),
    )):
        lines.pop(0)
    return "\n".join(line.rstrip() for line in lines).strip("\n") + "\n"


def parse_interfaces(text: str) -> dict[str, tuple[str, str]]:
    """Parse IOS show ip interface brief, retaining multiword admin status."""
    rows = {}
    for line in text.splitlines():
        match = re.match(r"^(\S+)\s+\S+\s+(?:YES|NO)\s+\S+\s+(.+?)\s+(up|down)\s*$", line.strip(), re.I)
        if match:
            rows[match[1]] = (match[2].lower(), match[3].lower())
    if not rows:
        raise ValueError("No recognizable interface rows")
    return rows


def parse_errors(text: str) -> dict[str, dict[str, int]]:
    """Extract cumulative input/output error counters from IOS show interfaces."""
    rows: dict[str, dict[str, int]] = {}
    current = None
    for line in text.splitlines():
        header = re.match(r"^(\S+) is .+, line protocol is .+", line)
        if header:
            current = header[1]
            rows[current] = {}
        if current:
            for match in re.finditer(r"(\d+) (input|output) errors", line):
                rows[current][match[2]] = int(match[1])
    if not rows or not any(rows.values()):
        raise ValueError("No recognizable interface error counters")
    return rows


def resolve_credential(device: dict[str, Any], key: str, required: bool = True) -> str:
    """Resolve explicit env references, injected API literals, then global env."""
    if key + "_env" in device:
        reference = device[key + "_env"]
        if not isinstance(reference, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", reference):
            raise ValueError(f"Invalid environment reference for {key}")
        value = os.environ.get(reference)
        if not value:
            raise ValueError(f"Missing environment variable for {key}")
    else:
        value = device.get(key, os.environ.get(f"NET_AUDITOR_{key.upper()}", ""))
    if not isinstance(value, str) or (required and not value):
        raise ValueError(f"Missing or invalid {key}")
    return value


def load_devices(path: Path) -> list[Any]:
    """Load a nonempty inventory; individual invalid entries remain isolated."""
    devices = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(devices, list) or not devices:
        raise ValueError("Config must be a nonempty JSON array")
    return devices


def prepare_device(device: dict[str, Any], *, from_file: bool = False) -> dict[str, Any]:
    """Validate the IOS profile and build an allowlisted SSH options dictionary."""
    allowed = {"name", "ip", "port", "device_type", "timeout", "error_threshold",
               "expected_interfaces", "ping_targets", "baseline", "username_env",
               "password_env", "secret_env", "username", "password", "secret"}
    if device.keys() - allowed:
        raise ValueError("Unknown device fields")
    if from_file and any(key in device for key in ("username", "password", "secret")):
        raise ValueError("JSON credentials must use environment variables")
    if not isinstance(device.get("ip"), str):
        raise ValueError("ip must be an IP address string")
    address = str(ipaddress.ip_address(device["ip"]))
    for key in ("name", "baseline"):
        if key in device and (not isinstance(device[key], str) or not device[key].strip()):
            raise ValueError(f"Invalid {key}")
    port, timeout = device.get("port", 22), device.get("timeout", 30)
    threshold = device.get("error_threshold", 0)
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("Invalid port")
    if type(timeout) not in (int, float) or not 0 < timeout <= 600:
        raise ValueError("Invalid timeout")
    if type(threshold) is not int or threshold < 0:
        raise ValueError("Invalid error threshold")
    device_type = device.get("device_type", "cisco_ios")
    if device_type not in ("cisco_ios", "cisco_xe"):
        raise ValueError("Only cisco_ios and cisco_xe are supported")
    expectations = device.get("expected_interfaces", {})
    if not isinstance(expectations, dict) or any(
        not isinstance(k, str) or not k or v not in ("up", "down", "administratively down")
        for k, v in expectations.items()
    ):
        raise ValueError("Invalid interface expectations")
    targets = device.get("ping_targets", [])
    if not isinstance(targets, list) or any(not isinstance(t, str) for t in targets):
        raise ValueError("ping_targets must be an array of IPv4 strings")
    for target in targets:
        ipaddress.IPv4Address(target)
    return dict(host=address, port=port, device_type=device_type,
                username=resolve_credential(device, "username"),
                password=resolve_credential(device, "password"),
                secret=resolve_credential(device, "secret", required=False),
                conn_timeout=timeout, auth_timeout=timeout, banner_timeout=timeout,
                ssh_strict=True, system_host_keys=True)


class NetworkAuditor:
    """Audit devices independently; never enter configuration mode or remediate."""

    def __init__(self, devices_file: Path = Path("devices.json"),
                 baseline: Path = Path("baseline.cfg"), backups: Path = Path("backups"),
                 results: Path = Path("audit_results.json"),
                 connector: Callable[[dict[str, Any]], Session] = connect_ssh,
                 pretty: bool = False, dry_run: bool = False) -> None:
        self.devices_file, self.baseline = devices_file, baseline
        self.backups, self.results, self.connector = backups, results, connector
        self.dry_run = dry_run
        self.run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ") + "-" + uuid4().hex[:8]
        self.events: list[dict[str, Any]] = []
        self.logger = logging.getLogger(f"net_auditor.{self.run_id}")
        self.logger.setLevel(logging.INFO)
        self.logger.propagate = False
        handler = logging.StreamHandler(sys.stdout)
        handler.setFormatter(PrettyFormatter() if pretty else logging.Formatter("%(message)s"))
        self.logger.addHandler(handler)

    def record(self, device: str, check: str, status: str, message: str,
               **details: Any) -> None:
        """Emit structured events to stdout and checkpoint a valid JSON report."""
        event = dict(timestamp=utc_now(), device=device, check=check,
                     status=status, message=message, **details)
        self.events.append(event)
        self.logger.log({"pass": logging.INFO, "warn": logging.WARNING,
                         "fail": logging.ERROR}[status], json.dumps(event))
        self.save_report()

    def summary(self) -> dict[str, Any]:
        """Worst check wins; warnings and incomplete checks cannot yield pass."""
        counts = {s: sum(e["status"] == s for e in self.events) for s in ("pass", "warn", "fail")}
        status = "fail" if counts["fail"] else "warn" if counts["warn"] or not self.events else "pass"
        devices = {name: max((e["status"] for e in self.events if e["device"] == name),
                            key={"pass": 0, "warn": 1, "fail": 2}.get)
                   for name in {e["device"] for e in self.events} if name != "audit"}
        return {"health": status, "checks": counts, "devices": devices}

    def audit_data(self) -> dict[str, Any]:
        """Return a JSON-compatible snapshot for persistence and report export."""
        return dict(run_id=self.run_id, updated_at=utc_now(),
                    summary=self.summary(), events=self.events)

    def save_report(self) -> None:
        if not self.dry_run:
            private_write(self.results, json.dumps(self.audit_data(), indent=2) + "\n")

    def baseline_path(self, device: dict[str, Any]) -> Path:
        """Per-device relative paths are anchored at the inventory directory."""
        if "baseline" not in device:
            return self.baseline
        path = Path(device["baseline"])
        return path if path.is_absolute() else self.devices_file.parent / path

    def validate_device(self, device: dict[str, Any], index: int, from_file: bool) -> None:
        """Validate without importing Netmiko, opening SSH, or writing artifacts."""
        name = str(device.get("name", device.get("ip", f"device-{index}")))
        try:
            prepare_device(device, from_file=from_file)
            self.record(name, "validation", "pass", "Device settings and credentials validated; no SSH attempted")
        except (ValueError, TypeError) as exc:
            self.record(name, "validation", "fail", str(exc), error_type=type(exc).__name__)
        try:
            baseline = self.baseline_path(device)
            if not baseline.read_text(encoding="utf-8").strip():
                raise ValueError("Baseline is empty")
            self.record(name, "baseline_validation", "pass", "Baseline is readable and nonempty")
        except (OSError, ValueError, TypeError) as exc:
            self.record(name, "baseline_validation", "fail", "Baseline is missing, unreadable, or empty",
                        error_type=type(exc).__name__)

    def command(self, session: Session, command: str, timeout: float) -> str:
        output = session.send_command(command, read_timeout=timeout)
        if not isinstance(output, str) or not output.strip():
            raise ValueError("Empty or nontext command output")
        if re.search(r"^\s*%\s*(?:Invalid|Error|Incomplete|Ambiguous|Authorization|Access denied)", output, re.M | re.I):
            raise ValueError("Device rejected operational command")
        return output

    def guarded(self, name: str, check: str, action: Callable[[], None]) -> None:
        try:
            action()
        except Exception as exc:
            # Third-party exceptions may contain credentials or command output.
            self.record(name, check, "fail", "Check failed; remaining checks will continue",
                        error_type=type(exc).__name__)

    def audit_device(self, device: dict[str, Any], index: int) -> None:
        """Connect once, isolate checks, and always close the SSH session."""
        name = str(device.get("name", device.get("ip", f"device-{index}")))
        session = None
        try:
            options = prepare_device(device)
            timeout = device.get("timeout", 30)
            threshold = device.get("error_threshold", 0)
            expectations = device.get("expected_interfaces", {})
            targets = device.get("ping_targets", [])
            session = self.connector(options)
            if options["secret"]:
                session.enable()
            self.record(name, "connection", "pass", "SSH connection established")
            safe_name = re.sub(r"[^a-zA-Z0-9_.-]", "_", name)[:80]
            prefix = self.backups / f"{safe_name}-{index}-{self.run_id}"
            running: list[str] = []

            def backup() -> None:
                config = self.command(session, "show running-config", timeout)
                running.append(config)
                path = Path(str(prefix) + ".cfg")
                private_write(path, config)
                self.record(name, "backup", "pass", "Running configuration saved", path=str(path))

            def compliance() -> None:
                if not running:
                    self.record(name, "compliance", "fail", "No running configuration available")
                    return
                baseline = self.baseline_path(device)
                try:
                    expected = baseline.read_text(encoding="utf-8")
                except FileNotFoundError:
                    self.record(name, "compliance", "warn", "Baseline missing; compliance not evaluated", path=str(baseline))
                    return
                if not expected.strip():
                    self.record(name, "compliance", "warn", "Baseline empty; compliance not evaluated")
                    return
                delta = "".join(difflib.unified_diff(normalized_config(expected).splitlines(True),
                                                   normalized_config(running[0]).splitlines(True),
                                                   fromfile="baseline", tofile="running-config"))
                if delta:
                    path = Path(str(prefix) + ".diff")
                    private_write(path, delta)
                    self.record(name, "compliance", "fail", "Configuration differs from approved baseline",
                                diff_path=str(path), changed_lines=sum(line.startswith(("+", "-")) and not line.startswith(("+++", "---")) for line in delta.splitlines()))
                else:
                    self.record(name, "compliance", "pass", "Configuration matches baseline")

            def interfaces() -> None:
                rows = parse_interfaces(self.command(session, "show ip interface brief", timeout))
                problems = []
                for interface in expectations.keys() - rows.keys():
                    problems.append(f"{interface}: expected interface is missing")
                for interface, (status, protocol) in rows.items():
                    expected = expectations.get(interface)
                    if expected is None and status == "administratively down":
                        continue
                    expected = expected or "up"
                    valid = (status == "up" and protocol == "up") if expected == "up" else (
                        status == expected and protocol == "down")
                    if not valid:
                        problems.append(f"{interface}: {status}/{protocol}, expected {expected}")
                self.record(name, "interfaces", "fail" if problems else "pass",
                            "Interface status evaluated", problems=problems, interfaces=rows)

            def errors() -> None:
                rows = parse_errors(self.command(session, "show interfaces", timeout))
                high = {key: value for key, value in rows.items() if any(n > threshold for n in value.values())}
                incomplete = [key for key, value in rows.items() if set(value) != {"input", "output"}]
                self.record(name, "interface_errors", "warn" if high or incomplete else "pass",
                            "Cumulative error counters evaluated", threshold=threshold,
                            high_errors=high, unavailable_counters=incomplete, counters=rows)

            self.guarded(name, "backup", backup)
            self.guarded(name, "compliance", compliance)
            self.guarded(name, "interfaces", interfaces)
            self.guarded(name, "interface_errors", errors)
            if not targets:
                self.record(name, "reachability", "warn", "No ping targets configured; reachability not evaluated")
            for target in targets:
                def ping(target: str = target) -> None:
                    output = self.command(session, f"ping {target} repeat 3 timeout 2", timeout)
                    match = re.search(r"Success rate is (\d+) percent", output)
                    if not match or not 0 <= int(match[1]) <= 100:
                        raise ValueError("Unrecognized ping response")
                    rate = int(match[1])
                    self.record(name, "reachability", "pass" if rate == 100 else "fail" if rate == 0 else "warn",
                                "Device-originated ping completed", target=target, success_percent=rate)
                self.guarded(name, "reachability", ping)
        except Exception as exc:
            self.record(name, "device", "fail", "Device setup or connection failed",
                        error_type=type(exc).__name__)
        finally:
            if session is not None:
                try:
                    session.disconnect()
                except Exception as exc:
                    self.record(name, "disconnect", "warn", "Session cleanup failed", error_type=type(exc).__name__)

    def run(self, devices: list[dict[str, Any]] | None = None) -> dict[str, Any]:
        """Load targets and audit sequentially, preserving results after each check."""
        self.events.clear()
        from_file = devices is None
        try:
            if devices is None:
                devices = load_devices(self.devices_file)
            if not isinstance(devices, list) or not devices:
                raise ValueError("devices.json must contain a nonempty array")
        except FileNotFoundError:
            self.record("audit", "inventory", "fail",
                        "Config file not found. Copy devices.example.json to this path, then edit your lab targets and set credential environment variables",
                        path=str(self.devices_file.resolve()), error_type="FileNotFoundError")
            return self.summary()
        except (OSError, ValueError) as exc:
            self.record("audit", "inventory", "fail", "Cannot load nonempty device inventory", error_type=type(exc).__name__)
            return self.summary()
        for index, device in enumerate(devices, 1):
            if not isinstance(device, dict):
                self.record(f"device-{index}", "inventory", "fail", "Device entry must be an object")
                continue
            if self.dry_run:
                self.validate_device(device, index, from_file)
                continue
            if from_file:
                try:
                    prepare_device(device, from_file=True)
                except (ValueError, TypeError) as exc:
                    self.record(str(device.get("name", f"device-{index}")), "validation", "fail",
                                str(exc), error_type=type(exc).__name__)
                    continue
            self.audit_device(device, index)
        self.save_report()
        return self.summary()


DEMO_CONFIG = "hostname lab-router\ninterface GigabitEthernet0/0\n ip address 192.0.2.1 255.255.255.0\n no shutdown\nend\n"


class DemoSession:
    """Deterministic offline dummy device; never opens a network connection."""
    def __init__(self, scenario: str = "pass") -> None:
        if scenario not in SCENARIOS:
            raise ValueError(f"Unknown demo scenario: {scenario}")
        self.scenario = scenario

    def enable(self) -> None:
        pass

    def disconnect(self) -> None:
        pass

    def send_command(self, command_string: str, **kwargs: Any) -> str:
        def fault(name: str) -> bool:
            return self.scenario in (name, "all_faults")

        address = "192.0.2.99" if fault("drift") else "192.0.2.1"
        status = "down" if fault("interface_down") else "up"
        input_errors, output_errors = (142, 27) if fault("high_errors") else (0, 0)
        responses = {"show running-config": DEMO_CONFIG.replace("192.0.2.1 ", address + " "),
                     "show ip interface brief": f"Interface IP-Address OK? Method Status Protocol\nGigabitEthernet0/0 {address} YES manual {status} {status}\n",
                     "show interfaces": f"GigabitEthernet0/0 is {status}, line protocol is {status}\n  {input_errors} input errors, 0 CRC\n  {output_errors} output errors, 0 collisions\n"}
        if command_string.startswith("ping "):
            return "Success rate is 0 percent (0/3)" if fault("unreachable") else "Success rate is 100 percent (3/3)"
        return responses[command_string]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", "--devices", dest="devices", type=Path, default=Path("devices.json"))
    parser.add_argument("--baseline", type=Path, default=Path("baseline.cfg"))
    parser.add_argument("--backups", type=Path, default=Path("backups"))
    parser.add_argument("--results", type=Path, default=Path("audit_results.json"))
    parser.add_argument("--demo", action="store_true", help="Run an offline dummy device and retain audit artifacts")
    parser.add_argument("--scenario", choices=SCENARIOS, default="pass", help="Demo scenario (requires --demo)")
    parser.add_argument("--export-report", nargs="?", choices=("md", "txt"), const="md",
                        help="Export a human-readable report (default: md)")
    parser.add_argument("--pretty", action="store_true", help="Show formatted terminal output instead of JSONL")
    parser.add_argument("--dry-run", action="store_true", help="Validate local configuration only; no SSH or artifact writes")
    parser.add_argument("--allow-live", action="store_true", help="Explicitly authorize real SSH connections")
    args = parser.parse_args()
    if not args.demo and args.scenario != "pass":
        parser.error("--scenario requires --demo")
    if args.dry_run and (args.demo or args.export_report or args.allow_live):
        parser.error("--dry-run cannot be combined with --demo, --export-report, or --allow-live")
    if args.demo and args.allow_live:
        parser.error("--demo cannot be combined with --allow-live")
    if not (args.demo or args.dry_run or args.allow_live):
        parser.error("Real-device execution requires --allow-live; use --dry-run to validate first")
    try:
        if args.demo:
            with tempfile.TemporaryDirectory(prefix="net-auditor-demo-") as directory:
                root = Path(directory)
                private_write(root / "baseline.cfg", DEMO_CONFIG)
                auditor = NetworkAuditor(baseline=root / "baseline.cfg", backups=args.backups,
                                         results=args.results, connector=lambda _: DemoSession(args.scenario),
                                         pretty=args.pretty)
                summary = auditor.run([dict(name="lab-router", ip="192.0.2.1", port=22,
                                            username="dummy", password="dummy", secret="", device_type="cisco_ios",
                                            expected_interfaces={"GigabitEthernet0/0": "up"}, ping_targets=["192.0.2.2"])])
        else:
            auditor = NetworkAuditor(args.devices, args.baseline, args.backups, args.results,
                                     pretty=args.pretty, dry_run=args.dry_run)
            summary = auditor.run()
        if args.export_report:
            path = generate_report(auditor.audit_data(), args.export_report)
            print(f"Report saved: {path}" if args.pretty else json.dumps({"report_path": str(path)}))
        if args.pretty:
            print_summary(summary)
        else:
            print(json.dumps({"summary": summary}))
        return {"pass": 0, "warn": 1, "fail": 2}[summary["health"]]
    except KeyboardInterrupt:
        print("Audit interrupted; completed checks remain in the results file.", file=sys.stderr)
        return 130
    except OSError as exc:
        print(f"Cannot persist audit artifacts: {type(exc).__name__}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
