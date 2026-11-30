# net-sentinel

A read-only network configuration and health auditor for Cisco IOS/IOS-XE labs.
It turns repeated manual checks into timestamped evidence: configuration backups,
approved-baseline diffs, interface status and error checks, and device-originated
pings. Run offline simulations first, then explicitly opt into SSH auditing.

## Quickstart

Requires Python 3.10+. Runtime dependencies and test dependencies are separate.

```powershell
python -m pip install -r requirements.txt
python net_auditor.py --demo
python net_auditor.py --demo --scenario all_faults --pretty --export-report
python net_auditor.py --demo --scenario drift --export-report txt
```

Demo mode never opens SSH. It uses dummy credentials and a temporary approved
baseline, preserving backups, diffs, and results after the run. It does not read
or overwrite your live baseline. No Netmiko installation is needed for demos.

| Scenario | Injected issue | Overall health / exit code |
| --- | --- | --- |
| `pass` (default) | Six passing checks | PASS / 0 |
| `drift` | Interface IP changed to 192.0.2.99 | FAIL / 2 |
| `interface_down` | GigabitEthernet0/0 down/down | FAIL / 2 |
| `high_errors` | 142 input and 27 output errors | WARN / 1 |
| `unreachable` | 0% ping success | FAIL / 2 |
| `all_faults` | All four issues | FAIL / 2 |

## Configure real devices

Copy `devices.example.json` to the ignored `devices.json`. Its addresses are
reserved documentation examples, not actual targets. Replace them with your lab
addresses and use the exact interface names returned by the device.

```json
[
  {
    "name": "lab-router",
    "ip": "192.0.2.1",
    "port": 22,
    "device_type": "cisco_ios",
    "username_env": "NET_AUDITOR_USERNAME",
    "password_env": "NET_AUDITOR_PASSWORD",
    "baseline": "baseline.cfg",
    "expected_interfaces": {"GigabitEthernet0/0": "up"},
    "error_threshold": 10,
    "ping_targets": ["192.0.2.2"]
  }
]
```

Use environment variables for credentials. JSON literal `username`, `password`,
and `secret` fields are rejected. If env references are omitted, the defaults
are `NET_AUDITOR_USERNAME`, `NET_AUDITOR_PASSWORD`, and optional
`NET_AUDITOR_SECRET`. Per-device references such as
`"password_env": "ROUTER_A_PASSWORD"` override those defaults; an explicitly
referenced but unset variable fails validation. Enable mode is used when a
nonempty secret is resolved. The script does not automatically load `.env` files.

```powershell
Copy-Item devices.example.json devices.json
$env:NET_AUDITOR_USERNAME = 'your-lab-user'
# Populate NET_AUDITOR_PASSWORD securely in your shell or secret manager.
# Set NET_AUDITOR_SECRET only when privileged EXEC mode is required.
python net_auditor.py --config devices.json --dry-run --pretty
python net_auditor.py --config devices.json --allow-live --pretty --export-report
```

Before live use, save an independently approved running configuration as
`baseline.cfg` and provision verified SSH keys in your user's `known_hosts`.
SSH host-key verification stays enabled. Devices must expose real SSH and
support IOS operational commands; a simulated CLI alone is insufficient.
Supported Netmiko profiles are `cisco_ios` and `cisco_xe`; no REST adapter is included.

`--dry-run` validates inventory structure, device settings, required credentials,
and readable nonempty baselines. It performs no network operations and writes
no results, backups, or reports. It does not prove SSH availability, host-key
trust, credentials accepted by the device, or command permissions. Missing or
empty baselines fail validation. During a live audit, they produce warnings and
other checks continue. Dry-run cannot be combined with `--demo`, `--allow-live`,
or `--export-report`.

Live CLI execution always requires `--allow-live`; invoking the script without
an execution mode exits before connecting or writing files. Library callers
explicitly invoking `NetworkAuditor.run()` control their own authorization.
Injected Python device dictionaries may still contain dummy/literal credentials
for compatibility with tests and integrations; JSON inventory files may not.

## Workflow and architecture

```text
JSON inventory -> shared validation + env resolution
                          |
                 dry-run: validation only
                          |
           --allow-live: connect_ssh / Netmiko
           --demo:       DemoSession scenario
                          |
         backup -> baseline diff -> interfaces -> errors -> pings
                          |
           JSON events + summary -> optional Markdown/text report
```

`NetworkAuditor` orchestrates independent device checks. Its injected `connector`
returns a `Session` interface (`send_command`, `enable`, `disconnect`), so tests
replace Netmiko without touching the network. `connect_ssh` lazily calls
`ConnectHandler` with allowlisted options. Connections always receive cleanup;
connection/authentication failures and command errors are recorded without
stopping the rest of the batch. Exception types are logged without third-party
exception text that might expose credentials.

The auditor never enters configuration mode or remediates devices. It uses
`show running-config`, `show ip interface brief`, `show interfaces`, and three
IPv4 ping probes. Unspecified interfaces are expected up/up unless administratively
disabled; explicit expectations also detect missing interfaces. Error thresholds
apply to cumulative counters, not rates. Missing counters warn, malformed command
output fails, partial ping success warns, and zero success fails. No ping targets
produces a warning. Configuration comparison removes IOS preambles, CRs, and
trailing whitespace; every remaining change fails compliance pending review.

## Options and artifacts

| Option | Default / behavior |
| --- | --- |
| `--config PATH` | `devices.json`; `--devices` remains an alias |
| `--baseline PATH` | `baseline.cfg`; overridden by each device's `baseline` |
| `--backups PATH` | `backups/`, timestamped `.cfg` and unified `.diff` files |
| `--results PATH` | `audit_results.json`, atomically checkpointed after events |
| `--pretty` | Readable findings and summary tables; color on terminals only |
| `--export-report [md\|txt]` | Unique file in `reports/`; defaults to Markdown |
| `--scenario NAME` | `pass`; fault scenarios require `--demo` |
| `--dry-run` | Validate local inputs only |
| `--allow-live` | Authorize real SSH connections |

Per-device baseline paths resolve relative to the inventory file; CLI paths
resolve relative to the working directory. Optional `timeout` defaults to 30
seconds (allowed range: greater than 0 through 600), and `port` defaults to 22.
Unknown inventory fields fail validation instead of being silently ignored.

Default stdout is JSONL, including the final summary and optional report-path
event. `--pretty` changes presentation only, retains JSON results on disk, uses
ASCII-safe `[PASS]` / `[WARN]` / `[FAIL]` labels, and respects `NO_COLOR`.
The worst check determines health: pass = exit 0, warn = 1, fail = 2;
interruption = 130. Dry-run health describes local validation, not device health.

Example JSONL excerpt:

```jsonl
{"timestamp":"2026-11-30T15:00:00+00:00","device":"lab-router","check":"reachability","status":"fail","message":"Device-originated ping completed","target":"192.0.2.2","success_percent":0}
{"summary":{"health":"fail","checks":{"pass":2,"warn":1,"fail":3},"devices":{"lab-router":"fail"}}}
```

Example Markdown report excerpt:

````markdown
## Executive Summary

Overall Health: FAIL

Timestamp: 2026-11-30T15:00:00+00:00

Device Hostname: lab-router

## Checks Breakdown

| Device Hostname | Check Name | Status | Details |
| --- | --- | --- | --- |
| lab-router | interfaces | FAIL | GigabitEthernet0/0: down/down, expected up |

## Configuration Drift

```diff
--- baseline
+++ running-config
@@ -1 +1 @@
- ip address 192.0.2.1 255.255.255.0
+ ip address 192.0.2.99 255.255.255.0
```

## Failed/Warning Items

- [FAIL] lab-router / reachability: 192.0.2.2: 0% ping success
````

`generate_report(audit_data, format="md", reports_dir=Path("reports"))` accepts
the JSON results schema and returns the output path. It reads trusted local
`diff_path` references and explicitly marks missing diff files. Full diffs are
kept out of ordinary stdout logs but included in exported reports.

Backups, diffs, and exported reports can contain secrets from device configs.
Files use private POSIX permissions; on Windows, restrict inherited directory
ACLs. Runtime artifacts and local credentials are ignored by Git. Reports and
backups accumulate; the JSON results file is replaced each run. Archive or prune
artifacts according to your retention needs, and use separate output paths for
concurrent runs.

## Tests

```powershell
python -m pip install -r requirements-dev.txt
python -m pytest -q
```

The pytest suite covers all scenarios and health rollups, baseline diffs,
report formats, pretty/JSON output, config and credential validation, dry-run
side effects, CLI guards, and mocked Netmiko timeout/auth/command failures.
Tests use temporary directories and never connect to real devices.
