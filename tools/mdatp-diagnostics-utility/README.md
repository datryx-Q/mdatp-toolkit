# mdatp-diagnostics-utility

A Python-based diagnostic and triage utility for Microsoft Defender for
Endpoint (MDE) on Linux. It collects endpoint health, service,
connectivity, subsystem, `fapolicyd`, and log information; presents a
console summary; and writes a structured JSON report.

**Project status: initial implementation / review required**

This README describes the current script supplied for this tool. The
implementation has not been validated across supported Linux
distributions or MDE versions. In particular, automated `fapolicyd`
remediation should be treated as experimental and should not be used
on production systems until the safety issues described below have
been addressed and tested.

## Overview

The utility is intended to help Linux administrators investigate common
MDE deployment and runtime problems, including:

-   MDE service availability and reported agent health
-   Device onboarding and license indicators exposed by `mdatp health`
-   Real-time protection and security intelligence status
-   MDE connectivity test results, proxy configuration, and a TLS
    certificate issuer probe
-   Audit subsystem and `fapolicyd` status
-   Fanotify denial indicators
-   Selected MDE log patterns and crash dump counts
-   Suggested manual remediation steps, with an optional
    automated-remediation mode

The tool produces two outputs:

1.  A human-readable diagnostic summary in the terminal.
2.  A JSON report containing the collected results and remediation
    summary.

## Repository location

The proposed repository location is:

``` text
tools/
└── mdatp-diagnostics-utility/
    ├── README.md
    └── mdatp-diagnostics.py
```

Adjust the script filename in the commands below if the entry-point
filename in the repository differs.

## Requirements

The current implementation uses Python's standard library and invokes
operating-system and MDE command-line utilities.

-   Python 3
-   Microsoft Defender for Endpoint for Linux installed
-   systemd
-   Root privileges (required by the current script before it runs any
    checks)
-   Relevant commands available on the host, as applicable:
    -   `mdatp`
    -   `systemctl`
    -   `auditctl`
    -   `ausearch`
    -   `fapolicyd` and `fapolicyd-cli`
    -   `fagenrules`
    -   `which`

The script is Linux-specific. Its checks and paths are not intended for
Windows or macOS.

## Usage

Run the utility from the tool directory.

### Check-only mode (default)

The default behavior is diagnostic collection and manual remediation
guidance. It does not intentionally apply the automated fixes.

``` bash
sudo python3 mdatp-diagnostics.py
```

The `--check-only` flag can be used to make the intended mode explicit:

``` bash
sudo python3 mdatp-diagnostics.py --check-only
```

### Write the JSON report to a specific path

``` bash
sudo python3 mdatp-diagnostics.py \
  --json-out /tmp/mdatp-diagnostics-report.json
```

The default report path is:

``` text
/var/log/mdatp_utility_report.json
```

### Automated remediation mode

``` bash
sudo python3 mdatp-diagnostics.py --auto-remediate
```

**Warning:** Do not use this mode on production systems without
reviewing the script and testing it in a representative non-production
environment first. The current automated remediation code can change
service state, update Defender settings and definitions, adjust the
audit backlog setting, and write a `fapolicyd` rules file. The current
`fapolicyd` implementation overwrites
`/etc/fapolicyd/rules.d/70-mdatp.rules` if it already exists, does not
verify the success of each command, and reports success without
confirming that the resulting policy is active. These behaviors must be
corrected before this mode is considered production-safe.

If both `--auto-remediate` and `--check-only` are supplied, the current
implementation gives precedence to check-only behavior.

## Diagnostic coverage

The following describes what the current script attempts to inspect.
Exact results depend on the installed MDE version, Linux distribution,
permissions, and available commands.

  -----------------------------------------------------------------------
  Area                                Current checks
  ----------------------------------- -----------------------------------
  MDE service                         Uses `systemctl show` to read the
                                      `mdatp` service active state and
                                      substate

  Agent health and onboarding         Parses selected key/value output
                                      from `mdatp health`, including
                                      organization ID, `licensed`,
                                      `healthy`, health issues,
                                      conflicting applications, and
                                      passive mode

  Real-time protection                Reads the reported real-time
                                      protection setting and whether it
                                      appears to be managed

  Security intelligence               Reads `definitions_status` and
                                      `definitions_updated`, then
                                      attempts to calculate the age of
                                      the reported update

  Connectivity                        Runs `mdatp connectivity test` and
                                      extracts endpoint URLs that appear
                                      to fail

  Cloud environment                   Looks for a limited set of US
                                      Government cloud identifiers in
                                      connectivity output

  Proxy                               Reads `mdatp config proxy` or the
                                      `HTTPS_PROXY` environment variable,
                                      then attempts a TCP connection to
                                      the proxy host

  TLS issuer                          Opens a direct TLS connection to a
                                      selected Microsoft telemetry
                                      hostname and records the
                                      certificate issuer common name

  Audit subsystem                     Reads selected values from
                                      `auditctl -s` and flags a threshold
                                      condition

  `fapolicyd`                         Checks whether the executable is
                                      present, whether the service is
                                      active, and whether a rules file
                                      contains MDE path and allow-rule
                                      text

  Fanotify                            Searches recent
                                      `ausearch -m FANOTIFY` output for
                                      `wdavdaemon`

  Disk space                          Reads available space for
                                      `/var/opt/microsoft/mdatp`, falling
                                      back to `/var` if the MDE data
                                      directory is absent

  MDE logs                            Scans selected log files in
                                      `/var/log/microsoft/mdatp/` for
                                      predefined error patterns

  Crash dumps                         Counts `*.dmp` files in
                                      `/var/opt/microsoft/mdatp/crash`

  Rotated logs                        Flags the rotated-log directory
                                      when it contains more than 15
                                      entries
  -----------------------------------------------------------------------

### Log files currently inspected

The script looks for the following files under
`/var/log/microsoft/mdatp/`:

-   `install.log`
-   `microsoft_defender_core_err.log`
-   `microsoft_defender_enterprise_err.log`
-   `microsoft_defender_mplog.log`
-   `microsoft_defender_diagnostic_err.log`

For each existing file, it searches the last 1,500 lines for a small set
of predefined regular-expression patterns. It also counts crash dump
files in `/var/opt/microsoft/mdatp/crash/` and checks the number of
entries in `/var/log/microsoft/mdatp/rotated/`.

A missing log directory is reported as absent. A missing individual log
file produces no matches for that category.

## Remediation behavior

In check-only mode, the utility generates suggested commands for
selected findings. These are guidance only; an administrator should
review the host configuration and organizational policy before running
them.

When `--auto-remediate` is enabled, the current implementation attempts
the following actions for detected conditions:

  -----------------------------------------------------------------------------------------
  Condition                           Current automated action
  ----------------------------------- -----------------------------------------------------
  MDE service not active              Stops and starts the `mdatp` service, then checks
                                      whether it is active

  Definitions not reported as current Runs `mdatp definitions update`

  Real-time protection reported       Runs
  disabled and not managed            `mdatp config real-time-protection --value enabled`

  `fapolicyd` rules missing or        Writes an MDE rules file, adds the `wdavdaemon` path
  fanotify denials found              to the trust database, updates/reloads `fapolicyd`,
                                      and restarts `fapolicyd` and MDE

  Audit backlog threshold exceeded    Runs `auditctl -b 8192`
  -----------------------------------------------------------------------------------------

Device onboarding and license allocation are presented as manual
actions; the script does not automatically onboard a device or assign a
license.

### Important remediation limitations

The current implementation is an initial prototype, not a hardened
remediation framework.

-   The `fapolicyd` remediation writes directly to `70-mdatp.rules` and
    can overwrite an existing file.
-   Existing rule ordering and policy interactions are not validated.
-   The return codes from several `fapolicyd` and service commands are
    not checked.
-   The script does not consistently perform post-remediation health
    verification.
-   A successful command return code does not necessarily prove that the
    intended security state was achieved.
-   The audit backlog remediation uses a fixed value and does not
    inspect the host's full audit configuration.
-   Some missing or unparseable `mdatp health` values can be interpreted
    as false or stale rather than unknown.
-   Managed policy may prevent local changes to Defender configuration.

For these reasons, keep automated remediation disabled until these
issues have been resolved.

## JSON report

The JSON report is intended for troubleshooting records, comparison, and
possible downstream automation. Its top-level structure is:

``` json
{
  "timestamp": "...",
  "metadata": {},
  "pre_checks": {},
  "network_and_cloud": {},
  "subsystem_and_trust": {},
  "log_triage": {},
  "remediation_summary": {}
}
```

The report includes the collection timestamp, hostname, kernel release,
remediation mode, and the results returned by each diagnostic phase.

The default output is `/var/log/mdatp_utility_report.json`. Use
`--json-out` to select another location. Ensure the destination
directory exists and restrict access to reports according to your
organization's security and data-handling requirements. Reports can
reveal hostnames, endpoint configuration, network details, and security
events.

## Operational and security considerations

-   Run first in check-only mode and review the report before taking
    action.
-   Test against the specific MDE package version and Linux
    distributions used in your environment.
-   Review all proposed commands against local change-control
    requirements.
-   Do not copy generated `fapolicyd` rules into production without
    validating syntax, ordering, trust-database behavior, and the impact
    on existing policy.
-   Review proxy and TLS results in the context of your network
    architecture. A certificate issuer name alone is not definitive
    proof of TLS interception.
-   Protect JSON reports as operational security data. Do not publish
    unredacted reports in public issue trackers.
-   The script currently requires root even for checks that could
    potentially run without elevated privileges.
-   The script's output is diagnostic evidence, not a definitive
    Microsoft support determination or a substitute for the official MDE
    client analyzer and product documentation.

## Known limitations

The current implementation has several areas that need additional
engineering and validation:

1.  **Health parsing:** It parses human-readable `mdatp health` output
    rather than consuming a guaranteed structured format. Output changes
    and array formatting may affect results. Missing fields may be
    treated as negative findings.
2.  **Connectivity and proxy behavior:** The MDE connectivity test is
    used as the primary endpoint test. The separate proxy reachability
    and TLS probes use direct socket connections and may not follow the
    configured proxy path.
3.  **Cloud identification:** Government cloud detection is based on a
    limited set of string matches and does not distinguish all
    government cloud environments.
4.  **TLS interpretation:** The issuer common-name heuristic can produce
    false positives or false negatives and should not be treated as a
    conclusive interception test.
5.  **Audit backlog:** The current check uses a limited threshold
    comparison and does not fully evaluate backlog utilization, lost
    events, or the configured limit.
6.  **`fapolicyd` validation:** The current check searches for text
    containing an MDE path and `allow`; it does not parse and validate
    the effective compiled policy or rule precedence.
7.  **Log scanning:** The script reads each file into memory before
    selecting the last 1,500 lines. Pattern coverage is limited to the
    listed files and expressions.
8.  **Error handling:** Some command failures and file-read errors are
    suppressed or represented as defaults, which can make an unavailable
    check look like a passing or failing check.
9.  **Testing:** The implementation has not yet been validated through
    automated unit tests or a distribution/version compatibility matrix.

## Troubleshooting

### `mdatp` command not found

Confirm that Microsoft Defender for Endpoint is installed and that the
`mdatp` executable is available in the execution environment's `PATH`.

``` bash
command -v mdatp
mdatp health
```

### The utility reports that the device is not onboarded

Review the raw MDE health output and confirm the organization ID:

``` bash
mdatp health
mdatp health --field org_id
```

Do not run an onboarding package unless it was obtained for the correct
tenant and approved for the device.

### Connectivity checks fail

Run the MDE connectivity test directly and review the endpoint-level
output:

``` bash
mdatp connectivity test
mdatp config proxy
```

Validate DNS, firewall egress, proxy policy, TLS inspection exceptions,
and the required endpoints for the tenant's cloud environment.

### `fapolicyd` findings are reported

Inspect the active configuration and recent denials before changing
rules:

``` bash
systemctl status fapolicyd
ls -l /etc/fapolicyd/rules.d/
fapolicyd-cli --list
ausearch -m FANOTIFY -ts recent
```

Validate any proposed changes against the existing ruleset and your
distribution's `fapolicyd` documentation.

### Review MDE service logs

``` bash
systemctl status mdatp
journalctl -u mdatp --since "1 hour ago"
```

## Contributing

Contributions are welcome. Please include:

-   A clear description of the problem or enhancement.
-   The Linux distribution and version, MDE package version, and
    relevant command output (redacted as needed).
-   Reproducible test cases or fixtures for parser and diagnostic
    changes.
-   Tests for new remediation logic, including failure paths.
-   Documentation updates for new checks, command-line options, and
    report fields.

Do not submit tenant identifiers, credentials, tokens, private endpoint
details, or unredacted security logs.

## License

This project is licensed under the Apache License 2.0. See the
repository's `LICENSE` file for the full license text.
