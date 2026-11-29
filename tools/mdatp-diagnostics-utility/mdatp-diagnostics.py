#!/usr/bin/env python3
"""
MDATP fapolicyd Diagnostic & Remediation Tool
=============================================
Purpose:
  Automates the inspection of `fapolicyd` (File Access Policy Daemon)
  to ensure Microsoft Defender for Endpoint (MDATP) binaries, libraries,
  and data paths are permitted to execute without fanotify blocks.

Behavior:
  - Default: Check-Only Mode (AUTO_REMEDIATE = False)
  - Outputs console triage summary and a structured JSON diagnostic report.
  - Generates prescriptive `[USER ACTION REQUIRED]` commands when automation is off.
  - Automatically writes /etc/fapolicyd/rules.d/70-mdatp.rules, adds binaries to the
    trust store, and reloads services if `--auto-remediate` is passed.

Usage:
  python3 mdatp_fapolicyd_check.py                 # Check-only (Safe)
  python3 mdatp_fapolicyd_check.py --auto-remediate # Apply automated fixes (Root required)
  python3 mdatp_fapolicyd_check.py --json-out /tmp/fapolicyd_report.json
"""

import os
import sys
import json
import glob
import re
import socket
import ssl
import subprocess
import argparse
from datetime import datetime, timezone

# ==============================================================================
# CONFIGURATION & CONSTANTS
# ==============================================================================

LOG_DIR = "/var/log/microsoft/mdatp"
CRASH_DIR = "/var/opt/microsoft/mdatp/crash"
DEFAULT_JSON_PATH = "/var/log/mdatp_utility_report.json"

GOV_CLOUD_IDENTIFIERS = [
    ".securitycenter.windows.us",
    ".usgovcloudapi.net",
    ".microsoft.us",
    "us4-v20.events.data.microsoft.com",
    "winatp-gw-usgt.microsoft.com",
    "winatp-gw-usgv.microsoft.com"
]

MICROSOFT_CA_KEYWORDS = ["Microsoft", "DigiCert"]

# ==============================================================================
# HELPER FUNCTIONS
# ==============================================================================

def run_cmd(cmd_list, timeout=25):
    """Executes a command and returns (returncode, stdout, stderr)."""
    try:
        proc = subprocess.run(
            cmd_list,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout
        )
        return proc.returncode, proc.stdout.strip(), proc.stderr.strip()
    except subprocess.TimeoutExpired:
        return -1, "", f"Command timed out after {timeout}s: {' '.join(cmd_list)}"
    except FileNotFoundError:
        return 127, "", f"Command not found: {cmd_list[0]}"
    except Exception as e:
        return 1, "", str(e)


def check_root():
    """Confirms running user has root privileges."""
    return os.geteuid() == 0


# ==============================================================================
# SECTION 1: CORE PRE-CHECKS & ENGINE HEALTH
# ==============================================================================

def parse_mdatp_health():
    """Runs 'mdatp health' and parses key-value pairs into a clean dictionary."""
    code, stdout, _ = run_cmd(["mdatp", "health"])
    if code != 0:
        return {}
    
    health_data = {}
    for line in stdout.splitlines():
        if ":" in line:
            parts = line.split(":", 1)
            key = parts[0].strip().replace('"', '')
            val = parts[1].strip().replace('"', '')
            health_data[key] = val
    return health_data


def audit_core_status():
    """Performs Section 1 core status, onboarding, and protection checks."""
    results = {
        "service_active": False,
        "service_state": "unknown",
        "service_substate": "unknown",
        "onboarded": False,
        "org_id": "",
        "licensed": False,
        "healthy": False,
        "health_issues": [],
        "conflicting_applications": [],
        "passive_mode": False,
        "real_time_mode": False,
        "real_time_managed": False,
        "definitions_status": "unknown",
        "definitions_days_out_of_scope": 0,
        "definitions_updated": "unknown"
    }

    # 1.1 Service Status
    code, out, _ = run_cmd(["systemctl", "show", "mdatp", "--property=ActiveState,SubState"])
    if code == 0:
        props = dict(re.findall(r"^([^=]+)=(.*)$", out, re.MULTILINE))
        results["service_state"] = props.get("ActiveState", "inactive")
        results["service_substate"] = props.get("SubState", "dead")
        results["service_active"] = (results["service_state"] == "active" and results["service_substate"] == "running")

    # 1.2 - 1.4 mdatp health audit
    health = parse_mdatp_health()
    if health:
        results["org_id"] = health.get("org_id", "")
        results["onboarded"] = bool(results["org_id"] and results["org_id"].lower() != "null")
        results["licensed"] = health.get("licensed", "false").lower().startswith("true")
        results["healthy"] = health.get("healthy", "false").lower().startswith("true")
        
        # Parse health issues
        issues_raw = health.get("health_issues", "[]")
        issues_clean = issues_raw.strip("[]").replace('"', '').split(",")
        results["health_issues"] = [i.strip() for i in issues_clean if i.strip()]

        # Conflicting applications
        conflicts_raw = health.get("conflicting_applications", "[]")
        conflicts_clean = conflicts_raw.strip("[]").replace('"', '').split(",")
        results["conflicting_applications"] = [c.strip() for c in conflicts_clean if c.strip()]

        # Passive mode
        results["passive_mode"] = health.get("passive_mode", "false").lower().startswith("true")

        # Real-time protection
        rtp_val = health.get("real_time_protection_enabled", "false").lower()
        results["real_time_mode"] = "true" in rtp_val
        results["real_time_managed"] = "[managed]" in rtp_val

        # Definitions status
        results["definitions_status"] = health.get("definitions_status", "unknown")
        def_updated = health.get("definitions_updated", "")
        results["definitions_updated"] = def_updated

        if def_updated:
            try:
                # Example timestamp: "Nov 20, 2026 at 09:15:00 AM" or ISO formats
                clean_date = def_updated.split(" at ")[0] if " at " in def_updated else def_updated
                parsed_time = datetime.strptime(clean_date.strip(), "%b %d, %Y")
                delta_days = (datetime.now() - parsed_time).days
                results["definitions_days_out_of_scope"] = max(0, delta_days)
            except Exception:
                results["definitions_days_out_of_scope"] = 0

    return results


# ==============================================================================
# SECTION 2: NETWORK & CLOUD CONNECTIVITY
# ==============================================================================

def audit_network_connectivity():
    """Evaluates mdatp connectivity test, active proxy, and TLS inspection."""
    results = {
        "cloud_environment": "Commercial",
        "proxy_configured": None,
        "proxy_reachable": True,
        "connectivity_ok": False,
        "failed_endpoints": [],
        "ssl_interception_detected": False,
        "ssl_issuer": "Unknown"
    }

    # 2.1 Connectivity Test
    code, stdout, _ = run_cmd(["mdatp", "connectivity", "test"], timeout=45)
    if code == 0:
        failed_uris = []
        for line in stdout.splitlines():
            if "Testing connection..." in line and "[OK]" not in line:
                match = re.search(r"https?://[^\s]+", line)
                if match:
                    failed_uris.append(match.group(0))
        results["failed_endpoints"] = failed_uris
        results["connectivity_ok"] = (len(failed_uris) == 0 and "All connection tests succeeded" in stdout)

    # 2.2 Cloud Environment Identification
    combined_test_str = stdout + " " + " ".join(results["failed_endpoints"])
    for gov_marker in GOV_CLOUD_IDENTIFIERS:
        if gov_marker in combined_test_str:
            results["cloud_environment"] = "US_Government_Cloud"
            break

    # 2.3 Proxy Validation
    code, p_out, _ = run_cmd(["mdatp", "config", "proxy"])
    proxy_val = ""
    if code == 0 and p_out:
        m = re.search(r'proxy\s*:\s*"?(http[s]?://[^"\s]+)', p_out)
        if m:
            proxy_val = m.group(1)

    if not proxy_val:
        proxy_val = os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy") or ""

    if proxy_val:
        results["proxy_configured"] = proxy_val
        host_match = re.search(r"://([^:/]+):?(\d+)?", proxy_val)
        if host_match:
            phost = host_match.group(1)
            pport = int(host_match.group(2)) if host_match.group(2) else 8080
            try:
                with socket.create_connection((phost, pport), timeout=3):
                    results["proxy_reachable"] = True
            except Exception:
                results["proxy_reachable"] = False

    # 2.4 SSL Interception Inspection
    probe_host = "events.data.microsoft.com"
    if results["cloud_environment"] == "US_Government_Cloud":
        probe_host = "us4-v20.events.data.microsoft.com"
    if results["failed_endpoints"]:
        m = re.search(r"://([^:/]+)", results["failed_endpoints"][0])
        if m:
            probe_host = m.group(1)

    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((probe_host, 443), timeout=5) as sock:
            with ctx.wrap_socket(sock, server_hostname=probe_host) as ssock:
                cert = ssock.getpeercert()
                issuer_dict = dict(x[0] for x in cert.get("issuer", []))
                issuer_cn = issuer_dict.get("commonName", "")
                results["ssl_issuer"] = issuer_cn
                if not any(k in issuer_cn for k in MICROSOFT_CA_KEYWORDS):
                    results["ssl_interception_detected"] = True
    except Exception as e:
        results["ssl_issuer"] = f"Handshake failed: {str(e)}"

    return results


# ==============================================================================
# SECTION 3: SUBSYSTEM & APPLICATION WHITELISTING (fapolicyd)
# ==============================================================================

def audit_subsystems():
    """Audits event provider, SELinux/auditd queues, and fapolicyd configuration."""
    results = {
        "edr_event_provider": "unknown",
        "auditd_backlog_ok": True,
        "fapolicyd_installed": False,
        "fapolicyd_running": False,
        "fapolicyd_rules_valid": True,
        "fanotify_denials_found": False,
        "disk_free_gb": 0.0
    }

    # Event provider check
    health = parse_mdatp_health()
    results["edr_event_provider"] = health.get("edr_event_provider", "ebpf")

    # Audit backlog
    code, out, _ = run_cmd(["auditctl", "-s"])
    if code == 0:
        b_waiting = re.search(r"backlog_wait_time\s+(\d+)", out) or re.search(r"backlog\s+(\d+)", out)
        if b_waiting and int(b_waiting.group(1)) > 50:
            results["auditd_backlog_ok"] = False

    # Disk Space Check (/var/opt/microsoft/mdatp)
    try:
        stat = os.statvfs("/var/opt/microsoft/mdatp") if os.path.exists("/var/opt/microsoft/mdatp") else os.statvfs("/var")
        free_gb = (stat.f_bavail * stat.f_frsize) / (1024 ** 3)
        results["disk_free_gb"] = round(free_gb, 2)
    except Exception:
        results["disk_free_gb"] = 0.0

    # fapolicyd Audit
    code, _, _ = run_cmd(["which", "fapolicyd"])
    if code == 0:
        results["fapolicyd_installed"] = True
        s_code, s_out, _ = run_cmd(["systemctl", "is-active", "fapolicyd"])
        results["fapolicyd_running"] = (s_code == 0 and s_out.strip() == "active")

        # Rule check
        rule_files = glob.glob("/etc/fapolicyd/rules.d/*.rules") + ["/etc/fapolicyd/fapolicyd.rules"]
        mdatp_whitelisted = False
        for rf in rule_files:
            if os.path.exists(rf):
                try:
                    with open(rf, "r", errors="ignore") as f:
                        content = f.read()
                        if "/opt/microsoft/mdatp" in content and "allow" in content:
                            mdatp_whitelisted = True
                            break
                except Exception:
                    pass
        results["fapolicyd_rules_valid"] = mdatp_whitelisted

        # Fanotify denial check
        a_code, a_out, _ = run_cmd(["ausearch", "-m", "FANOTIFY", "-ts", "recent"], timeout=10)
        if a_code == 0 and "wdavdaemon" in a_out:
            results["fanotify_denials_found"] = True

    return results


# ==============================================================================
# SECTION 4: UNIFIED LOG TRIAGE (/var/log/microsoft/mdatp/)
# ==============================================================================

def scan_log_for_patterns(file_path, pattern_list, max_lines=1500):
    """Scans the tail of a log file for specific regex error patterns."""
    if not os.path.isfile(file_path):
        return []
    matches = []
    try:
        with open(file_path, "r", errors="ignore") as f:
            lines = f.readlines()[-max_lines:]
            for line in lines:
                for pat in pattern_list:
                    if re.search(pat, line, re.IGNORECASE):
                        matches.append(line.strip())
                        break
    except Exception:
        pass
    return matches


def audit_log_directory():
    """Ingests and categorizes errors from /var/log/microsoft/mdatp/ and crash dumps."""
    results = {
        "log_directory_present": os.path.isdir(LOG_DIR),
        "install_errors": [],
        "core_errors": [],
        "enterprise_errors": [],
        "mp_engine_errors": [],
        "diagnostic_errors": [],
        "crash_dumps_count": 0,
        "abnormal_rotation": False
    }

    if not results["log_directory_present"]:
        return results

    # 4.1.1 Core Engine
    core_err_log = os.path.join(LOG_DIR, "microsoft_defender_core_err.log")
    results["core_errors"] = scan_log_for_patterns(core_err_log, [
        r"Fatal", r"Exception", r"Failed to start", r"Database corrupt"
    ])

    # 4.1.2 Enterprise & Cloud Telemetry
    ent_err_log = os.path.join(LOG_DIR, "microsoft_defender_enterprise_err.log")
    results["enterprise_errors"] = scan_log_for_patterns(ent_err_log, [
        r"HTTP 40[13]", r"Failed to send cloud telemetry", r"Token acquire failed"
    ])

    # 4.1.3 Antivirus & Real-Time Protection Engine
    mp_log = os.path.join(LOG_DIR, "microsoft_defender_mplog.log")
    results["mp_engine_errors"] = scan_log_for_patterns(mp_log, [
        r"Engine update failed", r"Signature download failed", r"queue overflow"
    ])

    # 4.1.4 Diagnostic Collector
    diag_err_log = os.path.join(LOG_DIR, "microsoft_defender_diagnostic_err.log")
    results["diagnostic_errors"] = scan_log_for_patterns(diag_err_log, [
        r"Failed to gather", r"Access denied", r"Disk full"
    ])

    # 4.1.6 Installer & Lifecycle
    inst_log = os.path.join(LOG_DIR, "install.log")
    results["install_errors"] = scan_log_for_patterns(inst_log, [
        r"Non-zero exit code", r"Failed to configure", r"Missing dependency"
    ])

    # Crash Dumps
    if os.path.isdir(CRASH_DIR):
        dumps = glob.glob(os.path.join(CRASH_DIR, "*.dmp"))
        results["crash_dumps_count"] = len(dumps)

    # Rotated Archive Audit
    rot_dir = os.path.join(LOG_DIR, "rotated")
    if os.path.isdir(rot_dir):
        archives = glob.glob(os.path.join(rot_dir, "*"))
        if len(archives) > 15:
            results["abnormal_rotation"] = True

    return results


# ==============================================================================
# SECTION 5: REMEDIATION ENGINE (AUTOMATED & MANUAL)
# ==============================================================================

def execute_remediations(pre_checks, net_checks, sub_checks, auto_remediate=False):
    """
    Evaluates discovered faults. If auto_remediate=True, runs targeted shell repairs.
    Otherwise, builds prescriptive instructions under [USER ACTION REQUIRED].
    """
    remediation_summary = {
        "automated_remediation_enabled": auto_remediate,
        "actions_attempted": [],
        "user_action_required": False,
        "required_user_actions": []
    }

    # 5.1 Service Down
    if not pre_checks["service_active"]:
        issue = "service_down"
        cmd = "sudo systemctl restart mdatp"
        verify = "systemctl is-active mdatp"
        if auto_remediate:
            run_cmd(["systemctl", "stop", "mdatp"])
            run_cmd(["systemctl", "start", "mdatp"])
            _, state, _ = run_cmd(["systemctl", "is-active", "mdatp"])
            remediation_summary["actions_attempted"].append({
                "issue": issue,
                "action": "systemctl restart mdatp",
                "success": (state == "active")
            })
        else:
            remediation_summary["user_action_required"] = True
            remediation_summary["required_user_actions"].append({
                "issue": issue,
                "description": "Restart MDATP daemon service and check recent journal entries.",
                "command": cmd,
                "verify_cmd": verify
            })

    # 5.2 Device Offboarded
    if not pre_checks["onboarded"]:
        issue = "device_offboarded"
        cmd = "sudo python3 /path/to/MicrosoftDefenderATPOnboardingLinuxServer.py"
        verify = "mdatp health --field org_id"
        remediation_summary["user_action_required"] = True
        remediation_summary["required_user_actions"].append({
            "issue": issue,
            "description": "Deploy onboarding script acquired from M365 Defender Portal.",
            "command": cmd,
            "verify_cmd": verify
        })

    # 5.3 Definitions Stale
    if pre_checks["definitions_status"] != "up-to-date" or pre_checks["definitions_days_out_of_scope"] > 2:
        issue = "definitions_stale"
        cmd = "sudo mdatp definitions update"
        verify = "mdatp health --field definitions_status"
        if auto_remediate:
            code, _, _ = run_cmd(["mdatp", "definitions", "update"])
            remediation_summary["actions_attempted"].append({
                "issue": issue,
                "action": "mdatp definitions update",
                "success": (code == 0)
            })
        else:
            remediation_summary["user_action_required"] = True
            remediation_summary["required_user_actions"].append({
                "issue": issue,
                "description": "Trigger manual security intelligence update.",
                "command": cmd,
                "verify_cmd": verify
            })

    # 5.4 Real-time Protection Disabled
    if not pre_checks["real_time_mode"]:
        issue = "rtp_disabled"
        cmd = "sudo mdatp config real-time-protection --value enabled"
        verify = "mdatp health --field real_time_protection_enabled"
        if auto_remediate and not pre_checks["real_time_managed"]:
            code, _, _ = run_cmd(["mdatp", "config", "real-time-protection", "--value", "enabled"])
            remediation_summary["actions_attempted"].append({
                "issue": issue,
                "action": "mdatp config real-time-protection --value enabled",
                "success": (code == 0)
            })
        else:
            remediation_summary["user_action_required"] = True
            remediation_summary["required_user_actions"].append({
                "issue": issue,
                "description": "Enable real-time protection via CLI or inspect managed policy JSON.",
                "command": cmd,
                "verify_cmd": verify
            })

    # 5.6 fapolicyd Blocking MDATP
    if sub_checks["fapolicyd_installed"] and (not sub_checks["fapolicyd_rules_valid"] or sub_checks["fanotify_denials_found"]):
        issue = "fapolicyd_blocking"
        cmd = (
            "cat << 'EOF' | sudo tee /etc/fapolicyd/rules.d/70-mdatp.rules\n"
            "allow perm=any all : dir=/opt/microsoft/mdatp/\n"
            "allow perm=any all : dir=/var/opt/microsoft/mdatp/\n"
            "EOF\n"
            "sudo fapolicyd-cli --file add /opt/microsoft/mdatp/sbin/wdavdaemon\n"
            "sudo fapolicyd-cli --update && sudo fagenrules --load\n"
            "sudo systemctl restart fapolicyd && sudo systemctl restart mdatp"
        )
        verify = "ausearch -m FANOTIFY -ts recent"
        if auto_remediate:
            try:
                rule_path = "/etc/fapolicyd/rules.d/70-mdatp.rules"
                rule_body = (
                    "# Auto-generated MDATP allowlist\n"
                    "allow perm=any all : dir=/opt/microsoft/mdatp/\n"
                    "allow perm=any all : dir=/var/opt/microsoft/mdatp/\n"
                )
                with open(rule_path, "w") as f:
                    f.write(rule_body)
                run_cmd(["fapolicyd-cli", "--file", "add", "/opt/microsoft/mdatp/sbin/wdavdaemon"])
                run_cmd(["fapolicyd-cli", "--update"])
                run_cmd(["fagenrules", "--load"])
                run_cmd(["systemctl", "restart", "fapolicyd"])
                run_cmd(["systemctl", "restart", "mdatp"])
                remediation_summary["actions_attempted"].append({
                    "issue": issue,
                    "action": "Generated 70-mdatp.rules and reloaded fapolicyd",
                    "success": True
                })
            except Exception as e:
                remediation_summary["actions_attempted"].append({
                    "issue": issue,
                    "action": "fapolicyd automated allowlist generation",
                    "success": False,
                    "error": str(e)
                })
        else:
            remediation_summary["user_action_required"] = True
            remediation_summary["required_user_actions"].append({
                "issue": issue,
                "description": "Deploy explicit allow rules for MDATP directories into fapolicyd.",
                "command": cmd,
                "verify_cmd": verify
            })

    # 5.7 Audit Backlog Saturation
    if not sub_checks["auditd_backlog_ok"]:
        issue = "audit_backlog_saturated"
        cmd = "sudo auditctl -b 8192"
        verify = "auditctl -s | grep backlog"
        if auto_remediate:
            code, _, _ = run_cmd(["auditctl", "-b", "8192"])
            remediation_summary["actions_attempted"].append({
                "issue": issue,
                "action": "auditctl -b 8192",
                "success": (code == 0)
            })
        else:
            remediation_summary["user_action_required"] = True
            remediation_summary["required_user_actions"].append({
                "issue": issue,
                "description": "Increase Linux audit buffer queue size.",
                "command": cmd,
                "verify_cmd": verify
            })

    # 5.9 Missing License
    if pre_checks["onboarded"] and not pre_checks["licensed"]:
        remediation_summary["user_action_required"] = True
        remediation_summary["required_user_actions"].append({
            "issue": "license_missing",
            "description": "Allocate a Defender for Server P1/P2 license in Microsoft Defender / Azure Portal.",
            "command": "# Check Azure Arc / Defender for Cloud portal licensing assignment",
            "verify_cmd": "mdatp health --field licensed"
        })

    return remediation_summary


# ==============================================================================
# SECTION 6: PRESENTATION & REPORTING
# ==============================================================================

def print_console_dashboard(meta, pre, net, sub, logs, rem):
    """Renders human-readable summary to stdout matching the Section 6.1 outline format."""
    print("======================================================================")
    print("MICROSOFT DEFENDER FOR ENDPOINT (MDATP) - DIAGNOSTIC SUMMARY")
    print(f"Timestamp:          {meta['timestamp']}")
    print(f"Hostname:           {meta['hostname']}")
    print(f"Kernel Release:     {meta['kernel']}")
    mode_str = "AUTOMATED REMEDIATION (Enabled)" if rem["automated_remediation_enabled"] else "CHECK-ONLY (Manual Guidance)"
    print(f"Remediation Mode:   {mode_str}")
    print("----------------------------------------------------------------------")
    
    print("\n[ PRE-CHECKS & ENGINE STATUS ]")
    svc_status = "PASS" if pre["service_active"] else "FAIL"
    print(f"Daemon Service:     [{svc_status}] {pre['service_state']} ({pre['service_substate']})")
    
    onb_status = "PASS" if pre["onboarded"] else "FAIL"
    print(f"Tenant Onboarding:  [{onb_status}] Org ID: {pre['org_id'] or 'None (Offboarded)'}")
    
    lic_status = "PASS" if pre["licensed"] else "FAIL"
    print(f"License Allocated:  [{lic_status}] {pre['licensed']}")
    
    hlth_status = "PASS" if pre["healthy"] else "FAIL"
    issues_str = ", ".join(pre["health_issues"]) if pre["health_issues"] else "None"
    print(f"Overall Health:     [{hlth_status}] {pre['healthy']} (Issues: {issues_str})")
    
    rtp_status = "PASS" if pre["real_time_mode"] else "FAIL"
    rtp_mode_str = "managed" if pre["real_time_managed"] else "local"
    print(f"Real-Time Protect:  [{rtp_status}] {pre['real_time_mode']} [{rtp_mode_str}]")
    
    def_status = "PASS" if pre["definitions_status"] == "up-to-date" else "FAIL"
    print(f"Engine Definitions: [{def_status}] {pre['definitions_status']} ({pre['definitions_days_out_of_scope']} days out of scope)")

    print("\n[ NETWORK & CLOUD ENDPOINTS ]")
    print(f"Cloud Environment:  {net['cloud_environment']}")
    proxy_str = net["proxy_configured"] or "None"
    proxy_status = "Reachable" if net["proxy_reachable"] else "Unreachable"
    print(f"Proxy Config:       {proxy_str} ({proxy_status})")
    
    conn_status = "PASS" if net["connectivity_ok"] else "FAIL"
    print(f"Connectivity Test:  [{conn_status}] Failed URIs: {len(net['failed_endpoints'])}")
    for f_uri in net["failed_endpoints"]:
        print(f"  - Failed Endpoint: {f_uri}")
    
    ssl_status = "FAIL" if net["ssl_interception_detected"] else "PASS"
    print(f"SSL Interception:   [{ssl_status}] CA Issuer: {net['ssl_issuer']}")

    print("\n[ SUBSYSTEM & COMPLIANCE ]")
    print(f"Event Provider:     {sub['edr_event_provider']}")
    print(f"Available Storage:  {sub['disk_free_gb']} GB (/var/opt/microsoft/mdatp)")
    if sub["fapolicyd_installed"]:
        fapo_status = "PASS" if (sub["fapolicyd_rules_valid"] and not sub["fanotify_denials_found"]) else "FAIL"
        print(f"fapolicyd:          [{fapo_status}] Rules valid: {sub['fapolicyd_rules_valid']}, Denials: {sub['fanotify_denials_found']}")
    else:
        print("fapolicyd:          Not installed")

    print("\n[ LOG TRIAGE: /var/log/microsoft/mdatp/ ]")
    print(f"Install Errors:     {len(logs['install_errors'])}")
    print(f"Core Errors:        {len(logs['core_errors'])}")
    print(f"Enterprise Errors:  {len(logs['enterprise_errors'])}")
    print(f"MP Engine Errors:   {len(logs['mp_engine_errors'])}")
    print(f"Crash Dumps Count:  {logs['crash_dumps_count']} in {CRASH_DIR}")

    if rem["actions_attempted"]:
        print("\n[ AUTOMATED ACTIONS PERFORMED ]")
        for act in rem["actions_attempted"]:
            res_str = "SUCCESS" if act.get("success") else "FAILED"
            print(f"- [{res_str}] {act['issue']}: {act['action']}")

    if rem["user_action_required"]:
        print("\n----------------------------------------------------------------------")
        print("[ USER ACTION REQUIRED ]")
        print("The following steps are recommended to restore agent health:\n")
        for idx, item in enumerate(rem["required_user_actions"], 1):
            print(f"{idx}. Issue: {item['issue']}")
            print(f"   Details: {item['description']}")
            print(f"   Command:\n     {item['command']}")
            print(f"   Verification:\n     {item['verify_cmd']}\n")

    print("======================================================================")


def export_json_report(filepath, meta, pre, net, sub, logs, rem):
    """Outputs structured diagnostic telemetry to a JSON file."""
    report = {
        "timestamp": meta["timestamp"],
        "metadata": meta,
        "pre_checks": pre,
        "network_and_cloud": net,
        "subsystem_and_trust": sub,
        "log_triage": logs,
        "remediation_summary": rem
    }
    try:
        with open(filepath, "w") as f:
            json.dump(report, f, indent=2)
        print(f"Structured report saved to: {filepath}")
    except Exception as e:
        print(f"Failed to write JSON report to {filepath}: {str(e)}", file=sys.stderr)


# ==============================================================================
# MAIN ENTRYPOINT
# ==============================================================================

def main():
    parser = argparse.ArgumentParser(
        description="Automated MDATP Diagnostic & Remediation Utility for Enterprise Linux."
    )
    parser.add_argument(
        "--auto-remediate",
        action="store_true",
        default=False,
        help="Execute automated non-destructive repairs where possible (Default: False)."
    )
    parser.add_argument(
        "--check-only",
        action="store_true",
        help="Run passive diagnosis only and output manual remediation guidance (Default behavior)."
    )
    parser.add_argument(
        "--json-out",
        default=DEFAULT_JSON_PATH,
        help=f"File path to write JSON diagnostic telemetry (Default: {DEFAULT_JSON_PATH})."
    )

    args = parser.parse_args()

    if not check_root():
        print("[-] Error: Root privileges required to execute MDATP diagnostic checks.", file=sys.stderr)
        sys.exit(1)

    auto_remediate = args.auto_remediate and not args.check_only

    metadata = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "hostname": socket.getfqdn(),
        "kernel": os.uname().release,
        "remediation_mode": "auto_remediate" if auto_remediate else "check_only"
    }

    # Execute Audit Phases
    pre_checks = audit_core_status()
    net_checks = audit_network_connectivity()
    sub_checks = audit_subsystems()
    log_checks = audit_log_directory()

    # Process Remediations (Automatic execution or User Guidance generation)
    remediation_results = execute_remediations(
        pre_checks, net_checks, sub_checks, auto_remediate=auto_remediate
    )

    # Output Results
    print_console_dashboard(
        metadata, pre_checks, net_checks, sub_checks, log_checks, remediation_results
    )
    export_json_report(
        args.json_out, metadata, pre_checks, net_checks, sub_checks, log_checks, remediation_results
    )


if __name__ == "__main__":
    main()
