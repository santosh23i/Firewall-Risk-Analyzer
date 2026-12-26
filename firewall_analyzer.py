"""
firewall_analyzer.py
Checks system firewall status, active firewall rules, and firewall activity logs
(such as blocked or allowed packets) across UFW, iptables, nftables, and firewalld.
Written with simple, beginner-readable Python code.
"""

import os
import shutil
import subprocess


def find_command(command_name):
    """Find a system command even if /usr/sbin is not in the user's PATH."""
    found = shutil.which(command_name)
    if found is not None:
        return found

    for folder in ("/usr/sbin", "/sbin", "/usr/bin", "/bin"):
        full_path = os.path.join(folder, command_name)
        if os.path.exists(full_path):
            return full_path
    return None


def run_command_text(command_list):
    """
    Run a command safely and return (success_bool, stdout_text, stderr_text).
    Never crashes the app if permission is denied or command times out.
    """
    try:
        completed = subprocess.run(
            command_list,
            capture_output=True,
            text=True,
            timeout=5,
        )
        ok = completed.returncode == 0
        return ok, completed.stdout.strip(), completed.stderr.strip()
    except Exception as error:
        return False, "", str(error)


def is_permission_error(text):
    """Check if command output failed because root/sudo permission is needed."""
    lower = text.lower()
    if "root" in lower or "permission denied" in lower or "operation not permitted" in lower:
        return True
    return False


def parse_ufw_rules(ufw_output):
    """Read UFW rule lines into simple dictionaries."""
    rules = []
    started = False
    for line in ufw_output.splitlines():
        clean = line.strip()
        if clean.startswith("--"):
            started = True
            continue
        if not started or clean == "":
            continue

        # Typical UFW line: "22/tcp                     ALLOW IN    Anywhere"
        parts = clean.split()
        if len(parts) >= 3:
            target = parts[0]
            action = parts[1]
            direction = ""
            source = "Anywhere"
            if parts[2] in ("IN", "OUT"):
                direction = parts[2]
                if len(parts) > 3:
                    source = " ".join(parts[3:])
            else:
                source = " ".join(parts[2:])

            protocol = "TCP/UDP"
            if "/tcp" in target.lower():
                protocol = "TCP"
            elif "/udp" in target.lower():
                protocol = "UDP"

            chain_name = "INBOUND" if direction != "OUT" else "OUTBOUND"
            rules.append({
                "chain": chain_name,
                "action": action.upper(),
                "protocol": protocol,
                "target": target,
                "source": source,
                "summary": action.upper() + " " + target + " from " + source,
            })
    return rules


def parse_iptables_rules(iptables_output):
    """Read 'iptables -L -n' output lines into simple rule dictionaries."""
    rules = []
    current_chain = "INPUT"
    default_policy = "Unknown"

    for line in iptables_output.splitlines():
        clean = line.strip()
        if clean == "":
            continue

        if clean.startswith("Chain "):
            parts = clean.split()
            if len(parts) >= 2:
                current_chain = parts[1]
            if current_chain == "INPUT" and "(policy " in clean:
                policy_part = clean.split("(policy ", 1)[1].split(")", 1)[0]
                default_policy = "INPUT " + policy_part
            continue

        if clean.startswith("target ") or clean.startswith("pkts "):
            continue

        parts = clean.split()
        if len(parts) >= 5:
            # Handles both 'iptables -L -n' and 'iptables -L -n -v'
            if parts[0].isdigit():
                # -v format: pkts bytes target prot opt in out source destination ...
                if len(parts) < 9:
                    continue
                action = parts[2]
                protocol = parts[3].upper()
                source = parts[7]
                destination = parts[8]
                extra = " ".join(parts[9:])
            else:
                action = parts[0]
                protocol = parts[1].upper()
                source = parts[3]
                destination = parts[4]
                extra = " ".join(parts[5:])

            target_port = extra if extra != "" else destination
            rules.append({
                "chain": current_chain,
                "action": action,
                "protocol": protocol,
                "target": target_port,
                "source": source,
                "summary": current_chain + ": " + action + " " + protocol + " (" + target_port + ")",
            })
    return rules, default_policy


def read_ufw_config_fallback():
    """Check /etc/ufw/ufw.conf if ufw status needs sudo."""
    config_path = "/etc/ufw/ufw.conf"
    if not os.path.exists(config_path):
        return None
    try:
        with open(config_path, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read().lower()
        if "enabled=yes" in content:
            return "Enabled"
        if "enabled=no" in content:
            return "Disabled"
    except Exception:
        pass
    return None


def parse_firewall_log_line(line):
    """
    Parse a Linux kernel/UFW firewall log line such as:
    '... [UFW BLOCK] IN=eth0 OUT= SRC=185.220.101.44 DST=192.168.1.14 ... PROTO=TCP SPT=54112 DPT=445 ...'
    """
    upper = line.upper()
    if "SRC=" not in upper or "DST=" not in upper:
        return None

    # Only include firewall-related log lines
    is_fw_line = ("UFW" in upper) or ("IPTABLES" in upper) or ("NFT" in upper) or ("BLOCK" in upper) or ("DROP" in upper)
    if not is_fw_line:
        return None

    action = "LOGGED"
    if "BLOCK" in upper or "DROP" in upper:
        action = "BLOCKED"
    elif "REJECT" in upper:
        action = "REJECTED"
    elif "ALLOW" in upper or "ACCEPT" in upper:
        action = "ALLOWED"

    # Extract simple key=value tokens
    tokens = line.split()
    time_label = "Recent"
    if len(tokens) >= 3 and ":" in tokens[2]:
        time_label = tokens[0] + " " + tokens[1] + " " + tokens[2]
    elif len(tokens) >= 1 and "T" in tokens[0] and ":" in tokens[0]:
        time_label = tokens[0][:19].replace("T", " ")

    src_ip = "?"
    dst_ip = "?"
    dst_port = "?"
    protocol = "IP"
    interface = "net"

    for token in tokens:
        if token.startswith("SRC="):
            src_ip = token[4:]
        elif token.startswith("DST="):
            dst_ip = token[4:]
        elif token.startswith("DPT="):
            dst_port = token[4:]
        elif token.startswith("PROTO="):
            protocol = token[6:]
        elif token.startswith("IN=") and len(token) > 3:
            interface = token[3:]

    meaning = "Firewall " + action.lower() + " " + protocol + " packet on port " + dst_port
    if action == "BLOCKED":
        meaning = "Firewall blocked incoming " + protocol + " attempt to port " + dst_port

    return {
        "time": time_label,
        "action": action,
        "protocol": protocol,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "dst_port": dst_port,
        "interface": interface,
        "meaning": meaning,
    }


def collect_firewall_logs():
    """
    Look for recent firewall activity logs in common Linux log files or journalctl.
    Returns (log_events_list, log_note).
    """
    log_events = []
    log_files = ["/var/log/ufw.log", "/var/log/kern.log", "/var/log/syslog"]

    for path in log_files:
        if os.path.exists(path):
            try:
                with open(path, "r", encoding="utf-8", errors="ignore") as f:
                    lines = f.readlines()[-300:]
                for line in lines:
                    event = parse_firewall_log_line(line)
                    if event is not None:
                        log_events.append(event)
                if len(log_events) > 0:
                    return log_events[-40:], "Read from " + path
            except PermissionError:
                return [], "Need sudo permission to read " + path
            except Exception:
                pass

    # Fallback: try reading recent kernel messages via journalctl
    journal_cmd = find_command("journalctl")
    if journal_cmd is not None:
        ok, out, _err = run_command_text([journal_cmd, "-k", "-n", "120", "--no-pager"])
        if ok and out != "":
            for line in out.splitlines():
                event = parse_firewall_log_line(line)
                if event is not None:
                    log_events.append(event)
            if len(log_events) > 0:
                return log_events[-40:], "Read from journalctl"

    return [], "No firewall packet log entries found (or logging disabled)"


def check_firewall():
    """
    Inspect the Linux firewall (UFW, firewalld, nftables, or iptables),
    collect active rules and firewall log events, and return one clear dictionary.
    """
    logs, log_note = collect_firewall_logs()

    # 1. Check UFW (Uncomplicated Firewall) first because it is easiest for users
    ufw_cmd = find_command("ufw")
    if ufw_cmd is not None:
        ok, out, err = run_command_text([ufw_cmd, "status", "verbose"])
        combined = out + "\n" + err
        if ok:
            lower = out.lower()
            if "status: inactive" in lower:
                return {
                    "engine": "UFW",
                    "status": "Disabled",
                    "default_policy": "Allow All (Inactive)",
                    "details": "UFW is installed on this computer, but it is currently turned OFF.",
                    "rules": [],
                    "logs": logs,
                    "log_note": log_note,
                    "needs_sudo": False,
                }
            rules = parse_ufw_rules(out)
            policy = "Active"
            for line in out.splitlines():
                if line.lower().startswith("default:"):
                    policy = line.split(":", 1)[1].strip()
                    break
            return {
                "engine": "UFW",
                "status": "Enabled",
                "default_policy": policy,
                "details": "UFW firewall is active with " + str(len(rules)) + " configured rule(s).",
                "rules": rules,
                "logs": logs,
                "log_note": log_note,
                "needs_sudo": False,
            }
        elif is_permission_error(combined):
            fallback_status = read_ufw_config_fallback()
            status_val = fallback_status if fallback_status is not None else "Permission Needed"
            return {
                "engine": "UFW",
                "status": status_val,
                "default_policy": "Run with sudo to inspect rules",
                "details": "UFW is installed, but reading full rules requires sudo (sudo python3 main.py).",
                "rules": [],
                "logs": logs,
                "log_note": log_note,
                "needs_sudo": True,
            }

    # 2. Check firewalld
    fwcmd = find_command("firewall-cmd")
    if fwcmd is not None:
        ok, out, _err = run_command_text([fwcmd, "--state"])
        if ok and "running" in out.lower():
            return {
                "engine": "firewalld",
                "status": "Enabled",
                "default_policy": "Zone-based filtering active",
                "details": "firewalld service is running and filtering network traffic.",
                "rules": [],
                "logs": logs,
                "log_note": log_note,
                "needs_sudo": False,
            }

    # 3. Check iptables
    ipt_cmd = find_command("iptables")
    if ipt_cmd is not None:
        ok, out, err = run_command_text([ipt_cmd, "-L", "-n", "-v"])
        combined = out + "\n" + err
        if ok:
            rules, policy = parse_iptables_rules(out)
            if len(rules) == 0 and "INPUT ACCEPT" in policy:
                return {
                    "engine": "iptables",
                    "status": "Disabled",
                    "default_policy": policy,
                    "details": "iptables has no blocking rules (default policy allows all incoming traffic).",
                    "rules": [],
                    "logs": logs,
                    "log_note": log_note,
                    "needs_sudo": False,
                }
            return {
                "engine": "iptables",
                "status": "Enabled",
                "default_policy": policy,
                "details": "iptables is configured with " + str(len(rules)) + " rule(s).",
                "rules": rules,
                "logs": logs,
                "log_note": log_note,
                "needs_sudo": False,
            }
        elif is_permission_error(combined):
            return {
                "engine": "iptables / nftables",
                "status": "Permission Needed",
                "default_policy": "Run with sudo to read kernel firewall",
                "details": "Linux kernel firewall tools are installed, but reading rules requires root (sudo).",
                "rules": [],
                "logs": logs,
                "log_note": log_note,
                "needs_sudo": True,
            }

    # 4. Check nftables
    nft_cmd = find_command("nft")
    if nft_cmd is not None:
        ok, out, err = run_command_text([nft_cmd, "list", "ruleset"])
        combined = out + "\n" + err
        if ok:
            has_rules = out.strip() != ""
            return {
                "engine": "nftables",
                "status": "Enabled" if has_rules else "Disabled",
                "default_policy": "Ruleset loaded" if has_rules else "Empty ruleset",
                "details": "nftables ruleset is active." if has_rules else "nftables has no active rules.",
                "rules": [],
                "logs": logs,
                "log_note": log_note,
                "needs_sudo": False,
            }
        elif is_permission_error(combined):
            return {
                "engine": "nftables",
                "status": "Permission Needed",
                "default_policy": "Run with sudo to inspect rules",
                "details": "nftables requires sudo permission to view active firewall rules.",
                "rules": [],
                "logs": logs,
                "log_note": log_note,
                "needs_sudo": True,
            }

    return {
        "engine": "None Detected",
        "status": "Not Installed",
        "default_policy": "Unfiltered",
        "details": "No active firewall manager (UFW/firewalld/iptables/nftables) was readable.",
        "rules": [],
        "logs": logs,
        "log_note": log_note,
        "needs_sudo": False,
    }


def get_sample_firewall_info():
    """Return realistic sample firewall rules & log activity for Demo / Preview mode."""
    return {
        "engine": "UFW (Sample Mode)",
        "status": "Disabled",
        "default_policy": "Allow Incoming (Demo)",
        "details": "Sample Demo Mode: showing how UFW rules, exposed ports, and blocked logs are analyzed.",
        "rules": [
            {"chain": "INBOUND", "action": "ALLOW", "protocol": "TCP", "target": "22/tcp", "source": "192.168.1.0/24", "summary": "ALLOW SSH from local home LAN"},
            {"chain": "INBOUND", "action": "DENY", "protocol": "TCP", "target": "445/tcp", "source": "Anywhere", "summary": "DENY SMB file sharing from outside"},
            {"chain": "INBOUND", "action": "DENY", "protocol": "TCP", "target": "3389/tcp", "source": "Anywhere", "summary": "DENY Remote Desktop from outside"},
            {"chain": "OUTBOUND", "action": "ALLOW", "protocol": "TCP/UDP", "target": "Anywhere", "source": "Anywhere", "summary": "ALLOW normal outbound traffic"},
        ],
        "logs": [
            {"time": "10:54:12", "action": "BLOCKED", "protocol": "TCP", "src_ip": "185.220.101.44", "dst_ip": "192.168.1.14", "dst_port": "445", "interface": "eth0", "meaning": "Firewall blocked incoming SMB probe on port 445"},
            {"time": "10:56:03", "action": "BLOCKED", "protocol": "TCP", "src_ip": "45.155.205.91", "dst_ip": "192.168.1.14", "dst_port": "22", "interface": "eth0", "meaning": "Firewall blocked external SSH scan on port 22"},
            {"time": "10:57:40", "action": "ALLOWED", "protocol": "TCP", "src_ip": "192.168.1.14", "dst_ip": "142.250.183.78", "dst_port": "443", "interface": "eth0", "meaning": "Allowed outbound HTTPS connection"},
        ],
        "log_note": "Sample firewall log events",
        "needs_sudo": False,
    }
