"""
risk_engine.py
Takes firewall status/rules/logs, active network connections, and open ports,
calculates a clear 0-100 risk score, and explains in plain English what
the user's firewall and network are actually doing right now.
"""

from datetime import datetime
from dns_lookup import get_active_dns_server_ip, resolve_many_ips
from network_monitor import get_service_name
from port_scanner import describe_port


HIGH_RISK_PORTS = [21, 23, 135, 137, 138, 139, 445, 1433, 3389, 4444, 5900, 6379, 27017, 31337]
WARNING_PORTS = [22, 25, 80, 110, 143, 3306, 5432, 8000, 8080]


def analyze_single_connection(conn, firewall_status, dns_info=None):
    """
    Examine one connection dictionary from network_monitor.py plus its DNS lookup
    and return a clean row dictionary with Website Name, Risk Tag, Meaning, and Advice.
    """
    proto = conn["protocol"]
    state = conn["state"]
    local_raw = conn["local_raw"]
    remote_raw = conn["remote_raw"]
    local_port = conn["local_port"]
    remote_port = conn["remote_port"]
    local_host = conn["local_host"]
    program = conn["program"]
    direction = conn["direction"]

    if dns_info is None:
        dns_info = {
            "website": "Local / This PC",
            "hostname": "",
            "dns_server": "-",
            "status": "No remote IP",
            "is_website": False,
        }

    # Case 1: Listening socket waiting for incoming connections
    if direction == "Listening" and local_port is not None:
        port_info = describe_port(local_port, local_host, program)
        risk = port_info["risk"]
        meaning = port_info["meaning"]
        advice = port_info["advice"]

        if risk == "HIGH RISK" and firewall_status == "Enabled":
            meaning = meaning + " (Check firewall rule)"
        return {
            "category": "Listening",
            "proto": proto,
            "local_addr": local_raw,
            "remote_addr": remote_raw,
            "website": "Listening on This PC",
            "dns_hostname": "",
            "dns_server": "-",
            "dns_status": "Listening socket",
            "is_website": False,
            "state": state,
            "program": program,
            "risk": risk,
            "meaning": meaning,
            "advice": advice,
        }

    # Case 2: Active connection (Outbound or Local traffic)
    target_port = remote_port if remote_port is not None else local_port
    service = get_service_name(target_port) if target_port is not None else "Network"
    website = dns_info["website"]
    has_website = dns_info["is_website"]

    if target_port in (4444, 31337):
        risk = "HIGH RISK"
        meaning = "Suspicious port " + str(target_port) + " traffic to " + website + "."
        advice = "Verify which program opened this connection and stop it if unknown."
    elif target_port in (21, 23):
        risk = "HIGH RISK"
        meaning = "Unencrypted " + service + " link to " + website + "; data can be intercepted."
        advice = "Avoid plain-text protocols; use SSH or SFTP instead."
    elif target_port == 443 or target_port == 8443 or target_port == 993:
        risk = "SAFE"
        if has_website:
            meaning = "Encrypted HTTPS access to " + website + " (" + program + ")."
        else:
            meaning = "Normal encrypted " + service + " traffic (" + program + ")."
        advice = "Encrypted web/app traffic. No action needed."
    elif target_port in (53, 123, 5353, 67, 68):
        risk = "SAFE"
        meaning = "Normal system " + service + " network traffic."
        advice = "Standard background network service. No action needed."
    elif target_port == 80 or target_port == 8080:
        risk = "WARNING"
        if has_website:
            meaning = "Unencrypted HTTP visit to " + website + " (" + program + ")."
        else:
            meaning = "Unencrypted HTTP web traffic on port " + str(target_port) + "."
        advice = "Prefer HTTPS websites whenever sending logins or private data."
    elif direction == "Local":
        risk = "SAFE"
        meaning = "Local connection inside your own computer (127.0.0.1)."
        advice = "Internal communication only; not sent to the internet."
    else:
        risk = "SAFE"
        if has_website:
            meaning = "Active " + service + " link to " + website + " (" + program + ")."
        else:
            meaning = "Active " + service + " traffic (" + state.lower() + ")."
        advice = "Verify you recognize the app '" + program + "' if unexpected."

    return {
        "category": "Active",
        "proto": proto,
        "local_addr": local_raw,
        "remote_addr": remote_raw,
        "website": website,
        "dns_hostname": dns_info["hostname"],
        "dns_server": dns_info["dns_server"],
        "dns_status": dns_info["status"],
        "is_website": has_website,
        "state": state,
        "program": program,
        "risk": risk,
        "meaning": meaning,
        "advice": advice,
    }


def analyze_firewall_log_event(log_item, dns_info=None):
    """Convert one parsed firewall log dictionary into an activity row."""
    action = log_item["action"]
    if action in ("BLOCKED", "REJECTED"):
        risk = "ALERT"
        advice = "Your firewall stopped this packet automatically. Repeated blocks mean someone scanned your IP."
    else:
        risk = "SAFE"
        advice = "Traffic matched an allowed firewall policy."

    if dns_info is None:
        dns_info = {
            "website": log_item["src_ip"],
            "hostname": "",
            "dns_server": "-",
            "status": "Not resolved",
            "is_website": False,
        }

    return {
        "category": "Firewall Log",
        "proto": "FW-" + log_item["protocol"],
        "local_addr": log_item["interface"] + " :" + str(log_item["dst_port"]),
        "remote_addr": log_item["src_ip"],
        "website": dns_info["website"],
        "dns_hostname": dns_info["hostname"],
        "dns_server": dns_info["dns_server"],
        "dns_status": dns_info["status"],
        "is_website": dns_info["is_website"],
        "state": action,
        "program": "firewall",
        "risk": risk,
        "meaning": log_item["meaning"],
        "advice": advice,
    }


def get_risk_level_label(score):
    """Convert a 0-100 risk score into a friendly label."""
    if score >= 75:
        return "CRITICAL RISK"
    if score >= 55:
        return "HIGH RISK"
    if score >= 30:
        return "MEDIUM RISK"
    return "LOW RISK"


def build_advisor_cards(firewall_info, analyzed_rows, open_ports, score):
    """
    Create short, plain-English bullet cards that tell the user what their
    firewall and network activity means right now.
    """
    cards = []
    fw_status = firewall_info["status"]
    fw_engine = firewall_info["engine"]

    # Card 1: Firewall Engine Status
    if fw_status == "Enabled":
        cards.append((
            "GOOD",
            "Firewall is ACTIVE (" + fw_engine + ")",
            "Default policy: " + firewall_info["default_policy"] + ". " + str(len(firewall_info["rules"])) + " rule(s) loaded.",
        ))
    elif fw_status == "Disabled":
        cards.append((
            "DANGER",
            "Firewall is OFF (" + fw_engine + ")",
            "Packet filter is disabled. Devices on your Wi-Fi/LAN can reach open ports.",
        ))
    elif fw_status == "Permission Needed":
        cards.append((
            "WARN",
            "Need Sudo for Firewall Rules",
            "Live traffic works; run 'sudo -E python3 main.py' for " + fw_engine + " rules.",
        ))
    else:
        cards.append((
            "DANGER",
            "No Active Firewall Detected",
            "No active firewall found. Enable UFW to protect incoming ports.",
        ))

    # Card 2: Dangerous / Exposed Ports
    high_ports = []
    warn_ports = []
    for p in open_ports:
        if p["risk"] == "HIGH RISK":
            high_ports.append(str(p["port"]) + " (" + p["service"] + ")")
        elif p["risk"] == "WARNING":
            warn_ports.append(str(p["port"]) + " (" + p["service"] + ")")

    if len(high_ports) > 0:
        cards.append((
            "DANGER",
            str(len(high_ports)) + " Risky Open Port(s) Found",
            "Open: " + ", ".join(high_ports[:3]) + ". Close unused services or block them.",
        ))
    elif len(warn_ports) > 0:
        cards.append((
            "WARN",
            str(len(warn_ports)) + " Caution Port(s) Listening",
            "Open: " + ", ".join(warn_ports[:3]) + ". Restrict access via firewall rules.",
        ))
    else:
        cards.append((
            "GOOD",
            "No High-Risk Ports Exposed",
            "No dangerous ports (like Telnet 23, FTP 21, or SMB 445) are open.",
        ))

    # Card 3: Live Network Activity & Websites Accessed
    active_count = 0
    listen_count = 0
    app_names = []
    website_names = []
    for row in analyzed_rows:
        if row["category"] == "Active":
            active_count += 1
            if row["program"] not in ("System / Hidden", "firewall") and row["program"] not in app_names:
                app_names.append(row["program"])
            if row.get("is_website") and row["website"] not in website_names:
                website_names.append(row["website"])
        elif row["category"] == "Listening":
            listen_count += 1

    if active_count == 0 and listen_count == 0:
        traffic_desc = "No active connections or listening ports detected right now."
    else:
        apps_text = ", ".join(app_names[:3]) if len(app_names) > 0 else "system services"
        if len(website_names) > 0:
            sites_text = ", ".join(website_names[:3])
            traffic_desc = (
                str(active_count) + " active, " + str(listen_count) +
                " listening. Websites: " + sites_text + "."
            )
        else:
            traffic_desc = (
                str(active_count) + " active link(s), " + str(listen_count) +
                " listening. Apps: " + apps_text + "."
            )
    cards.append(("INFO", "Network & Websites Accessed", traffic_desc))

    # Card 4: Firewall Logs & Actionable Advice
    logs = firewall_info["logs"]
    blocked_count = 0
    for log_item in logs:
        if log_item["action"] in ("BLOCKED", "REJECTED"):
            blocked_count += 1

    if blocked_count > 0:
        cards.append((
            "WARN",
            str(blocked_count) + " Blocked Attempt(s) Logged",
            "Firewall blocked external probes. Double-click blue ALERT rows for details.",
        ))
    elif fw_status != "Enabled":
        cards.append((
            "WARN",
            "Quick Fix: Turn On Protection",
            "Run 'sudo ufw enable' and 'sudo ufw default deny incoming' to secure PC.",
        ))
    else:
        cards.append((
            "GOOD",
            "Healthy Network Posture (" + str(score) + "/100)",
            "Enable Auto Scan to monitor new connections in real time.",
        ))

    return cards


def analyze_all(firewall_info, connections, open_ports, dns_setting="System", sample_mode=False):
    """
    Main analysis function combining firewall status, rules, logs, live connections,
    DNS website lookups, and open ports into one complete result dictionary for the UI.
    """
    fw_status = firewall_info["status"]

    # Collect all remote IP addresses and resolve them via the DNS server
    remote_ips = []
    for conn in connections:
        if conn["remote_host"] not in ("", "*", "0.0.0.0", "::"):
            remote_ips.append(conn["remote_host"])
    for log_item in firewall_info["logs"]:
        if log_item["src_ip"] not in ("", "?"):
            remote_ips.append(log_item["src_ip"])

    dns_results = resolve_many_ips(remote_ips, dns_setting=dns_setting, sample_mode=sample_mode)
    active_dns_ip = get_active_dns_server_ip(dns_setting)

    analyzed_connections = []
    accessed_websites = []
    seen_sites = set()

    for conn in connections:
        dns_info = dns_results.get(conn["remote_host"])
        row = analyze_single_connection(conn, fw_status, dns_info)
        analyzed_connections.append(row)

        if row["category"] == "Active" and row["is_website"]:
            site_key = (row["website"], row["remote_addr"], row["program"])
            if site_key not in seen_sites:
                seen_sites.add(site_key)
                accessed_websites.append({
                    "website": row["website"],
                    "hostname": row["dns_hostname"],
                    "remote_addr": row["remote_addr"],
                    "program": row["program"],
                    "dns_server": row["dns_server"],
                })

    analyzed_logs = []
    for log_item in firewall_info["logs"]:
        dns_info = dns_results.get(log_item["src_ip"])
        analyzed_logs.append(analyze_firewall_log_event(log_item, dns_info))

    # Put risky / warning / log alerts first so important items appear at the top
    all_activity = analyzed_connections + analyzed_logs
    risk_order = {"HIGH RISK": 0, "ALERT": 1, "WARNING": 2, "SAFE": 3}
    all_activity.sort(key=lambda item: risk_order.get(item["risk"], 4))

    # Calculate simple transparent risk score (0 to 100)
    score = 0
    if fw_status in ("Disabled", "Not Installed"):
        score += 35
    elif fw_status == "Permission Needed":
        score += 15

    # Count unique high-risk and warning listening ports
    scored_ports = set()
    high_risk_count = 0
    warning_count = 0
    alert_count = 0

    for port_item in open_ports:
        pnum = port_item["port"]
        if pnum in scored_ports:
            continue
        scored_ports.add(pnum)
        if port_item["risk"] == "HIGH RISK":
            score += 20
            high_risk_count += 1
        elif port_item["risk"] == "WARNING":
            score += 8
            warning_count += 1

    # Check active connections for dangerous outbound traffic
    for row in analyzed_connections:
        if row["category"] == "Active" and row["risk"] == "HIGH RISK":
            score += 20
            high_risk_count += 1

    for log_row in analyzed_logs:
        if log_row["risk"] == "ALERT":
            alert_count += 1
    if alert_count > 0:
        score += min(alert_count * 3, 12)

    score = min(score, 100)
    risk_level = get_risk_level_label(score)

    advisor_cards = build_advisor_cards(firewall_info, all_activity, open_ports, score)
    scan_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    return {
        "scan_time": scan_time,
        "score": score,
        "risk_level": risk_level,
        "firewall": firewall_info,
        "connections": analyzed_connections,
        "logs": analyzed_logs,
        "all_activity": all_activity,
        "open_ports": open_ports,
        "advisor_cards": advisor_cards,
        "accessed_websites": accessed_websites,
        "dns_server_used": active_dns_ip,
        "counts": {
            "total_activity": len(all_activity),
            "active_connections": len([c for c in analyzed_connections if c["category"] == "Active"]),
            "listening_ports": len(open_ports),
            "websites_count": len(accessed_websites),
            "high_risk": high_risk_count,
            "warning": warning_count,
            "blocked_logs": alert_count,
            "rules": len(firewall_info["rules"]),
        },
    }


def build_text_report(analysis):
    """Create a beginner-friendly plain-text report for display and file export."""
    lines = []
    lines.append("============================================================")
    lines.append("           FIREWALL RISK ANALYZER - ACTIVITY REPORT")
    lines.append("============================================================")
    lines.append("Scan Time       : " + analysis["scan_time"])
    lines.append("Risk Score      : " + str(analysis["score"]) + " / 100 (" + analysis["risk_level"] + ")")
    lines.append("Firewall Engine : " + analysis["firewall"]["engine"])
    lines.append("Firewall Status : " + analysis["firewall"]["status"])
    lines.append("Default Policy  : " + analysis["firewall"]["default_policy"])
    lines.append("DNS Server Used : " + analysis.get("dns_server_used", "System"))
    lines.append("Details         : " + analysis["firewall"]["details"])
    lines.append("")
    lines.append("--- WEBSITES ACCESSED BY USER (VIA DNS) ---")
    sites = analysis.get("accessed_websites", [])
    if len(sites) == 0:
        lines.append("  No external website connections resolved right now.")
    for site in sites:
        lines.append(
            "  " + site["website"] + "  |  Remote: " + site["remote_addr"] +
            "  |  App: " + site["program"] + "  |  DNS Host: " + site["hostname"]
        )
    lines.append("")
    lines.append("--- WHAT YOUR FIREWALL & NETWORK ACTIVITY MEANS ---")
    for _tag, title, body in analysis["advisor_cards"]:
        lines.append("* " + title)
        lines.append("  " + body)
    lines.append("")
    lines.append("--- OPEN & LISTENING PORTS (" + str(len(analysis["open_ports"])) + ") ---")
    if len(analysis["open_ports"]) == 0:
        lines.append("  No listening ports detected.")
    for p in analysis["open_ports"]:
        lines.append(
            "  Port " + str(p["port"]) + " (" + p["service"] + ") | " +
            p["exposure"] + " | App: " + p["program"] + " | Risk: " + p["risk"]
        )
        lines.append("    -> " + p["meaning"])
        lines.append("    -> Advice: " + p["advice"])
    lines.append("")
    lines.append("--- ALL NETWORK & FIREWALL ACTIVITY (" + str(len(analysis["all_activity"])) + ") ---")
    if len(analysis["all_activity"]) == 0:
        lines.append("  No network activity found.")
    for item in analysis["all_activity"]:
        lines.append(
            "  [" + item["risk"] + "] " + item["proto"] + " | Local: " + item["local_addr"] +
            " -> Remote: " + item["remote_addr"] + " (" + item.get("website", "-") + ")" +
            " | State: " + item["state"] + " | App: " + item["program"]
        )
        lines.append("    -> " + item["meaning"])
    lines.append("")
    lines.append("--- FIREWALL RULES (" + str(len(analysis["firewall"]["rules"])) + ") ---")
    if len(analysis["firewall"]["rules"]) == 0:
        lines.append("  No readable firewall rules found.")
    for r in analysis["firewall"]["rules"]:
        lines.append("  [" + r["chain"] + "] " + r["action"] + " " + r["protocol"] + " " + r["target"] + " from " + r["source"])
    lines.append("============================================================")
    return "\n".join(lines)
