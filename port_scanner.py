"""
port_scanner.py
Scans important local TCP ports and combines them with live listening ports
so the user can see every open port, whether it is exposed to the network,
and why it matters.
"""

import socket
from network_monitor import get_service_name


# Important ports to check with a quick local socket test
COMMON_SCAN_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 135, 139, 143,
    443, 445, 1433, 3306, 3389, 4444, 5432, 5900,
    6379, 8000, 8080, 8443, 27017, 31337,
]

# Risk knowledge base written in plain English for beginners
PORT_RISK_GUIDE = {
    21: ("HIGH RISK", "FTP sends usernames, passwords, and files in plain text without encryption.", "Disable FTP or switch to SFTP (port 22)."),
    22: ("WARNING", "SSH remote login is open. Safe if using strong keys, risky if exposed with weak passwords.", "Allow SSH only from trusted IPs in your firewall."),
    23: ("HIGH RISK", "Telnet is unencrypted. Anyone on the network can read your login and commands.", "Stop Telnet immediately and block port 23."),
    25: ("WARNING", "SMTP mail server port is open.", "Close if you are not running a mail server."),
    53: ("SAFE", "DNS port used for turning website names into IP addresses.", "Normal on routers or local DNS resolvers."),
    80: ("WARNING", "HTTP web server (unencrypted).", "If only for local testing, bind to 127.0.0.1 instead of 0.0.0.0."),
    135: ("HIGH RISK", "RPC service port often targeted by network scanners.", "Block inbound access in your firewall."),
    139: ("HIGH RISK", "NetBIOS file sharing port should not be exposed publicly.", "Block inbound NetBIOS in your firewall."),
    443: ("SAFE", "HTTPS encrypted web port.", "Safe when running a properly configured web service."),
    445: ("HIGH RISK", "SMB file sharing port is a frequent target for worms and ransomware.", "Block port 445 from outside networks."),
    1433: ("HIGH RISK", "Microsoft SQL database port exposed.", "Keep databases bound to localhost (127.0.0.1) only."),
    3306: ("WARNING", "MySQL database port is open.", "Restrict to 127.0.0.1 so outside computers cannot connect."),
    3389: ("HIGH RISK", "Remote Desktop (RDP) is a top target for brute-force login attacks.", "Block public access or put behind a VPN."),
    4444: ("HIGH RISK", "Port 4444 is commonly used by reverse shells and test backdoors.", "Inspect immediately! Close the process if you did not start it."),
    5353: ("SAFE", "mDNS local network discovery (printers, Chromecast, local hostnames).", "Normal on home/office LAN."),
    5432: ("WARNING", "PostgreSQL database port is open.", "Keep bound to 127.0.0.1 unless remote access is required."),
    5900: ("HIGH RISK", "VNC screen sharing often lacks strong encryption.", "Tunnel over SSH or block external firewall access."),
    6379: ("HIGH RISK", "Redis in-memory store often has no password by default.", "Bind Redis to 127.0.0.1 and block external access."),
    8000: ("WARNING", "Development web server port.", "Close when finished developing or bind to 127.0.0.1."),
    8080: ("WARNING", "Alternate HTTP / proxy web port.", "Verify you intended to run a web service here."),
    8443: ("SAFE", "Alternate HTTPS encrypted web port.", "Verify the service running on this port."),
    27017: ("HIGH RISK", "MongoDB database port open.", "Bind to 127.0.0.1 and enable authentication."),
    31337: ("HIGH RISK", "Classic backdoor / suspicious test port.", "Check which program opened this port right away."),
}


def scan_localhost_ports():
    """
    Quickly test common TCP ports on 127.0.0.1 using socket.connect_ex.
    Returns a sorted list of open port numbers.
    """
    open_ports = []
    for port in COMMON_SCAN_PORTS:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(0.15)
        try:
            result = sock.connect_ex(("127.0.0.1", port))
            if result == 0:
                open_ports.append(port)
        except Exception:
            pass
        finally:
            sock.close()
    return open_ports


def describe_port(port_number, host_address, program_name):
    """
    Return risk level, plain-English meaning, and advice for a listening port.
    Ports bound only to 127.0.0.1 / ::1 are safer because outside devices cannot reach them.
    """
    is_local_only = host_address in ("127.0.0.1", "::1", "127.0.0.53")

    if port_number in PORT_RISK_GUIDE:
        risk_level, meaning, advice = PORT_RISK_GUIDE[port_number]
    else:
        risk_level = "WARNING"
        meaning = "Custom listening port waiting for connections."
        advice = "Check if you recognize the program using this port."

    # If the service is only listening on localhost, lower non-backdoor risk to SAFE
    if is_local_only and port_number not in (4444, 31337):
        if risk_level == "HIGH RISK":
            risk_level = "WARNING"
            meaning = meaning + " (Currently local-only on 127.0.0.1)"
        else:
            risk_level = "SAFE"
            meaning = "Local-only service (" + host_address + "). External devices cannot reach it."
            advice = "No action needed unless you did not expect this local service."

    exposure = "Local Only" if is_local_only else "Exposed to Network"

    return {
        "port": port_number,
        "service": get_service_name(port_number),
        "host": host_address,
        "exposure": exposure,
        "program": program_name,
        "risk": risk_level,
        "meaning": meaning,
        "advice": advice,
    }


def collect_open_ports(connections):
    """
    Combine active listening sockets from network_monitor with localhost socket scan
    so every open port is found and explained.
    """
    ports_by_key = {}

    # 1. Gather listening sockets already discovered by ss / network_monitor
    for conn in connections:
        if conn["direction"] == "Listening" and conn["local_port"] is not None:
            port_num = conn["local_port"]
            host_addr = conn["local_host"]
            key = (port_num, host_addr)
            if key not in ports_by_key:
                ports_by_key[key] = describe_port(port_num, host_addr, conn["program"])

    # 2. Also run the socket scan on 127.0.0.1 for common ports
    scanned_ports = scan_localhost_ports()
    for port_num in scanned_ports:
        already_found = False
        for existing_port, _host in ports_by_key:
            if existing_port == port_num:
                already_found = True
                break
        if not already_found:
            ports_by_key[(port_num, "127.0.0.1")] = describe_port(
                port_num, "127.0.0.1", "Detected by Port Scan"
            )

    # Sort ports from lowest port number to highest
    result_list = list(ports_by_key.values())
    result_list.sort(key=lambda item: item["port"])
    return result_list
