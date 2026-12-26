"""
network_monitor.py
Reads active TCP and UDP network connections and listening sockets
using simple, beginner-friendly Python code and standard system tools.
"""

import subprocess


# Common ports and simple human-friendly names
PORT_NAMES = {
    20: "FTP-Data",
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    67: "DHCP",
    68: "DHCP",
    80: "HTTP",
    110: "POP3",
    123: "NTP",
    135: "RPC",
    137: "NetBIOS",
    138: "NetBIOS",
    139: "NetBIOS",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    587: "SMTP-TLS",
    631: "CUPS-Print",
    993: "IMAPS",
    995: "POP3S",
    1433: "MSSQL",
    3306: "MySQL",
    3389: "RDP",
    4444: "Metasploit/Shell",
    5353: "mDNS",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8000: "HTTP-Alt",
    8080: "HTTP-Proxy",
    8443: "HTTPS-Alt",
    27017: "MongoDB",
    31337: "Backdoor-Port",
}


def get_service_name(port_number):
    """Return a friendly service name for a port number."""
    if port_number in PORT_NAMES:
        return PORT_NAMES[port_number]
    return "Port-" + str(port_number)


def split_host_and_port(address_text):
    """
    Split an address string like '127.0.0.1:443' or '[::]:22' into (ip, port_int_or_None).
    Uses simple string splitting so beginners can easily read how it works.
    """
    text = address_text.strip()
    if text == "" or text == "*:*" or text == "*":
        return "*", None

    # Handle IPv6 addresses wrapped in brackets, like [::1]:8080
    if text.startswith("[") and "]:" in text:
        parts = text.rsplit("]:", 1)
        host = parts[0].replace("[", "")
        port_text = parts[1]
    elif ":" in text:
        parts = text.rsplit(":", 1)
        host = parts[0]
        port_text = parts[1]
    else:
        return text, None

    # Remove interface suffix such as %eth0 if present
    if "%" in host:
        host = host.split("%", 1)[0]

    if port_text.isdigit():
        return host, int(port_text)
    return host, None


def extract_program_name(extra_text):
    """
    Extract the program name from ss output like: users:(("firefox",pid=1234,fd=5))
    Returns 'Unknown' if the OS hides the process name (for example without sudo).
    """
    marker = '(("'
    start_index = extra_text.find(marker)
    if start_index == -1:
        return "System / Hidden"

    after_start = extra_text[start_index + len(marker):]
    end_index = after_start.find('"')
    if end_index == -1:
        return "System / Hidden"

    name = after_start[:end_index].strip()
    if name == "":
        return "System / Hidden"
    return name


def clean_state_name(raw_state):
    """Convert ss short state codes into clearer readable words."""
    state = raw_state.upper()
    if state == "ESTAB":
        return "ESTABLISHED"
    if state == "UNCONN":
        return "OPEN (UDP)"
    return state


def get_direction_label(state, local_host, remote_host):
    """Decide whether a connection is Listening, Local, or Outbound/Active."""
    if state == "LISTEN":
        return "Listening"
    if remote_host in ("*", "0.0.0.0", "::"):
        return "Listening"
    if remote_host in ("127.0.0.1", "::1") or local_host == remote_host:
        return "Local"
    return "Active Traffic"


def parse_ss_line(line):
    """Convert one line of 'ss -H -tunap' output into a simple dictionary."""
    parts = line.split()
    if len(parts) < 6:
        return None

    protocol = parts[0].upper()
    state = clean_state_name(parts[1])
    local_raw = parts[4]
    remote_raw = parts[5]

    extra_text = ""
    if len(parts) > 6:
        extra_text = " ".join(parts[6:])

    local_host, local_port = split_host_and_port(local_raw)
    remote_host, remote_port = split_host_and_port(remote_raw)
    program = extract_program_name(extra_text)
    direction = get_direction_label(state, local_host, remote_host)

    return {
        "protocol": protocol,
        "state": state,
        "local_raw": local_raw,
        "remote_raw": remote_raw,
        "local_host": local_host,
        "local_port": local_port,
        "remote_host": remote_host,
        "remote_port": remote_port,
        "program": program,
        "direction": direction,
    }


def get_live_connections():
    """
    Collect all active TCP and UDP network connections and listening sockets.
    Returns (connections_list, source_name).
    """
    connections = []

    # Try 'ss -H -tunap' first (standard on modern Linux)
    try:
        output = subprocess.check_output(
            ["ss", "-H", "-tunap"],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=5,
        )
        for line in output.splitlines():
            clean_line = line.strip()
            if clean_line == "":
                continue
            item = parse_ss_line(clean_line)
            if item is not None:
                connections.append(item)
        return connections, "ss -tunap"
    except Exception:
        pass

    # Fallback: try 'ss -H -tuna' (without process lookup)
    try:
        output = subprocess.check_output(
            ["ss", "-H", "-tuna"],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=5,
        )
        for line in output.splitlines():
            clean_line = line.strip()
            if clean_line == "":
                continue
            item = parse_ss_line(clean_line)
            if item is not None:
                connections.append(item)
        return connections, "ss -tuna"
    except Exception:
        pass

    return connections, "Unavailable"


def get_sample_connections():
    """
    Provide sample network activity data so users can also preview alerts
    when testing on an offline or quiet machine.
    """
    sample_lines = [
        'tcp LISTEN 0 128 0.0.0.0:23 0.0.0.0:* users:(("telnetd",pid=412,fd=3))',
        'tcp LISTEN 0 32 0.0.0.0:21 0.0.0.0:* users:(("vsftpd",pid=520,fd=3))',
        'tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=610,fd=4))',
        'tcp LISTEN 0 50 127.0.0.1:80 0.0.0.0:* users:(("apache2",pid=715,fd=4))',
        'tcp LISTEN 0 10 0.0.0.0:4444 0.0.0.0:* users:(("nc",pid=1921,fd=3))',
        'tcp ESTAB 0 0 192.168.1.14:51422 142.250.183.78:443 users:(("firefox",pid=2201,fd=45))',
        'tcp ESTAB 0 0 192.168.1.14:49810 140.82.121.4:443 users:(("python3",pid=2540,fd=8))',
        'tcp ESTAB 0 0 192.168.1.14:53210 93.184.216.34:80 users:(("curl",pid=2610,fd=5))',
        'udp UNCONN 0 0 192.168.1.14:5353 0.0.0.0:* users:(("avahi-daemon",pid=390,fd=12))',
        'udp UNCONN 0 0 127.0.0.53:53 0.0.0.0:* users:(("systemd-resolve",pid=301,fd=13))',
    ]
    items = []
    for line in sample_lines:
        parsed = parse_ss_line(line)
        if parsed is not None:
            items.append(parsed)
    return items
