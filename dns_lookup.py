"""
dns_lookup.py
Connects to a DNS server (system DNS from /etc/resolv.conf, or 8.8.8.8 / 1.1.1.1 / 9.9.9.9)
to translate remote IP addresses into readable website and domain names.
Written in simple, beginner-friendly Python without external dependencies.
"""

import os
import shutil
import socket
import subprocess
import threading


# Simple cache so the same IP address is not queried again every 5 seconds
DNS_CACHE = {}

# Friendly website names for common reverse-DNS hostnames returned by DNS servers
KNOWN_WEBSITE_PATTERNS = [
    ("1e100.net", "Google / YouTube"),
    ("googlevideo.com", "YouTube Video"),
    ("ytimg.com", "YouTube"),
    ("googleusercontent.com", "Google Cloud / Docs"),
    ("google.com", "Google"),
    ("github.com", "GitHub"),
    ("githubusercontent.com", "GitHub Files"),
    ("facebook.com", "Facebook"),
    ("fbcdn.net", "Facebook / Meta"),
    ("instagram.com", "Instagram"),
    ("cdninstagram.com", "Instagram"),
    ("whatsapp.net", "WhatsApp"),
    ("cloudflare.com", "Cloudflare"),
    ("one.one.one.one", "Cloudflare DNS"),
    ("dns.google", "Google Public DNS"),
    ("amazonaws.com", "Amazon AWS"),
    ("cloudfront.net", "AWS CloudFront"),
    ("akamaitechnologies.com", "Akamai CDN"),
    ("akamai.net", "Akamai CDN"),
    ("fastly.net", "Fastly CDN"),
    ("microsoft.com", "Microsoft"),
    ("msn.com", "Microsoft MSN"),
    ("live.com", "Microsoft Live"),
    ("office.com", "Microsoft 365"),
    ("apple.com", "Apple"),
    ("icloud.com", "Apple iCloud"),
    ("netflix.com", "Netflix"),
    ("nflxvideo.net", "Netflix"),
    ("discord.com", "Discord"),
    ("discordapp.com", "Discord"),
    ("reddit.com", "Reddit"),
    ("openai.com", "OpenAI"),
    ("kali.org", "Kali Linux"),
    ("ubuntu.com", "Ubuntu"),
    ("debian.org", "Debian"),
    ("python.org", "Python.org"),
    ("example.com", "example.com"),
]

# Used only when the user enables Sample Demo Mode
SAMPLE_HOSTNAMES = {
    "142.250.183.78": "bom07s30-in-f14.1e100.net",
    "140.82.121.4": "lb-140-82-121-4-iad.github.com",
    "93.184.216.34": "www.example.com",
    "185.220.101.44": "tor-exit-node-44.for-privacy.net",
    "45.155.205.91": "scanner-91.example-isp.net",
}


def clear_dns_cache():
    """Clear stored DNS lookups (for example when user changes DNS server)."""
    DNS_CACHE.clear()


def get_system_dns_servers():
    """
    Read configured DNS server IP addresses from /etc/resolv.conf on Linux.
    Falls back to ['8.8.8.8', '1.1.1.1'] if none are readable.
    """
    servers = []
    resolv_path = "/etc/resolv.conf"
    if os.path.exists(resolv_path):
        try:
            with open(resolv_path, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    clean = line.strip()
                    if clean.startswith("#") or clean == "":
                        continue
                    parts = clean.split()
                    if len(parts) >= 2 and parts[0].lower() == "nameserver":
                        servers.append(parts[1])
        except Exception:
            pass

    if len(servers) == 0:
        return ["8.8.8.8", "1.1.1.1"]
    return servers


def get_active_dns_server_ip(dns_setting):
    """
    Return the actual DNS server IP to connect to based on user choice.
    dns_setting can be 'System' or a specific IP such as '8.8.8.8' or '1.1.1.1'.
    """
    if dns_setting == "System" or dns_setting == "":
        system_list = get_system_dns_servers()
        return system_list[0]
    return dns_setting


def is_local_or_special_ip(ip_address):
    """
    Check if an IP address is local, private LAN, wildcard, or multicast
    so we can label it clearly without sending external DNS lookups.
    """
    ip = ip_address.strip()
    if ip in ("", "*", "0.0.0.0", "::", "::1", "127.0.0.1"):
        return True, "Local / This PC"

    if ip.startswith("127."):
        return True, "Localhost"

    if ip.startswith("192.168.") or ip.startswith("10."):
        return True, "Local Network (LAN)"

    # Private range 172.16.0.0 - 172.31.255.255
    if ip.startswith("172."):
        parts = ip.split(".")
        if len(parts) >= 2 and parts[1].isdigit():
            second_num = int(parts[1])
            if 16 <= second_num <= 31:
                return True, "Local Network (LAN)"

    if ip.startswith("fe80:") or ip.startswith("fc") or ip.startswith("fd"):
        return True, "Local IPv6 Network"

    if ip.startswith("224.") or ip.startswith("239.") or ip.startswith("ff"):
        return True, "Multicast Discovery"

    return False, ""


def extract_domain_from_hostname(hostname):
    """
    Turn a long hostname like 'lb-140-82-121-4-iad.github.com'
    into a readable website name like 'GitHub (github.com)' or 'example.com'.
    """
    clean_host = hostname.strip().rstrip(".")
    if clean_host == "":
        return ""

    lower = clean_host.lower()
    for pattern, friendly_name in KNOWN_WEBSITE_PATTERNS:
        if lower == pattern or lower.endswith("." + pattern):
            if friendly_name.lower() == pattern:
                return pattern
            return friendly_name + " (" + pattern + ")"

    parts = clean_host.split(".")
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in ("co", "com", "org", "net", "edu", "gov"):
        return ".".join(parts[-3:])
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return clean_host


def lookup_hostname_via_dns(ip_address, dns_server_ip):
    """
    Connect to the given DNS server (via 'dig' with a 1-second timeout,
    or Python's socket.gethostbyaddr as fallback) to find the hostname.
    Returns (raw_hostname_or_empty, status_note).
    """
    dig_path = shutil.which("dig")
    if dig_path is not None:
        try:
            output = subprocess.check_output(
                [dig_path, "-x", ip_address, "@" + dns_server_ip, "+short", "+time=1", "+tries=1"],
                text=True,
                stderr=subprocess.DEVNULL,
                timeout=2,
            )
            for line in output.splitlines():
                clean = line.strip().rstrip(".")
                # Ignore error/comment lines from dig starting with ';'
                if clean != "" and not clean.startswith(";"):
                    return clean, "DNS (" + dns_server_ip + ")"
            return "", "No PTR record on " + dns_server_ip
        except subprocess.TimeoutExpired:
            return "", "DNS timeout (" + dns_server_ip + ")"
        except Exception:
            pass

    # Fallback: use Python built-in reverse DNS resolver
    old_timeout = socket.getdefaulttimeout()
    try:
        socket.setdefaulttimeout(1.5)
        hostname, _aliases, _ips = socket.gethostbyaddr(ip_address)
        clean = hostname.strip().rstrip(".")
        if clean != "":
            return clean, "System DNS"
    except Exception:
        pass
    finally:
        socket.setdefaulttimeout(old_timeout)

    return "", "Unresolved IP"


def resolve_ip_to_website(ip_address, dns_setting="System", sample_mode=False):
    """
    Look up one remote IP address and return a dictionary:
    {
        'ip': ip_address,
        'website': friendly website or local label,
        'hostname': full DNS hostname (or empty),
        'dns_server': DNS server IP used,
        'status': explanation of lookup,
        'is_website': True if a public domain name was found,
    }
    """
    ip = ip_address.strip()
    is_local, local_label = is_local_or_special_ip(ip)
    if is_local:
        return {
            "ip": ip,
            "website": local_label,
            "hostname": "",
            "dns_server": "-",
            "status": "Local or private address",
            "is_website": False,
        }

    dns_server_ip = get_active_dns_server_ip(dns_setting)
    cache_key = (ip, dns_server_ip, sample_mode)
    if cache_key in DNS_CACHE:
        return DNS_CACHE[cache_key]

    raw_hostname = ""
    lookup_status = ""

    if sample_mode and ip in SAMPLE_HOSTNAMES:
        raw_hostname = SAMPLE_HOSTNAMES[ip]
        lookup_status = "Sample DNS (" + dns_server_ip + ")"
    else:
        raw_hostname, lookup_status = lookup_hostname_via_dns(ip, dns_server_ip)

        # If custom/system DNS returned nothing and user selected 'System',
        # try Google Public DNS (8.8.8.8) as a secondary DNS check.
        if raw_hostname == "" and dns_setting == "System" and dns_server_ip != "8.8.8.8":
            fallback_host, fallback_status = lookup_hostname_via_dns(ip, "8.8.8.8")
            if fallback_host != "":
                raw_hostname = fallback_host
                dns_server_ip = "8.8.8.8"
                lookup_status = fallback_status

    if raw_hostname != "":
        website_label = extract_domain_from_hostname(raw_hostname)
        result = {
            "ip": ip,
            "website": website_label,
            "hostname": raw_hostname,
            "dns_server": dns_server_ip,
            "status": lookup_status,
            "is_website": True,
        }
    else:
        result = {
            "ip": ip,
            "website": "No Domain (" + ip + ")",
            "hostname": "",
            "dns_server": dns_server_ip,
            "status": lookup_status,
            "is_website": False,
        }

    DNS_CACHE[cache_key] = result
    return result


def resolve_many_ips(ip_list, dns_setting="System", sample_mode=False):
    """
    Resolve a list of IP addresses using small worker threads so multiple
    remote IPs finish quickly instead of waiting one by one.
    Returns a dictionary mapping ip -> lookup_result_dict.
    """
    unique_ips = []
    for ip in ip_list:
        clean = ip.strip()
        if clean != "" and clean not in unique_ips:
            unique_ips.append(clean)

    results = {}
    threads = []

    def lookup_worker(target_ip):
        results[target_ip] = resolve_ip_to_website(
            target_ip, dns_setting=dns_setting, sample_mode=sample_mode
        )

    for target_ip in unique_ips:
        # Already cached or local? Resolve immediately without spawning a thread
        is_local, _lbl = is_local_or_special_ip(target_ip)
        dns_server_ip = get_active_dns_server_ip(dns_setting)
        if is_local or (target_ip, dns_server_ip, sample_mode) in DNS_CACHE:
            results[target_ip] = resolve_ip_to_website(
                target_ip, dns_setting=dns_setting, sample_mode=sample_mode
            )
        else:
            t = threading.Thread(target=lookup_worker, args=(target_ip,), daemon=True)
            threads.append(t)
            t.start()

    for t in threads:
        t.join(timeout=2.5)

    # Ensure every requested IP has an entry even if a thread timed out
    for target_ip in unique_ips:
        if target_ip not in results:
            results[target_ip] = {
                "ip": target_ip,
                "website": "Lookup Timed Out",
                "hostname": "",
                "dns_server": get_active_dns_server_ip(dns_setting),
                "status": "DNS timeout",
                "is_website": False,
            }

    return results
