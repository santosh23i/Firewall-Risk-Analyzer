<div align="center">

# 🛡️ Firewall Risk Analyzer

### *Midnight Shield — Pure Python & Tkinter Security Dashboard*

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.10+">
  <img src="https://img.shields.io/badge/GUI-Pure%20Tkinter-06B6D4?style=for-the-badge" alt="Pure Tkinter">
  <img src="https://img.shields.io/badge/Dependencies-Zero-10B981?style=for-the-badge" alt="Zero Dependencies">
  <img src="https://img.shields.io/badge/Platform-Linux-FCC624?style=for-the-badge&logo=linux&logoColor=black" alt="Linux">
  <img src="https://img.shields.io/badge/Cybersecurity-Educational-EF4444?style=for-the-badge" alt="Cybersecurity Educational">
</p>

<p align="center">
  A beginner-friendly Python cybersecurity application that monitors <strong>Firewall Rules & Logs</strong>, <strong>Live Network Connections</strong>, <strong>Open Ports</strong>, and <strong>DNS-Resolved Websites</strong> — translating everything into plain English through a sleek <strong>Midnight Shield</strong> Tkinter dashboard.
</p>

<p align="center">
  <a href="#-overview">Overview</a> •
  <a href="#-features">Features</a> •
  <a href="#-dashboard-controls--tabs">Controls</a> •
  <a href="#-how-it-works">How It Works</a> •
  <a href="#-installation">Installation</a> •
  <a href="#-running-the-application">Run App</a>
</p>

</div>

---

## 📖 Overview

**Firewall Risk Analyzer** (*Midnight Shield*) is an educational cybersecurity desktop application built in pure Python with zero third-party packages. It brings together firewall inspection, live socket monitoring, port risk analysis, and reverse-DNS website tracking in one easy-to-read interface.

Instead of showing confusing raw terminal dumps, the analyzer scores your current security posture from **0 to 100** and tells you in **simple, beginner-friendly English** what your firewall and network are doing, which websites are being accessed, why a port might be risky, and how to fix it.

> [!WARNING]
> **Disclaimer:** This project is intended **only for educational purposes, cybersecurity learning, and authorized security assessments** on systems you own or have explicit permission to inspect.

---

## ✨ Features

* 🖥️ **Midnight Shield Tkinter GUI** — Dark cybersecurity dashboard built strictly with standard-library `tkinter`, `tkinter.ttk`, and `tk.Canvas` (KPI cards, live semi-circular Risk Gauge, color-coded tables, and scrollbars).
* 🔥 **Multi-Firewall Inspection** — Checks status, rules, and packet logs across `ufw`, `firewalld`, `iptables`, and `nftables`, plus `/var/log/ufw.log`, `/var/log/kern.log`, `/var/log/syslog`, and `journalctl`.
* 🌐 **Live Network Activity Monitor** — Lists active TCP/UDP connections, listening sockets, connection states, local/remote endpoints, and application names via `ss`.
* 🔍 **DNS Lookup & Website Tracking** — Connects to your system DNS (`/etc/resolv.conf`), `8.8.8.8`, `1.1.1.1`, `9.9.9.9`, or a custom DNS server to translate remote IPs into readable website and domain names.
* 🚪 **Port Scanner & Exposure Check** — Scans 24 common TCP ports, merges them with live listening sockets, and clearly separates `Local Only` (`127.0.0.1`) services from `Exposed to Network` (`0.0.0.0`) ports.
* 🧠 **Plain-English Activity Advisor** — Calculates a `0–100` Risk Score (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`), labels every item (`SAFE`, `WARNING`, `ALERT`, `HIGH RISK`), and provides clear remediation tips.
* 🧪 **Sample Demo Mode & Report Export** — Includes an offline `Mode: Sample` preview toggle and one-click `.txt` report saving.
* 📖 **Beginner-Readable Codebase** — Written with simple functions, basic dictionaries/lists, and zero external `pip` dependencies.

---

## 🎛️ Dashboard Controls & Tabs

### Interactive Tabs

| Tab | What It Shows |
| :--- | :--- |
| **Live Network Activity** | Unified view of active connections, listening ports, resolved website names, and firewall log alerts |
| **Open Ports** | Listening services, bind addresses (`0.0.0.0` vs `127.0.0.1`), risk levels, and fix advice |
| **Firewall Rules** | Active rules parsed from `ufw` or `iptables` (with helpful `sudo` guidance if elevated access is needed) |
| **Advisor Report & Logs** | Full plain-English summary report, accessed websites list, and export-ready breakdown |

### Toolbar & Filters

| Control | Action |
| :--- | :--- |
| **`DNS: System` Pill** | **Left-click** to cycle `System` → `8.8.8.8` → `1.1.1.1` → `9.9.9.9` · **Right-click** to enter a custom DNS IP |
| **`Mode: Live PC / Sample`** | Toggle between real system monitoring and realistic sample alert data for offline testing |
| **`Auto Scan`** | Enable or disable automatic background scanning every **5 seconds** |
| **Quick Filter Pills** | Filter rows instantly by `All`, `Websites`, `Risky`, `Listening`, or `Active` + live search box |
| **Row Inspector** | **Double-click** any row to open a detailed popup showing the full DNS hostname, risk reason, and recommended fix |
| **`Export Report`** | Save the complete plain-English activity report to a `.txt` file |

---

## 🛠️ Technologies Used

| Technology | Purpose |
| :--- | :--- |
| **Python 3** | Core programming language (standard library only) |
| **Tkinter / ttk / Canvas** | Graphical user interface, Risk Gauge, and styled tables |
| **Socket** | Local TCP port scanning & fallback reverse-DNS resolution |
| **Subprocess** | Running Linux system utilities (`ss`, `dig`, `ufw`, `iptables`, `nft`, `firewall-cmd`) |
| **Threading** | Non-blocking scans and concurrent DNS lookups |
| **OS & Shutil** | Reading Linux config/log files and locating system binaries |

---

## 📂 Project Structure

```text
Firewall-Risk-Analyzer/
│
├── README.md               # Project documentation
├── main.py                 # Application entry point
├── gui.py                  # Midnight Shield pure-Tkinter user interface
├── dns_lookup.py           # Connects to DNS servers to resolve remote IPs into websites
├── network_monitor.py      # Reads active TCP/UDP connections & listening sockets via ss
├── port_scanner.py         # Scans local TCP ports and checks network exposure
├── firewall_analyzer.py    # Checks UFW / firewalld / iptables / nftables status, rules & logs
└── risk_engine.py          # Computes 0–100 risk score, plain-English advice & text reports
```

---

## ⚙️ How It Works

### 1️⃣ Firewall Inspection (`firewall_analyzer.py`)
Detects the active firewall manager (`UFW`, `firewalld`, `iptables`, or `nftables`), reads configured rules and default policies, and checks kernel/UFW logs for recently blocked or allowed packets.

### 2️⃣ Network & Port Monitoring (`network_monitor.py` & `port_scanner.py`)
Collects live TCP/UDP connections and listening sockets via `ss`, runs a quick local port check across 24 common ports, and flags whether each open port is safely bound to `127.0.0.1` or exposed to the network.

### 3️⃣ DNS Server Website Resolution (`dns_lookup.py`)
Queries your selected DNS server (`/etc/resolv.conf`, `8.8.8.8`, `1.1.1.1`, `9.9.9.9`, or a custom IP) with caching and short timeouts to turn external IP addresses into recognizable domain and website names.

### 4️⃣ Plain-English Risk Assessment (`risk_engine.py`)
Combines firewall status, open ports, active connections, and log events into a transparent **0–100 Risk Score** and writes clear advisor cards explaining what is safe, what needs attention, and what to fix.

### 5️⃣ Midnight Shield Dashboard (`gui.py`)
Displays the live Risk Gauge, KPI summary cards, advisor notes, searchable/filterable tables, row inspector popup, and report exporter without freezing the interface.

---

## 🚀 Installation

Clone the repository:

```bash
git clone https://github.com/santosh23i/Firewall-Risk-Analyzer.git
cd Firewall-Risk-Analyzer
```

Verify Python 3 and Tkinter are available:

```bash
python3 --version
python3 -m tkinter
```

*(On Debian / Ubuntu / Kali Linux, if Tkinter is missing, install it with `sudo apt install python3-tk`.)*

---

## ▶️ Running the Application

Run in standard user mode (shows live connections, open ports, DNS website lookups, and readable UFW status):

```bash
python3 main.py
```

Run with `sudo` (recommended on Linux to inspect kernel `iptables`/`nftables` rules, `/var/log/ufw.log`, and every system process name):

```bash
sudo -E python3 main.py
```

---

## 📚 Learning Objectives

This project demonstrates practical implementation of:

* Beginner-friendly modular Python programming
* Desktop GUI design with pure `tkinter`, `ttk.Treeview`, and `tk.Canvas`
* Concurrent network & DNS queries using `threading`
* Linux firewall auditing (`ufw`, `iptables`, `nftables`, `firewalld`)
* Socket inspection, port exposure analysis, and reverse-DNS resolution
* Translating low-level security telemetry into clear user-facing explanations

---

## 📋 Requirements

* **Python 3.10 or later**
* **Tkinter** (standard library GUI module)
* **Linux environment** (`ss`, `dig`, and optionally `ufw` / `iptables` / `nftables` / `firewalld`)

No external Python (`pip`) packages are required.

---

## 🚀 Future Enhancements

* 📄 Export reports to **CSV / JSON / PDF** formats
* 📈 Live connection timeline charts inside `tk.Canvas`
* 🌍 Optional IP geolocation & ASN lookup
* 🛡️ Rule-creation helper for UFW (`allow` / `deny` from GUI)
* 🪟 Cross-platform Windows Defender Firewall (`netsh`) support

---

## 🤝 Contributing

Contributions are welcome!

1. Fork the repository.
2. Create a new feature branch (`git checkout -b feature/your-feature`).
3. Commit your changes (`git commit -m "Add your feature"`).
4. Push to the branch (`git push origin feature/your-feature`).
5. Open a Pull Request on [GitHub](https://github.com/santosh23i/Firewall-Risk-Analyzer).

---

## 👨‍💻 Author

**Santosh Ingle**

* GitHub: [@santosh23i](https://github.com/santosh23i)
* Repository: [Firewall-Risk-Analyzer](https://github.com/santosh23i/Firewall-Risk-Analyzer)

---

## ⭐ Show Your Support

If you found this project helpful or learned something from it, consider giving it a **⭐ Star** on [GitHub](https://github.com/santosh23i/Firewall-Risk-Analyzer). Your support helps motivate future open-source projects!

---

<p align="center">
  <strong>🔐 Learn • Analyze • Secure</strong>
</p>
