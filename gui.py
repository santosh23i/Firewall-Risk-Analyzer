import tkinter as tk
from firewall_analyzer import check_firewall
from port_scanner import scan_ports
from risk_engine import calculate_risk

def launch_gui():
    window = tk.Tk()
    window.title("Firewall RiskA nalyzer")
    window.geometry("600x400")

    output = tk.Text(window, height=15, width=70)
    output.pack()

    def run_scan():
        fw_status = check_firewall()
        ports = scan_ports()
        score = calculate_risk(fw_status, ports)

        output.delete(1.0, tk.END)
        output.insert(tk.END, f"Firewall Status: {fw_status}\n")
        output.insert(tk.END, f"Open Ports: {ports}\n")
        output.insert(tk.END, f"Risk Score: {score}/100\n")

    scan_btn = tk.Button(window, text="Run Full Scan", command=run_scan)
    scan_btn.pack()

    window.mainloop()