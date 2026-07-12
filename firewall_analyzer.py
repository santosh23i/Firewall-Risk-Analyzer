import subprocess

def check_firewall():
    try:
        result = subprocess.check_output(["ufw", "status"], text=True)
        if "inactive" in result:
            return "Disabled"
        return "Enabled"
    except:
        return "Not Installed"