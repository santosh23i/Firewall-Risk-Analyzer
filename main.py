"""
main.py
Entry point for the Firewall Risk Analyzer application.
Run with: python3 main.py
(Optional for full system firewall rules & logs: sudo -E python3 main.py)
"""

from gui import launch_gui


if __name__ == "__main__":
    launch_gui()
