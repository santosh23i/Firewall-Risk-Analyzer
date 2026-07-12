import socket

def scan_ports():
    open_ports = []
    for port in [21, 22, 23, 80, 443]:
        s = socket.socket()
        s.settimeout(0.5)
        try:
            s.connect(("127.0.0.1", port))
            open_ports.append(port)
        except:
            pass
        s.close()
    return open_ports