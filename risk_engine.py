def calculate_risk(fw_status, ports):
    score = 0

    if fw_status == "Disabled":
        score += 30

    dangerous_ports = [21, 23, 445]
    for port in ports:
        if port in dangerous_ports:
            score += 20

    return min(score, 100)