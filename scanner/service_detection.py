import socket


def detect_service(target, port, timeout=2):
    """
    Try to retrieve a basic service banner.
    """

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect((target, port))

            banner = sock.recv(1024).decode(
                errors="ignore"
            ).strip()

            return banner if banner else "No banner received"

    except (socket.timeout, ConnectionRefusedError, OSError):
        return "Unable to detect"


def get_service_name(port):
    """
    Return a common service name based on TCP port.
    """

    services = {
        21: "FTP",
        22: "SSH",
        23: "Telnet",
        25: "SMTP",
        53: "DNS",
        80: "HTTP",
        110: "POP3",
        143: "IMAP",
        443: "HTTPS",
        3306: "MySQL",
        3389: "RDP",
        5432: "PostgreSQL",
        8080: "HTTP-Proxy"
    }

    return services.get(port, "Unknown")


if __name__ == "__main__":

    target = "127.0.0.1"
    port = 22

    service = get_service_name(port)
    banner = detect_service(target, port)

    print(f"Target  : {target}")
    print(f"Port    : {port}")
    print(f"Service : {service}")
    print(f"Banner  : {banner}")