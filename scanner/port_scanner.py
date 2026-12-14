import socket
import time

from scanner.service_detection import detect_service


# Common TCP ports
COMMON_PORTS = {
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
    5000: "HTTP (common development port)",
    8080: "HTTP-Proxy"
}


def scan_port(target, port, timeout=2):
    """
    Check whether a TCP port is open.
    """

    try:
        start_time = time.perf_counter()

        with socket.create_connection((target, port), timeout=timeout):
            result = 0

        response_time = round(
            (time.perf_counter() - start_time) * 1000,
            2
        )

        return result == 0, response_time

    except socket.error:
        return False, None


def scan_common_ports(target):
    """
    Scan the predefined list of common TCP ports.
    """

    results = []

    for port, service in COMMON_PORTS.items():

        is_open, response_time = scan_port(target, port)

        if is_open:

            banner = detect_service(target, port)

            results.append({
                "port": port,
                "protocol": "TCP",
                "state": "open",
                "service": service,
                "banner": banner,
                "response_time": response_time
            })

    return results


if __name__ == "__main__":

    target = "127.0.0.1"

    print("=" * 50)
    print("SecureScope Port Scanner")
    print("=" * 50)

    print(f"Target: {target}")
    print()

    results = scan_common_ports(target)

    if not results:

        print("No open common ports found.")

    else:

        for result in results:

            print(
                f"{result['port']}/TCP "
                f"{result['service']} → "
                f"{result['state']} "
                f"({result['response_time']} ms)"
            )

            print(
                f"    Banner: {result['banner']}"
            )