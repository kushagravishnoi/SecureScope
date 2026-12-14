import socket
import time
from database.database import get_connection


def resolve_target(target):
    """
    Resolve a hostname or IP address.
    Returns the resolved IP address.
    """

    try:
        ip_address = socket.gethostbyname(target)
        return ip_address

    except socket.gaierror:
        return None


def check_reachability(target, timeout=2):
    """
    Check whether the target can be reached.

    Returns:
        status, response_time
    """

    start_time = time.perf_counter()

    try:
        ip_address = resolve_target(target)

        if not ip_address:
            return "unresolved", None

        # Create a TCP connection to a common service port.
        # This is a basic reachability check, not a full port scan.
        connection = socket.create_connection(
            (ip_address, 80),
            timeout=timeout
        )

        connection.close()

        response_time = round(
            (time.perf_counter() - start_time) * 1000,
            2
        )

        return "online", response_time

    except (socket.timeout, ConnectionRefusedError, OSError):

        response_time = round(
            (time.perf_counter() - start_time) * 1000,
            2
        )

        # Host may still be alive even if port 80 is closed.
        return "reachable", response_time
def save_asset(assessment_id, target):
    """
    Scan a target and save the asset information
    into the database.
    """

    ip_address = resolve_target(target)
    status, response_time = check_reachability(target)

    connection = get_connection()

    cursor = connection.execute(
        """
        INSERT INTO assets
        (
            assessment_id,
            target,
            hostname,
            ip_address,
            status,
            response_time
        )
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (
            assessment_id,
            target,
            target,
            ip_address,
            status,
            response_time
        )
    )

    connection.commit()

    asset_id = cursor.lastrowid

    connection.close()

    return asset_id
if __name__ == "__main__":

    connection = get_connection()

    cursor = connection.execute(
        """
        INSERT INTO projects
        (user_id, name, description)
        VALUES (?, ?, ?)
        """,
        (1, "Local Security Lab", "Testing SecureScope")
    )

    project_id = cursor.lastrowid

    cursor = connection.execute(
        """
        INSERT INTO assessments
        (project_id, target, target_type, status)
        VALUES (?, ?, ?, ?)
        """,
        (project_id, "localhost", "host", "completed")
    )

    assessment_id = cursor.lastrowid

    connection.commit()
    connection.close()

    asset_id = save_asset(
        assessment_id,
        "localhost"
    )

    print("Assessment ID:", assessment_id)
    print("Asset ID:", asset_id)

