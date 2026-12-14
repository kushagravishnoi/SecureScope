from database.database import get_connection


def get_dashboard_statistics():
    connection = get_connection()

    statistics = {}

    # Total assessments
    row = connection.execute(
        "SELECT COUNT(*) AS total FROM assessments"
    ).fetchone()
    statistics["total_assessments"] = row["total"]

    # Completed assessments
    row = connection.execute(
        """
        SELECT COUNT(*) AS total
        FROM assessments
        WHERE status = 'completed'
        """
    ).fetchone()
    statistics["completed_assessments"] = row["total"]

    # Total findings
    row = connection.execute(
        "SELECT COUNT(*) AS total FROM findings"
    ).fetchone()
    statistics["total_findings"] = row["total"]

    # Critical findings
    row = connection.execute(
        """
        SELECT COUNT(*) AS total
        FROM findings
        WHERE UPPER(severity) = 'CRITICAL'
        """
    ).fetchone()
    statistics["critical"] = row["total"]

    # High findings
    row = connection.execute(
        """
        SELECT COUNT(*) AS total
        FROM findings
        WHERE UPPER(severity) = 'HIGH'
        """
    ).fetchone()
    statistics["high"] = row["total"]

    # Medium findings
    row = connection.execute(
        """
        SELECT COUNT(*) AS total
        FROM findings
        WHERE UPPER(severity) = 'MEDIUM'
        """
    ).fetchone()
    statistics["medium"] = row["total"]

    # Low findings
    row = connection.execute(
        """
        SELECT COUNT(*) AS total
        FROM findings
        WHERE UPPER(severity) = 'LOW'
        """
    ).fetchone()
    statistics["low"] = row["total"]

    # Open findings
    row = connection.execute(
        """
        SELECT COUNT(*) AS total
        FROM findings
        WHERE status = 'Open'
        """
    ).fetchone()
    statistics["open_findings"] = row["total"]

    # Resolved findings
    row = connection.execute(
        """
        SELECT COUNT(*) AS total
        FROM findings
        WHERE status = 'Resolved'
        """
    ).fetchone()
    statistics["resolved_findings"] = row["total"]

    connection.close()

    return statistics


def get_recent_assessments(limit=10):
    connection = get_connection()

    rows = connection.execute(
        """
        SELECT
            id,
            project_id,
            target,
            target_type,
            status,
            started_at,
            completed_at
        FROM assessments
        ORDER BY id DESC
        LIMIT ?
        """,
        (limit,)
    ).fetchall()

    connection.close()

    return [dict(row) for row in rows]


def get_finding_distribution():
    connection = get_connection()

    rows = connection.execute(
        """
        SELECT
            UPPER(severity) AS severity,
            COUNT(*) AS count
        FROM findings
        GROUP BY UPPER(severity)
        """
    ).fetchall()

    connection.close()

    distribution = {
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
        "INFO": 0
    }

    for row in rows:
        severity = row["severity"]
        if severity in distribution:
            distribution[severity] = row["count"]

    return distribution