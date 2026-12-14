# ==========================================
# SECURESCOPE FINDING REPOSITORY
# ==========================================

from database.database import get_connection


# ==========================================
# CREATE FINDING
# ==========================================

def create_finding(
    assessment_id,
    asset_id,
    title,
    description,
    severity,
    evidence,
    recommendation,
    category="General"
):
    """
    Create a new security finding.
    """

    connection = get_connection()

    cursor = connection.execute(
        """
        INSERT INTO findings
        (
            assessment_id,
            asset_id,
            title,
            description,
            severity,
            category,
            evidence,
            recommendation,
            status
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            assessment_id,
            asset_id,
            title,
            description,
            severity.upper(),
            category or "General",
            evidence,
            recommendation,
            "Open"
        )
    )

    finding_id = cursor.lastrowid

    connection.commit()
    connection.close()

    return finding_id


# ==========================================
# GET FINDING BY ID
# ==========================================

def get_finding(finding_id):
    """
    Retrieve one finding.
    """

    connection = get_connection()

    finding = connection.execute(
        """
        SELECT *
        FROM findings
        WHERE id = ?
        """,
        (finding_id,)
    ).fetchone()

    connection.close()

    if finding:
        return dict(finding)

    return None


# ==========================================
# GET ALL FINDINGS
# ==========================================

def get_all_findings():
    """
    Retrieve all findings.
    """

    connection = get_connection()

    findings = connection.execute(
        """
        SELECT *
        FROM findings
        ORDER BY
            CASE severity
                WHEN 'CRITICAL' THEN 1
                WHEN 'HIGH' THEN 2
                WHEN 'MEDIUM' THEN 3
                WHEN 'LOW' THEN 4
                ELSE 5
            END,
            id DESC
        """
    ).fetchall()

    connection.close()

    return [
        dict(finding)
        for finding in findings
    ]


# ==========================================
# GET FINDINGS BY ASSESSMENT
# ==========================================

def get_findings_by_assessment(
    assessment_id
):
    """
    Retrieve findings belonging
    to one assessment.
    """

    connection = get_connection()

    findings = connection.execute(
        """
        SELECT *
        FROM findings
        WHERE assessment_id = ?
        ORDER BY
            CASE severity
                WHEN 'CRITICAL' THEN 1
                WHEN 'HIGH' THEN 2
                WHEN 'MEDIUM' THEN 3
                WHEN 'LOW' THEN 4
                ELSE 5
            END,
            id DESC
        """,
        (assessment_id,)
    ).fetchall()

    connection.close()

    return [
        dict(finding)
        for finding in findings
    ]


# ==========================================
# UPDATE FINDING STATUS
# ==========================================

def update_finding_status(
    finding_id,
    status
):
    """
    Update finding workflow status.

    Allowed:
        Open
        In Review
        Resolved
    """

    allowed_statuses = {
        "Open",
        "In Review",
        "Resolved"
    }

    if status not in allowed_statuses:
        raise ValueError(
            "Invalid finding status."
        )

    connection = get_connection()

    connection.execute(
        """
        UPDATE findings
        SET status = ?
        WHERE id = ?
        """,
        (
            status,
            finding_id
        )
    )

    connection.commit()
    connection.close()


# ==========================================
# DELETE FINDING
# ==========================================

def delete_finding(finding_id):
    """
    Delete a finding.
    """

    connection = get_connection()

    connection.execute(
        """
        DELETE FROM findings
        WHERE id = ?
        """,
        (finding_id,)
    )

    connection.commit()
    connection.close()


# ==========================================
# FINDING STATISTICS
# ==========================================

def get_finding_statistics():
    """
    Return overall finding statistics.
    """

    connection = get_connection()

    total = connection.execute(
        """
        SELECT COUNT(*)
        FROM findings
        """
    ).fetchone()[0]

    critical = connection.execute(
        """
        SELECT COUNT(*)
        FROM findings
        WHERE severity = 'CRITICAL'
        """
    ).fetchone()[0]

    high = connection.execute(
        """
        SELECT COUNT(*)
        FROM findings
        WHERE severity = 'HIGH'
        """
    ).fetchone()[0]

    medium = connection.execute(
        """
        SELECT COUNT(*)
        FROM findings
        WHERE severity = 'MEDIUM'
        """
    ).fetchone()[0]

    low = connection.execute(
        """
        SELECT COUNT(*)
        FROM findings
        WHERE severity = 'LOW'
        """
    ).fetchone()[0]

    open_count = connection.execute(
        """
        SELECT COUNT(*)
        FROM findings
        WHERE status = 'Open'
        """
    ).fetchone()[0]

    resolved_count = connection.execute(
        """
        SELECT COUNT(*)
        FROM findings
        WHERE status = 'Resolved'
        """
    ).fetchone()[0]

    connection.close()

    return {
        "total": total,
        "critical": critical,
        "high": high,
        "medium": medium,
        "low": low,
        "open": open_count,
        "resolved": resolved_count
    }


# ==========================================
# TEST PROGRAM
# ==========================================

if __name__ == "__main__":

    print("=" * 60)
    print("SECURESCOPE FINDING REPOSITORY TEST")
    print("=" * 60)

    findings = get_all_findings()

    print(
        f"\nTotal findings: "
        f"{len(findings)}"
    )

    for finding in findings:

        print(
            f"\nID: {finding['id']}"
        )

        print(
            f"Title: "
            f"{finding['title']}"
        )

        print(
            f"Severity: "
            f"{finding['severity']}"
        )

        print(
            f"Status: "
            f"{finding['status']}"
        )

    print("\nStatistics:")

    statistics = get_finding_statistics()

    for key, value in statistics.items():

        print(
            f"{key.capitalize():<10}: "
            f"{value}"
        )

    print("\n" + "=" * 60)
    print("TEST COMPLETED")
    print("=" * 60)