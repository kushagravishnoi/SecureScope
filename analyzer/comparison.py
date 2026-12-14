# ==========================================
# SECURESCOPE SCAN COMPARISON ENGINE
# ==========================================

from database.database import get_connection
from analyzer.risk_engine import calculate_risk, get_risk_level


def get_scan_data(assessment_id):
    """
    Retrieve ports and findings belonging to an assessment.
    """

    connection = get_connection()

    assessment = connection.execute(
        """
        SELECT id, target, target_type, status, started_at, completed_at
        FROM assessments
        WHERE id = ?
        """,
        (assessment_id,)
    ).fetchone()

    if not assessment:
        connection.close()
        return None

    ports = connection.execute(
        """
        SELECT
            p.port,
            p.protocol,
            p.state,
            p.service
        FROM ports p
        JOIN assets a
            ON p.asset_id = a.id
        WHERE a.assessment_id = ?
        """,
        (assessment_id,)
    ).fetchall()

    findings = connection.execute(
        """
        SELECT
            title,
            severity,
            category,
            description,
            recommendation,
            status
        FROM findings
        WHERE assessment_id = ?
        """,
        (assessment_id,)
    ).fetchall()

    connection.close()

    port_data = [
        {
            "port": row["port"],
            "protocol": row["protocol"],
            "state": row["state"],
            "service": row["service"]
        }
        for row in ports
    ]

    finding_data = [
        {
            "title": row["title"],
            "severity": row["severity"],
            "category": row["category"],
            "description": row["description"],
            "recommendation": row["recommendation"],
            "status": row["status"]
        }
        for row in findings
    ]

    risk_score = calculate_risk(finding_data)

    return {
        "id": assessment["id"],
        "target": assessment["target"],
        "target_type": assessment["target_type"],
        "status": assessment["status"],
        "started_at": assessment["started_at"],
        "completed_at": assessment["completed_at"],
        "ports": port_data,
        "findings": finding_data,
        "open_ports": len([
            p for p in port_data
            if p["state"].lower() == "open"
        ]),
        "finding_count": len(finding_data),
        "risk_score": risk_score,
        "risk_level": get_risk_level(risk_score)
    }


def compare_ports(previous_ports, current_ports):
    """
    Compare open ports between two scans.
    """

    previous_set = {
        (p["port"], p["protocol"])
        for p in previous_ports
        if p["state"].lower() == "open"
    }

    current_set = {
        (p["port"], p["protocol"])
        for p in current_ports
        if p["state"].lower() == "open"
    }

    added = current_set - previous_set
    removed = previous_set - current_set
    unchanged = previous_set & current_set

    return {
        "added": sorted(added),
        "removed": sorted(removed),
        "unchanged": sorted(unchanged)
    }


def compare_findings(previous_findings, current_findings):
    """
    Compare findings using their titles as identifiers.
    """

    previous_titles = {
        finding["title"]
        for finding in previous_findings
    }

    current_titles = {
        finding["title"]
        for finding in current_findings
    }

    new_findings = current_titles - previous_titles
    resolved_findings = previous_titles - current_titles
    unchanged_findings = previous_titles & current_titles

    return {
        "new": sorted(new_findings),
        "resolved": sorted(resolved_findings),
        "unchanged": sorted(unchanged_findings)
    }


def compare_scans(previous_id, current_id):
    """
    Compare two SecureScope assessments.
    """

    previous = get_scan_data(previous_id)
    current = get_scan_data(current_id)

    if not previous:
        raise ValueError(
            f"Previous assessment {previous_id} was not found."
        )

    if not current:
        raise ValueError(
            f"Current assessment {current_id} was not found."
        )

    port_changes = compare_ports(
        previous["ports"],
        current["ports"]
    )

    finding_changes = compare_findings(
        previous["findings"],
        current["findings"]
    )

    risk_difference = round(
        current["risk_score"] - previous["risk_score"],
        2
    )

    return {
        "previous": previous,
        "current": current,
        "port_changes": port_changes,
        "finding_changes": finding_changes,
        "risk_difference": risk_difference,
        "port_difference":
            current["open_ports"] - previous["open_ports"],
        "finding_difference":
            current["finding_count"] - previous["finding_count"]
    }


if __name__ == "__main__":

    print("=" * 60)
    print("SECURESCOPE SCAN COMPARISON ENGINE")
    print("=" * 60)

    print("""
Usage:

    from analyzer.comparison import compare_scans

    result = compare_scans(previous_id, current_id)
    """)