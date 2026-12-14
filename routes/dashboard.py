# ==========================================
# SECURESCOPE DASHBOARD
# ==========================================

from flask import Blueprint, render_template

from database.database import get_connection
from analyzer.risk_engine import calculate_risk, get_risk_level


dashboard_bp = Blueprint(
    "dashboard",
    __name__,
    url_prefix="/dashboard"
)


@dashboard_bp.route("/")
def dashboard():

    connection = get_connection()

    # ======================================
    # BASIC COUNTS
    # ======================================

    total_assessments = connection.execute(
        """
        SELECT COUNT(*)
        FROM assessments
        """
    ).fetchone()[0]

    total_findings = connection.execute(
        """
        SELECT COUNT(*)
        FROM findings
        """
    ).fetchone()[0]

    total_open_ports = connection.execute(
        """
        SELECT COUNT(*)
        FROM ports
        WHERE LOWER(state) = 'open'
        """
    ).fetchone()[0]

    # ======================================
    # SEVERITY COUNTS
    # ======================================

    severity_rows = connection.execute(
        """
        SELECT
            severity,
            COUNT(*) AS count
        FROM findings
        GROUP BY severity
        """
    ).fetchall()

    severity = {
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
        "INFO": 0
    }

    for row in severity_rows:

        level = str(
            row["severity"]
        ).upper()

        if level in severity:
            severity[level] = row["count"]

    # ======================================
    # RECENT ASSESSMENTS
    # ======================================

    recent_rows = connection.execute(
        """
        SELECT
            id,
            target,
            target_type,
            status,
            started_at,
            completed_at
        FROM assessments
        ORDER BY id DESC
        LIMIT 10
        """
    ).fetchall()

    connection.close()

    # ======================================
    # CALCULATE RISK FOR EACH ASSESSMENT
    # ======================================

    recent_assessments = []

    for assessment in recent_rows:

        connection = get_connection()

        findings = connection.execute(
            """
            SELECT
                severity, category
            FROM findings
            WHERE assessment_id = ?
            """,
            (assessment["id"],)
        ).fetchall()

        connection.close()

        finding_data = [
            {
                "severity": finding["severity"], "category": finding["category"]
            }
            for finding in findings
        ]

        risk_score = calculate_risk(
            finding_data
        )

        risk_level = get_risk_level(
            risk_score
        )

        recent_assessments.append(
            {
                "id": assessment["id"],
                "target": assessment["target"],
                "target_type": assessment["target_type"],
                "status": assessment["status"],
                "started_at": assessment["started_at"],
                "completed_at": assessment["completed_at"],
                "finding_count": len(findings),
                "risk_score": risk_score,
                "risk_level": risk_level
            }
        )

    return render_template(
        "dashboard.html",

        total_assessments=total_assessments,
        total_findings=total_findings,
        total_open_ports=total_open_ports,

        severity=severity,

        recent_assessments=recent_assessments
    )