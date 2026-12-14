# ==========================================
# SECURESCOPE SCAN HISTORY & COMPARISON
# ==========================================

from flask import Blueprint, render_template, request

from database.database import get_connection
from analyzer.risk_engine import calculate_risk, get_risk_level
from analyzer.comparison import compare_scans


history_bp = Blueprint(
    "history",
    __name__,
    url_prefix="/history"
)


# ==========================================
# SCAN HISTORY
# ==========================================

@history_bp.route("/")
def history():
    """
    Display previous SecureScope assessments.

    Optional query parameter:
        /history/?target=127.0.0.1
    """

    target = request.args.get(
        "target",
        ""
    ).strip()

    connection = get_connection()

    # ------------------------------------------
    # Get assessments
    # ------------------------------------------

    if target:

        assessments = connection.execute(
            """
            SELECT
                id,
                target,
                target_type,
                status,
                started_at,
                completed_at
            FROM assessments
            WHERE target = ?
            ORDER BY id DESC
            """,
            (target,)
        ).fetchall()

    else:

        assessments = connection.execute(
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
            """
        ).fetchall()

    connection.close()


    # ------------------------------------------
    # Build history data
    # ------------------------------------------

    history_data = []

    for assessment in assessments:

        assessment_id = assessment["id"]

        connection = get_connection()


        # --------------------------------------
        # Finding count
        # --------------------------------------

        finding_count = connection.execute(
            """
            SELECT COUNT(*)
            FROM findings
            WHERE assessment_id = ?
            """,
            (assessment_id,)
        ).fetchone()[0]


        # --------------------------------------
        # Open port count
        # --------------------------------------

        open_ports = connection.execute(
            """
            SELECT COUNT(*)
            FROM ports p

            JOIN assets a
                ON p.asset_id = a.id

            WHERE a.assessment_id = ?
            AND LOWER(p.state) = 'open'
            """,
            (assessment_id,)
        ).fetchone()[0]


        # --------------------------------------
        # Retrieve findings
        # --------------------------------------

        findings = connection.execute(
            """
            SELECT
                severity,
                category,
                title
            FROM findings
            WHERE assessment_id = ?
            """,
            (assessment_id,)
        ).fetchall()

        connection.close()


        # --------------------------------------
        # Convert findings into dictionaries
        # --------------------------------------

        finding_data = []

        for finding in findings:

            finding_data.append(
                {
                    "severity": finding["severity"],
                    "category": finding["category"],
                    "title": finding["title"]
                }
            )


        # --------------------------------------
        # Calculate risk
        # --------------------------------------

        risk_score = calculate_risk(
            finding_data
        )

        risk_level = get_risk_level(
            risk_score
        )


        # --------------------------------------
        # Add assessment to history
        # --------------------------------------

        history_data.append(
            {
                "id": assessment["id"],
                "target": assessment["target"],
                "target_type": assessment["target_type"],
                "status": assessment["status"],
                "started_at": assessment["started_at"],
                "completed_at": assessment["completed_at"],

                "open_ports": open_ports,

                "finding_count": finding_count,

                "risk_score": risk_score,

                "risk_level": risk_level
            }
        )


    # ------------------------------------------
    # Render history page
    # ------------------------------------------

    return render_template(
        "history.html",
        history=history_data,
        target=target
    )


# ==========================================
# SCAN COMPARISON
# ==========================================

@history_bp.route(
    "/compare/<int:previous_id>/<int:current_id>"
)
def compare(previous_id, current_id):
    """
    Compare two SecureScope assessments.

    Example:

        /history/compare/4/5

    where:

        4 = previous assessment
        5 = current assessment
    """

    comparison = None
    error = None


    try:

        comparison = compare_scans(
            previous_id,
            current_id
        )

    except ValueError as e:

        error = str(e)

    except Exception as e:

        error = (
            "Unable to compare scans: "
            + str(e)
        )


    return render_template(
        "comparison.html",
        comparison=comparison,
        error=error
    )


# ==========================================
# DIRECT ASSESSMENT HISTORY
# ==========================================

@history_bp.route("/scan/<int:assessment_id>")
def scan_details(assessment_id):
    """
    Display detailed information about
    a specific historical assessment.
    """

    connection = get_connection()


    # ------------------------------------------
    # Assessment
    # ------------------------------------------

    assessment = connection.execute(
        """
        SELECT
            id,
            target,
            target_type,
            status,
            started_at,
            completed_at
        FROM assessments
        WHERE id = ?
        """,
        (assessment_id,)
    ).fetchone()


    if not assessment:

        connection.close()

        return (
            "Assessment not found.",
            404
        )


    # ------------------------------------------
    # Assets
    # ------------------------------------------

    assets = connection.execute(
        """
        SELECT
            id,
            target,
            hostname,
            ip_address,
            status,
            response_time
        FROM assets
        WHERE assessment_id = ?
        """,
        (assessment_id,)
    ).fetchall()


    # ------------------------------------------
    # Ports
    # ------------------------------------------

    ports = connection.execute(
        """
        SELECT
            p.id,
            p.port,
            p.protocol,
            p.state,
            p.service,
            p.version,
            p.banner
        FROM ports p

        JOIN assets a
            ON p.asset_id = a.id

        WHERE a.assessment_id = ?

        ORDER BY p.port
        """,
        (assessment_id,)
    ).fetchall()


    # ------------------------------------------
    # Findings
    # ------------------------------------------

    findings = connection.execute(
        """
        SELECT
            id,
            title,
            description,
            severity,
            category,
            evidence,
            recommendation,
            status,
            created_at
        FROM findings
        WHERE assessment_id = ?
        ORDER BY
            CASE severity
                WHEN 'CRITICAL' THEN 1
                WHEN 'HIGH' THEN 2
                WHEN 'MEDIUM' THEN 3
                WHEN 'LOW' THEN 4
                WHEN 'INFO' THEN 5
                ELSE 6
            END,
            id DESC
        """,
        (assessment_id,)
    ).fetchall()


    connection.close()


    # ------------------------------------------
    # Calculate risk
    # ------------------------------------------

    finding_data = []

    for finding in findings:

        finding_data.append(
            {
                "severity": finding["severity"],
                "category": finding["category"]
            }
        )


    risk_score = calculate_risk(
        finding_data
    )

    risk_level = get_risk_level(
        risk_score
    )


    # ------------------------------------------
    # Render
    # ------------------------------------------

    return render_template(
        "scan_details.html",

        assessment=assessment,

        assets=assets,

        ports=ports,

        findings=findings,

        risk_score=risk_score,

        risk_level=risk_level
    )


# ==========================================
# MODULE TEST
# ==========================================

if __name__ == "__main__":

    print("=" * 60)
    print("SECURESCOPE HISTORY ROUTE")
    print("=" * 60)

    print()
    print("Available routes:")
    print()
    print("GET /history/")
    print("GET /history/?target=127.0.0.1")
    print("GET /history/compare/<previous_id>/<current_id>")
    print("GET /history/scan/<assessment_id>")

    print()
    print("History module loaded successfully.")
    print("=" * 60)