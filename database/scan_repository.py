from database.database import get_connection


def get_all_assessments():
    connection = get_connection()

    rows = connection.execute(
        """
        SELECT
            a.id,
            a.project_id,
            a.target,
            a.target_type,
            a.status,
            a.started_at,
            a.completed_at,
            COUNT(DISTINCT f.id) AS finding_count,
            COUNT(DISTINCT p.id) AS port_count
        FROM assessments a

        LEFT JOIN findings f
            ON a.id = f.assessment_id

        LEFT JOIN assets ast
            ON a.id = ast.assessment_id

        LEFT JOIN ports p
            ON ast.id = p.asset_id

        GROUP BY a.id

        ORDER BY a.id DESC
        """
    ).fetchall()

    connection.close()

    return [dict(row) for row in rows]


def get_assessment(assessment_id):
    connection = get_connection()

    row = connection.execute(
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
        WHERE id = ?
        """,
        (assessment_id,)
    ).fetchone()

    connection.close()

    if row is None:
        return None

    return dict(row)


def get_assessment_ports(assessment_id):
    connection = get_connection()

    rows = connection.execute(
        """
        SELECT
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

    connection.close()

    return [dict(row) for row in rows]


def get_assessment_findings(assessment_id):
    connection = get_connection()

    rows = connection.execute(
        """
        SELECT
            id,
            title,
            description,
            severity,
            evidence,
            recommendation,
            status,
            created_at
        FROM findings

        WHERE assessment_id = ?

        ORDER BY
            CASE UPPER(severity)
                WHEN 'CRITICAL' THEN 1
                WHEN 'HIGH' THEN 2
                WHEN 'MEDIUM' THEN 3
                WHEN 'LOW' THEN 4
                ELSE 5
            END
        """,
        (assessment_id,)
    ).fetchall()

    connection.close()

    return [dict(row) for row in rows]