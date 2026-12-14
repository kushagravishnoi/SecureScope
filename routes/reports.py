# ==========================================
# SECURESCOPE REPORT ROUTES
# ==========================================

from flask import Blueprint, send_file

from reports.report_generator import generate_report


reports_bp = Blueprint(
    "reports",
    __name__,
    url_prefix="/reports"
)


@reports_bp.route(
    "/generate/<int:assessment_id>"
)
def generate_pdf(assessment_id):

    try:

        filepath = generate_report(
            assessment_id
        )

        filename = filepath.split("/")[-1]

        return send_file(
            filepath,
            as_attachment=True,
            download_name=filename,
            mimetype="application/pdf"
        )

    except ValueError as error:

        return (
            f"""
            <h2>Report Error</h2>
            <p>{error}</p>
            <a href="/dashboard/">
                Back to Dashboard
            </a>
            """,
            404
        )

    except Exception as error:

        return (
            f"""
            <h2>Report Generation Failed</h2>
            <p>{error}</p>
            <a href="/dashboard/">
                Back to Dashboard
            </a>
            """,
            500
        )