from flask import Blueprint, render_template, request, redirect, url_for

from database.finding_repository import (
    get_all_findings,
    get_finding_statistics,
    update_finding_status
)


findings_bp = Blueprint(
    "findings",
    __name__,
    url_prefix="/findings"
)


@findings_bp.route("/")
def findings():
    """
    Display all security findings.
    """

    severity = request.args.get(
        "severity",
        ""
    ).strip().upper()

    status = request.args.get(
        "status",
        ""
    ).strip()

    findings = get_all_findings()

    # ------------------------------
    # Severity filter
    # ------------------------------

    if severity:

        findings = [
            finding
            for finding in findings
            if finding.get("severity", "").upper()
            == severity
        ]

    # ------------------------------
    # Status filter
    # ------------------------------

    if status:

        findings = [
            finding
            for finding in findings
            if finding.get("status", "")
            == status
        ]

    statistics = get_finding_statistics()

    return render_template(
        "findings.html",
        findings=findings,
        statistics=statistics,
        selected_severity=severity,
        selected_status=status
    )


@findings_bp.route(
    "/<int:finding_id>"
)
def finding_detail(finding_id):

    findings = get_all_findings()

    finding = next(
        (
            item
            for item in findings
            if item["id"] == finding_id
        ),
        None
    )

    if finding is None:
        return "Finding not found", 404

    return render_template(
        "finding_detail.html",
        finding=finding
    )


@findings_bp.route(
    "/<int:finding_id>/status",
    methods=["POST"]
)
def change_status(finding_id):

    status = request.form.get(
        "status",
        "Open"
    )

    try:

        update_finding_status(
            finding_id,
            status
        )

    except ValueError as error:

        return str(error), 400

    return redirect(
        request.referrer
        or url_for(
            "findings.findings"
        )
    )