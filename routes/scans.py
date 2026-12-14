from flask import Blueprint, request, render_template

from scanner.assessment_scanner import run_assessment
from scanner.domain_scanner import run_domain_scan


scans_bp = Blueprint(
    "scans",
    __name__
)


@scans_bp.route(
    "/assessment",
    methods=["GET", "POST"]
)
def assessment():

    result = None
    error = None
    scan_type = "network"

    if request.method == "POST":

        # ----------------------------------
        # GET SCAN TYPE
        # ----------------------------------

        scan_type = request.form.get(
            "scan_type",
            "network"
        ).strip().lower()

        target = request.form.get(
            "target",
            ""
        ).strip()


        # ----------------------------------
        # VALIDATE TARGET
        # ----------------------------------

        if not target:

            error = "Please enter a target."


        # ----------------------------------
        # NETWORK SCAN
        # ----------------------------------

        elif scan_type == "network":

            try:

                # Temporary project ID
                project_id = 1

                result = run_assessment(
                    project_id,
                    target
                )

            except Exception as e:

                error = str(e)


        # ----------------------------------
        # DOMAIN SCAN
        # ----------------------------------

        elif scan_type == "domain":

            try:

                result = run_domain_scan(target)
                if not result.get("success"):
                    error = result.get("error") or "Domain analysis failed."
                    result = None

            except Exception as e:

                error = str(e)


        # ----------------------------------
        # UNKNOWN SCAN TYPE
        # ----------------------------------

        else:

            error = (
                "Invalid scan type selected."
            )


    return render_template(
        "assessment.html",
        result=result,
        error=error,
        scan_type=scan_type
    )