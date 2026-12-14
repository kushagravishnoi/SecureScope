# ==========================================
# SECURESCOPE PDF REPORT GENERATOR
# ==========================================

import os
from datetime import datetime

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import (
    getSampleStyleSheet,
    ParagraphStyle
)
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    PageBreak
)

from config import Config
from database.database import get_connection
from analyzer.risk_engine import (
    calculate_risk,
    get_risk_level
)


# ==========================================
# GET REPORT DATA
# ==========================================

def get_report_data(assessment_id):

    connection = get_connection()

    assessment = connection.execute(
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

    if not assessment:

        connection.close()

        return None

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

    ports = connection.execute(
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

    findings = connection.execute(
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
            CASE severity
                WHEN 'CRITICAL' THEN 1
                WHEN 'HIGH' THEN 2
                WHEN 'MEDIUM' THEN 3
                WHEN 'LOW' THEN 4
                WHEN 'INFO' THEN 5
                ELSE 6
            END
        """,
        (assessment_id,)
    ).fetchall()

    connection.close()

    finding_data = [
        {
            "severity": finding["severity"]
        }
        for finding in findings
    ]

    risk_score = calculate_risk(
        finding_data
    )

    risk_level = get_risk_level(
        risk_score
    )

    severity_summary = {
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
        "INFO": 0
    }

    for finding in findings:

        level = str(
            finding["severity"]
        ).upper()

        if level in severity_summary:

            severity_summary[level] += 1

    return {
        "assessment": assessment,
        "assets": assets,
        "ports": ports,
        "findings": findings,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "severity_summary": severity_summary
    }


# ==========================================
# HEADER / FOOTER
# ==========================================

def add_page_header_footer(
    canvas,
    document
):

    canvas.saveState()

    width, height = A4

    canvas.setFont(
        "Helvetica-Bold",
        9
    )

    canvas.drawString(
        20 * mm,
        height - 12 * mm,
        "SecureScope Security Assessment"
    )

    canvas.setFont(
        "Helvetica",
        8
    )

    canvas.drawRightString(
        width - 20 * mm,
        10 * mm,
        f"Page {document.page}"
    )

    canvas.restoreState()


# ==========================================
# GENERATE REPORT
# ==========================================

def generate_report(assessment_id):

    data = get_report_data(
        assessment_id
    )

    if not data:

        raise ValueError(
            f"Assessment {assessment_id} not found."
        )

    os.makedirs(
        Config.REPORT_DIR,
        exist_ok=True
    )

    filename = (
        "securescope_report_"
        f"{assessment_id}_"
        f"{datetime.now().strftime('%Y%m%d_%H%M%S')}"
        ".pdf"
    )

    filepath = os.path.join(
        Config.REPORT_DIR,
        filename
    )

    document = SimpleDocTemplate(
        filepath,
        pagesize=A4,
        rightMargin=18 * mm,
        leftMargin=18 * mm,
        topMargin=20 * mm,
        bottomMargin=18 * mm
    )

    styles = getSampleStyleSheet()

    title_style = ParagraphStyle(
        "ReportTitle",
        parent=styles["Title"],
        alignment=TA_CENTER,
        fontSize=24,
        spaceAfter=12
    )

    subtitle_style = ParagraphStyle(
        "Subtitle",
        parent=styles["Normal"],
        alignment=TA_CENTER,
        fontSize=11,
        spaceAfter=25
    )

    heading_style = ParagraphStyle(
        "SectionHeading",
        parent=styles["Heading2"],
        fontSize=16,
        spaceBefore=12,
        spaceAfter=10
    )

    normal_style = ParagraphStyle(
        "ReportNormal",
        parent=styles["BodyText"],
        fontSize=9,
        leading=13
    )

    small_style = ParagraphStyle(
        "Small",
        parent=styles["BodyText"],
        fontSize=8,
        leading=11
    )

    story = []

    # ======================================
    # COVER
    # ======================================

    story.append(
        Spacer(1, 35 * mm)
    )

    story.append(
        Paragraph(
            "SECURESCOPE",
            title_style
        )
    )

    story.append(
        Paragraph(
            "Automated Network Security "
            "Assessment Report",
            subtitle_style
        )
    )

    cover_data = [
        [
            "Assessment ID",
            str(data["assessment"]["id"])
        ],
        [
            "Target",
            str(data["assessment"]["target"])
        ],
        [
            "Target Type",
            str(data["assessment"]["target_type"])
        ],
        [
            "Generated",
            datetime.now().strftime(
                "%Y-%m-%d %H:%M:%S"
            )
        ]
    ]

    cover_table = Table(
        cover_data,
        colWidths=[
            50 * mm,
            105 * mm
        ]
    )

    cover_table.setStyle(
        TableStyle([
            (
                "BACKGROUND",
                (0, 0),
                (0, -1),
                colors.lightgrey
            ),
            (
                "GRID",
                (0, 0),
                (-1, -1),
                0.5,
                colors.grey
            ),
            (
                "FONTNAME",
                (0, 0),
                (0, -1),
                "Helvetica-Bold"
            ),
            (
                "PADDING",
                (0, 0),
                (-1, -1),
                8
            )
        ])
    )

    story.append(
        cover_table
    )

    story.append(
        Spacer(1, 20 * mm)
    )

    story.append(
        Paragraph(
            "This report is generated by SecureScope "
            "for authorized security assessment and "
            "defensive analysis.",
            normal_style
        )
    )

    story.append(
        PageBreak()
    )

    # ======================================
    # EXECUTIVE SUMMARY
    # ======================================

    story.append(
        Paragraph(
            "1. Executive Summary",
            heading_style
        )
    )

    story.append(
        Paragraph(
            f"SecureScope assessed the target "
            f"<b>{data['assessment']['target']}</b>. "
            f"The assessment recorded "
            f"<b>{len(data['ports'])}</b> port results "
            f"and <b>{len(data['findings'])}</b> "
            f"security findings. "
            f"The calculated risk score is "
            f"<b>{data['risk_score']}/100</b> "
            f"with a risk level of "
            f"<b>{data['risk_level']}</b>.",
            normal_style
        )
    )

    # ======================================
    # RISK SUMMARY
    # ======================================

    story.append(
        Paragraph(
            "2. Risk Summary",
            heading_style
        )
    )

    risk_data = [
        ["Metric", "Value"],
        [
            "Risk Score",
            str(data["risk_score"])
        ],
        [
            "Risk Level",
            data["risk_level"]
        ],
        [
            "Total Findings",
            str(len(data["findings"]))
        ],
        [
            "Recorded Ports",
            str(len(data["ports"]))
        ]
    ]

    risk_table = Table(
        risk_data,
        colWidths=[
            75 * mm,
            75 * mm
        ]
    )

    risk_table.setStyle(
        TableStyle([
            (
                "BACKGROUND",
                (0, 0),
                (-1, 0),
                colors.HexColor("#1f2937")
            ),
            (
                "TEXTCOLOR",
                (0, 0),
                (-1, 0),
                colors.white
            ),
            (
                "FONTNAME",
                (0, 0),
                (-1, 0),
                "Helvetica-Bold"
            ),
            (
                "GRID",
                (0, 0),
                (-1, -1),
                0.5,
                colors.grey
            ),
            (
                "PADDING",
                (0, 0),
                (-1, -1),
                7
            )
        ])
    )

    story.append(
        risk_table
    )

    story.append(
        Spacer(1, 10)
    )

    # ======================================
    # SEVERITY
    # ======================================

    severity_data = [
        ["Severity", "Count"]
    ]

    for level, count in data[
        "severity_summary"
    ].items():

        severity_data.append(
            [level, str(count)]
        )

    severity_table = Table(
        severity_data,
        colWidths=[
            75 * mm,
            75 * mm
        ]
    )

    severity_table.setStyle(
        TableStyle([
            (
                "BACKGROUND",
                (0, 0),
                (-1, 0),
                colors.HexColor("#374151")
            ),
            (
                "TEXTCOLOR",
                (0, 0),
                (-1, 0),
                colors.white
            ),
            (
                "GRID",
                (0, 0),
                (-1, -1),
                0.5,
                colors.grey
            ),
            (
                "PADDING",
                (0, 0),
                (-1, -1),
                7
            )
        ])
    )

    story.append(
        severity_table
    )

    # ======================================
    # ASSETS
    # ======================================

    story.append(
        Paragraph(
            "3. Discovered Assets",
            heading_style
        )
    )

    if data["assets"]:

        asset_data = [
            [
                "Target",
                "Hostname",
                "IP Address",
                "Status"
            ]
        ]

        for asset in data["assets"]:

            asset_data.append([
                str(asset["target"] or "-"),
                str(asset["hostname"] or "-"),
                str(asset["ip_address"] or "-"),
                str(asset["status"] or "-")
            ])

        asset_table = Table(
            asset_data,
            colWidths=[
                38 * mm,
                38 * mm,
                40 * mm,
                28 * mm
            ],
            repeatRows=1
        )

        asset_table.setStyle(
            TableStyle([
                (
                    "BACKGROUND",
                    (0, 0),
                    (-1, 0),
                    colors.HexColor("#1f2937")
                ),
                (
                    "TEXTCOLOR",
                    (0, 0),
                    (-1, 0),
                    colors.white
                ),
                (
                    "GRID",
                    (0, 0),
                    (-1, -1),
                    0.4,
                    colors.grey
                ),
                (
                    "FONTSIZE",
                    (0, 0),
                    (-1, -1),
                    7
                ),
                (
                    "PADDING",
                    (0, 0),
                    (-1, -1),
                    5
                )
            ])
        )

        story.append(
            asset_table
        )

    else:

        story.append(
            Paragraph(
                "No assets were recorded.",
                normal_style
            )
        )

    # ======================================
    # PORTS
    # ======================================

    story.append(
        Paragraph(
            "4. Ports and Services",
            heading_style
        )
    )

    if data["ports"]:

        port_data = [
            [
                "Port",
                "Protocol",
                "State",
                "Service",
                "Version"
            ]
        ]

        for port in data["ports"]:

            port_data.append([
                str(port["port"]),
                str(port["protocol"] or "-"),
                str(port["state"] or "-"),
                str(port["service"] or "-"),
                str(port["version"] or "-")
            ])

        port_table = Table(
            port_data,
            colWidths=[
                18 * mm,
                25 * mm,
                22 * mm,
                40 * mm,
                45 * mm
            ],
            repeatRows=1
        )

        port_table.setStyle(
            TableStyle([
                (
                    "BACKGROUND",
                    (0, 0),
                    (-1, 0),
                    colors.HexColor("#1f2937")
                ),
                (
                    "TEXTCOLOR",
                    (0, 0),
                    (-1, 0),
                    colors.white
                ),
                (
                    "GRID",
                    (0, 0),
                    (-1, -1),
                    0.4,
                    colors.grey
                ),
                (
                    "FONTSIZE",
                    (0, 0),
                    (-1, -1),
                    7
                ),
                (
                    "PADDING",
                    (0, 0),
                    (-1, -1),
                    5
                )
            ])
        )

        story.append(
            port_table
        )

    else:

        story.append(
            Paragraph(
                "No port results were recorded.",
                normal_style
            )
        )

    # ======================================
    # FINDINGS
    # ======================================

    story.append(
        PageBreak()
    )

    story.append(
        Paragraph(
            "5. Security Findings",
            heading_style
        )
    )

    if data["findings"]:

        for index, finding in enumerate(
            data["findings"],
            start=1
        ):

            story.append(
                Paragraph(
                    f"{index}. "
                    f"{finding['title']}",
                    styles["Heading3"]
                )
            )

            finding_data = [
                [
                    "Severity",
                    str(
                        finding["severity"]
                        or "-"
                    )
                ],
                [
                    "Status",
                    str(
                        finding["status"]
                        or "-"
                    )
                ],
                [
                    "Description",
                    Paragraph(
                        str(
                            finding["description"]
                            or "-"
                        ),
                        small_style
                    )
                ],
                [
                    "Evidence",
                    Paragraph(
                        str(
                            finding["evidence"]
                            or "-"
                        ),
                        small_style
                    )
                ],
                [
                    "Recommendation",
                    Paragraph(
                        str(
                            finding["recommendation"]
                            or "-"
                        ),
                        small_style
                    )
                ]
            ]

            finding_table = Table(
                finding_data,
                colWidths=[
                    38 * mm,
                    117 * mm
                ]
            )

            finding_table.setStyle(
                TableStyle([
                    (
                        "BACKGROUND",
                        (0, 0),
                        (0, -1),
                        colors.lightgrey
                    ),
                    (
                        "FONTNAME",
                        (0, 0),
                        (0, -1),
                        "Helvetica-Bold"
                    ),
                    (
                        "GRID",
                        (0, 0),
                        (-1, -1),
                        0.4,
                        colors.grey
                    ),
                    (
                        "VALIGN",
                        (0, 0),
                        (-1, -1),
                        "TOP"
                    ),
                    (
                        "PADDING",
                        (0, 0),
                        (-1, -1),
                        6
                    )
                ])
            )

            story.append(
                finding_table
            )

            story.append(
                Spacer(1, 8)
            )

    else:

        story.append(
            Paragraph(
                "No security findings were generated.",
                normal_style
            )
        )

    # ======================================
    # RECOMMENDATIONS
    # ======================================

    story.append(
        Paragraph(
            "6. Security Recommendations",
            heading_style
        )
    )

    recommendations = []

    for finding in data["findings"]:

        recommendation = (
            finding["recommendation"]
        )

        if recommendation:

            recommendations.append(
                str(recommendation)
            )

    recommendations = list(
        dict.fromkeys(recommendations)
    )

    if recommendations:

        for recommendation in recommendations:

            story.append(
                Paragraph(
                    "• " + recommendation,
                    normal_style
                )
            )

            story.append(
                Spacer(1, 4)
            )

    else:

        story.append(
            Paragraph(
                "No specific recommendations "
                "were generated.",
                normal_style
            )
        )

    # ======================================
    # FINAL SUMMARY
    # ======================================

    story.append(
        PageBreak()
    )

    story.append(
        Paragraph(
            "7. Final Assessment Summary",
            heading_style
        )
    )

    story.append(
        Paragraph(
            f"The SecureScope assessment of "
            f"<b>{data['assessment']['target']}</b> "
            f"completed with a calculated risk score "
            f"of <b>{data['risk_score']}/100</b> "
            f"and risk level "
            f"<b>{data['risk_level']}</b>. "
            f"A total of "
            f"{len(data['findings'])} findings "
            f"were recorded.",
            normal_style
        )
    )

    story.append(
        Spacer(1, 15)
    )

    story.append(
        Paragraph(
            "This report is intended for authorized "
            "security assessment, educational and "
            "defensive purposes.",
            normal_style
        )
    )

    # ======================================
    # BUILD
    # ======================================

    document.build(
        story,
        onFirstPage=add_page_header_footer,
        onLaterPages=add_page_header_footer
    )

    return filepath