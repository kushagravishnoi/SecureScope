from database.database import get_connection

from scanner.asset_scanner import save_asset
from scanner.port_scanner import scan_common_ports

from analyzer.rule_engine import RuleEngine
from analyzer.risk_engine import calculate_risk, get_risk_level


# ==========================================
# SECURESCOPE NETWORK ASSESSMENT
# ==========================================


def create_assessment(project_id, target):

    connection = get_connection()

    cursor = connection.execute(
        """
        INSERT INTO assessments
        (project_id, target, target_type, status)

        VALUES (?, ?, ?, ?)
        """,
        (
            project_id,
            target,
            "host",
            "running"
        )
    )

    assessment_id = cursor.lastrowid

    connection.commit()

    connection.close()

    return assessment_id


# ==========================================
# COMPLETE ASSESSMENT
# ==========================================


def complete_assessment(assessment_id):

    connection = get_connection()

    connection.execute(
        """
        UPDATE assessments

        SET
            status = 'completed',
            completed_at = CURRENT_TIMESTAMP

        WHERE id = ?
        """,
        (assessment_id,)
    )

    connection.commit()

    connection.close()


# ==========================================
# SAVE PORT
# ==========================================


def save_port_result(asset_id, result):

    connection = get_connection()

    connection.execute(
        """
        INSERT INTO ports
        (
            asset_id,
            port,
            protocol,
            state,
            service,
            version,
            banner
        )

        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            asset_id,

            result["port"],

            result.get(
                "protocol",
                "TCP"
            ),

            result.get(
                "state",
                "open"
            ),

            result.get(
                "service",
                "Unknown"
            ),

            result.get(
                "version",
                ""
            ),

            result.get(
                "banner",
                ""
            )
        )
    )

    connection.commit()

    connection.close()


# ==========================================
# SAVE FINDING
# ==========================================


def save_finding(
    assessment_id,
    asset_id,
    finding
):

    connection = get_connection()

    connection.execute(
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

            finding.get(
                "title",
                "Unknown Finding"
            ),

            finding.get(
                "description",
                ""
            ),

            finding.get(
                "severity",
                "INFO"
            ),

            finding.get("category") or "General",

            finding.get(
                "evidence",
                ""
            ),

            finding.get(
                "recommendation",
                ""
            ),

            "Open"
        )
    )

    connection.commit()

    connection.close()


# ==========================================
# RUN NETWORK ASSESSMENT
# ==========================================


def run_assessment(
    project_id,
    target
):

    print("=" * 65)

    print(
        "          SECURESCOPE NETWORK ASSESSMENT"
    )

    print("=" * 65)

    print(
        f"Target: {target}"
    )


    # ======================================
    # CREATE ASSESSMENT
    # ======================================

    assessment_id = create_assessment(
        project_id,
        target
    )

    print(
        f"\n[+] Assessment created: "
        f"{assessment_id}"
    )


    # ======================================
    # DISCOVER ASSET
    # ======================================

    print(
        "\n[+] Discovering asset..."
    )

    asset_id = save_asset(
        assessment_id,
        target
    )

    print(
        f"[+] Asset created: "
        f"{asset_id}"
    )


    # ======================================
    # PORT SCAN
    # ======================================

    print(
        "\n[+] Scanning common TCP ports..."
    )

    results = scan_common_ports(
        target
    )

    print(
        f"[+] Open ports found: "
        f"{len(results)}"
    )


    # ======================================
    # SAVE PORT RESULTS
    # ======================================

    if results:

        print(
            "\nOpen Services:"
        )

        for result in results:

            print(
                f"    "
                f"{result['port']}/TCP "
                f"→ "
                f"{result.get('service', 'Unknown')}"
            )

            save_port_result(
                asset_id,
                result
            )

    else:

        print(
            "    No common open ports detected."
        )


    # ======================================
    # DYNAMIC RULE ENGINE
    # ======================================

    print(
        "\n[+] Loading security rules..."
    )

    rule_engine = RuleEngine()

    print(
        f"[+] Rules loaded: "
        f"{len(rule_engine.rules)}"
    )

    print(
        f"[+] Enabled rules: "
        f"{len(rule_engine.get_enabled_rules())}"
    )


    # ======================================
    # ANALYZE PORTS
    # ======================================

    print(
        "\n[+] Running dynamic rule analysis..."
    )

    findings = rule_engine.analyze(
        ports=results
    )

    print(
        f"[+] Findings generated: "
        f"{len(findings)}"
    )


    # ======================================
    # SAVE FINDINGS
    # ======================================

    if findings:

        print(
            "\nSecurity Findings:"
        )

        for index, finding in enumerate(
            findings,
            start=1
        ):

            save_finding(
                assessment_id,
                asset_id,
                finding
            )

            print(
                f"\n    [{index}] "
                f"[{finding['severity']}] "
                f"{finding['title']}"
            )

            print(
                f"        Rule: "
                f"{finding.get('rule_id', '-')}"
            )

            print(
                f"        Category: "
                f"{finding.get('category', '-')}"
            )

            print(
                f"        Evidence: "
                f"{finding.get('evidence', '-')}"
            )

    else:

        print(
            "    No security issues detected."
        )


    # ======================================
    # RISK ANALYSIS
    # ======================================

    print(
        "\n[+] Running risk analysis..."
    )

    risk_score = calculate_risk(
        findings
    )

    risk_level = get_risk_level(
        risk_score
    )

    print(
        f"    Risk Score : "
        f"{risk_score}"
    )

    print(
        f"    Risk Level : "
        f"{risk_level}"
    )


    # ======================================
    # COMPLETE
    # ======================================

    complete_assessment(
        assessment_id
    )

    print(
        "\n[+] Assessment completed."
    )

    print("=" * 65)


    return {

        "assessment_id":
            assessment_id,

        "asset_id":
            asset_id,

        "open_ports":
            len(results),

        "findings":
            len(findings),

        "risk_score":
            risk_score,

        "risk_level":
            risk_level,

        "ports":
            results,

        "finding_details":
            findings

    }


# ==========================================
# DIRECT TEST
# ==========================================


if __name__ == "__main__":

    project_id = 1

    target = "127.0.0.1"

    result = run_assessment(
        project_id,
        target
    )

    print("\n")

    print("=" * 65)

    print(
        "ASSESSMENT SUMMARY"
    )

    print("=" * 65)

    print(
        f"Assessment ID : "
        f"{result['assessment_id']}"
    )

    print(
        f"Asset ID      : "
        f"{result['asset_id']}"
    )

    print(
        f"Open Ports    : "
        f"{result['open_ports']}"
    )

    print(
        f"Findings      : "
        f"{result['findings']}"
    )

    print(
        f"Risk Score    : "
        f"{result['risk_score']}"
    )

    print(
        f"Risk Level    : "
        f"{result['risk_level']}"
    )

    print("=" * 65)