from database.database import get_connection


def save_domain_scan(domain_result, risk_result, findings):
    """
    Save the result of a domain security assessment
    into the domain_scans table.
    """

    domain = domain_result.get("domain", "")
    
    # Try to obtain the resolved IP from the analyzer result
    ip_address = (
        domain_result.get("ip_address")
        or domain_result.get("ip")
        or ""
    )

    risk_score = risk_result.get("risk_score", 0)
    risk_level = risk_result.get("risk_level", "LOW")
    findings_count = len(findings)

    connection = get_connection()

    cursor = connection.execute(
        """
        INSERT INTO domain_scans
        (
            domain,
            ip_address,
            risk_score,
            risk_level,
            findings_count
        )
        VALUES (?, ?, ?, ?, ?)
        """,
        (
            domain,
            ip_address,
            risk_score,
            risk_level,
            findings_count
        )
    )

    connection.commit()

    scan_id = cursor.lastrowid

    connection.close()

    return scan_id