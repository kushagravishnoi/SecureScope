# ==========================================
# SECURESCOPE SECURITY ANALYZER
# ==========================================

"""
Security/Misconfiguration Analysis Engine

This module analyzes scan results and generates
structured security findings.

Only performs passive/rule-based analysis.
No exploitation or destructive testing.
"""


# ==========================================
# SEVERITY DEFINITIONS
# ==========================================

SEVERITIES = {
    "CRITICAL",
    "HIGH",
    "MEDIUM",
    "LOW",
    "INFO"
}


# ==========================================
# FINDING CREATOR
# ==========================================

def create_finding(
    title,
    severity,
    category,
    description,
    evidence,
    recommendation
):
    """
    Create a standardized security finding.
    """

    severity = severity.upper()

    if severity not in SEVERITIES:
        severity = "INFO"

    return {
        "title": title,
        "severity": severity,
        "category": category,
        "description": description,
        "evidence": evidence,
        "recommendation": recommendation
    }


# ==========================================
# PORT ANALYSIS
# ==========================================

def analyze_open_ports(ports):
    """
    Analyze open network ports.
    """

    findings = []

    for port in ports:

        port_number = port.get("port")
        service = port.get(
            "service",
            "Unknown"
        )

        service_lower = service.lower()

        # ------------------------------
        # Telnet
        # ------------------------------

        if port_number == 23 or service_lower == "telnet":

            findings.append(
                create_finding(
                    title="Telnet Service Exposed",
                    severity="HIGH",
                    category="Network Service",
                    description=(
                        "Telnet is an insecure remote "
                        "administration protocol because "
                        "communication may be transmitted "
                        "without encryption."
                    ),
                    evidence=(
                        f"TCP port {port_number} is open "
                        f"and associated with Telnet."
                    ),
                    recommendation=(
                        "Disable Telnet and use SSH "
                        "for secure remote administration."
                    )
                )
            )

        # ------------------------------
        # FTP
        # ------------------------------

        elif port_number == 21 or service_lower == "ftp":

            findings.append(
                create_finding(
                    title="FTP Service Exposed",
                    severity="MEDIUM",
                    category="Network Service",
                    description=(
                        "FTP does not provide encrypted "
                        "communication by default."
                    ),
                    evidence=(
                        f"TCP port {port_number} is open "
                        f"and associated with FTP."
                    ),
                    recommendation=(
                        "Use SFTP or FTPS instead of "
                        "unencrypted FTP."
                    )
                )
            )

        # ------------------------------
        # Database
        # ------------------------------

        elif port_number in [3306, 5432]:

            database_name = (
                "MySQL"
                if port_number == 3306
                else "PostgreSQL"
            )

            findings.append(
                create_finding(
                    title=f"{database_name} Service Exposed",
                    severity="HIGH",
                    category="Database Exposure",
                    description=(
                        "A database service is exposed "
                        "through a network-accessible port."
                    ),
                    evidence=(
                        f"TCP port {port_number} "
                        f"({database_name}) is open."
                    ),
                    recommendation=(
                        "Restrict database access using "
                        "firewall rules and allow access "
                        "only from trusted systems."
                    )
                )
            )

        # ------------------------------
        # RDP
        # ------------------------------

        elif port_number == 3389:

            findings.append(
                create_finding(
                    title="Remote Desktop Service Exposed",
                    severity="MEDIUM",
                    category="Remote Access",
                    description=(
                        "Remote Desktop Protocol is "
                        "network accessible."
                    ),
                    evidence=(
                        "TCP port 3389 is open."
                    ),
                    recommendation=(
                        "Restrict RDP access to trusted "
                        "networks or use a VPN."
                    )
                )
            )

        # ------------------------------
        # SSH
        # ------------------------------

        elif port_number == 22:

            findings.append(
                create_finding(
                    title="SSH Service Detected",
                    severity="INFO",
                    category="Remote Access",
                    description=(
                        "SSH is commonly used for secure "
                        "remote administration."
                    ),
                    evidence=(
                        "TCP port 22 is open."
                    ),
                    recommendation=(
                        "Use key-based authentication, "
                        "disable unnecessary accounts, "
                        "and restrict SSH access where possible."
                    )
                )
            )

    return findings


# ==========================================
# HTTP SECURITY ANALYSIS
# ==========================================

def analyze_http_security(headers):
    """
    Analyze HTTP response security headers.
    """

    findings = []

    normalized_headers = {
        key.lower(): value
        for key, value in headers.items()
    }

    # --------------------------------------
    # Content Security Policy
    # --------------------------------------

    if "content-security-policy" not in normalized_headers:

        findings.append(
            create_finding(
                title="Missing Content-Security-Policy",
                severity="MEDIUM",
                category="HTTP Security",
                description=(
                    "The web application does not "
                    "provide a Content-Security-Policy header."
                ),
                evidence=(
                    "Content-Security-Policy header "
                    "was not detected."
                ),
                recommendation=(
                    "Implement a suitable Content-Security-Policy "
                    "based on the application's requirements."
                )
            )
        )

    # --------------------------------------
    # X-Content-Type-Options
    # --------------------------------------

    if "x-content-type-options" not in normalized_headers:

        findings.append(
            create_finding(
                title="Missing X-Content-Type-Options",
                severity="LOW",
                category="HTTP Security",
                description=(
                    "The server does not explicitly "
                    "prevent MIME type sniffing."
                ),
                evidence=(
                    "X-Content-Type-Options header "
                    "was not detected."
                ),
                recommendation=(
                    "Set X-Content-Type-Options to nosniff."
                )
            )
        )

    # --------------------------------------
    # X-Frame-Options
    # --------------------------------------

    if "x-frame-options" not in normalized_headers:

        findings.append(
            create_finding(
                title="Missing X-Frame-Options",
                severity="LOW",
                category="HTTP Security",
                description=(
                    "The server does not provide "
                    "an X-Frame-Options header."
                ),
                evidence=(
                    "X-Frame-Options header "
                    "was not detected."
                ),
                recommendation=(
                    "Configure X-Frame-Options or an "
                    "appropriate CSP frame-ancestors policy."
                )
            )
        )

    # --------------------------------------
    # Referrer Policy
    # --------------------------------------

    if "referrer-policy" not in normalized_headers:

        findings.append(
            create_finding(
                title="Missing Referrer-Policy",
                severity="LOW",
                category="HTTP Security",
                description=(
                    "The server does not define "
                    "a Referrer-Policy."
                ),
                evidence=(
                    "Referrer-Policy header "
                    "was not detected."
                ),
                recommendation=(
                    "Configure an appropriate "
                    "Referrer-Policy."
                )
            )
        )

    return findings


# ==========================================
# HTTPS ANALYSIS
# ==========================================

def analyze_https(http_result, https_result):
    """
    Analyze HTTP/HTTPS availability.
    """

    findings = []

    http_success = http_result.get(
        "success",
        False
    )

    https_success = https_result.get(
        "success",
        False
    )

    # HTTPS unavailable
    if http_success and not https_success:

        findings.append(
            create_finding(
                title="HTTPS Service Unavailable",
                severity="HIGH",
                category="Transport Security",
                description=(
                    "HTTP was reachable but HTTPS "
                    "could not be reached."
                ),
                evidence=(
                    "HTTP request succeeded while "
                    "HTTPS request failed."
                ),
                recommendation=(
                    "Enable HTTPS and configure a valid "
                    "TLS certificate."
                )
            )
        )

    return findings


# ==========================================
# TLS ANALYSIS
# ==========================================

def analyze_tls(tls_result):
    """
    Analyze TLS/certificate information.
    """

    findings = []

    if not tls_result:
        return findings

    if not tls_result.get("success", False):

        findings.append(
            create_finding(
                title="TLS Analysis Failed",
                severity="MEDIUM",
                category="TLS",
                description=(
                    "SecureScope could not retrieve "
                    "TLS certificate information."
                ),
                evidence=tls_result.get(
                    "error",
                    "TLS analysis failed."
                ),
                recommendation=(
                    "Verify that HTTPS is correctly "
                    "configured and the certificate "
                    "is accessible."
                )
            )
        )

        return findings

    # --------------------------------------
    # Certificate validity
    # --------------------------------------

    if not tls_result.get(
        "certificate_valid",
        False
    ):

        findings.append(
            create_finding(
                title="Invalid TLS Certificate",
                severity="HIGH",
                category="TLS",
                description=(
                    "The TLS certificate does not appear "
                    "to be valid."
                ),
                evidence=(
                    "Certificate validation reported "
                    "an invalid certificate."
                ),
                recommendation=(
                    "Install a valid certificate issued "
                    "by a trusted certificate authority."
                )
            )
        )

    # --------------------------------------
    # Certificate expiry
    # --------------------------------------

    days_remaining = tls_result.get(
        "days_remaining"
    )

    if (
        days_remaining is not None
        and days_remaining >= 0
        and days_remaining < 30
    ):

        findings.append(
            create_finding(
                title="TLS Certificate Expiring Soon",
                severity="MEDIUM",
                category="TLS",
                description=(
                    "The TLS certificate is approaching "
                    "its expiration date."
                ),
                evidence=(
                    f"Certificate expires in "
                    f"{days_remaining} days."
                ),
                recommendation=(
                    "Renew the certificate before "
                    "its expiration date."
                )
            )
        )

    return findings


# ==========================================
# COMPLETE SECURITY ANALYSIS
# ==========================================

def analyze_security(
    ports=None,
    http_headers=None,
    http_result=None,
    https_result=None,
    tls_result=None
):
    """
    Perform complete security/misconfiguration analysis.
    """

    findings = []

    if ports:
        findings.extend(
            analyze_open_ports(ports)
        )

    if http_headers:
        findings.extend(
            analyze_http_security(
                http_headers
            )
        )

    if http_result is not None and https_result is not None:

        findings.extend(
            analyze_https(
                http_result,
                https_result
            )
        )

    if tls_result:

        findings.extend(
            analyze_tls(
                tls_result
            )
        )

    return findings


# ==========================================
# TEST PROGRAM
# ==========================================

if __name__ == "__main__":

    print("=" * 60)
    print("SECURESCOPE SECURITY ANALYZER TEST")
    print("=" * 60)

    test_ports = [
        {
            "port": 21,
            "service": "FTP"
        },
        {
            "port": 22,
            "service": "SSH"
        },
        {
            "port": 3306,
            "service": "MySQL"
        }
    ]

    test_headers = {
        "server": "ExampleServer",
        "content-type": "text/html"
    }

    test_http = {
        "success": True
    }

    test_https = {
        "success": True
    }

    test_tls = {
        "success": True,
        "certificate_valid": True,
        "days_remaining": 60
    }

    findings = analyze_security(
        ports=test_ports,
        http_headers=test_headers,
        http_result=test_http,
        https_result=test_https,
        tls_result=test_tls
    )

    print()
    print(f"Total Findings: {len(findings)}")

    print()

    for index, finding in enumerate(
        findings,
        start=1
    ):

        print(
            f"[{index}] "
            f"[{finding['severity']}] "
            f"{finding['title']}"
        )

        print(
            f"    Category: "
            f"{finding['category']}"
        )

        print(
            f"    Evidence: "
            f"{finding['evidence']}"
        )

    print()
    print("=" * 60)
    print("SECURITY ANALYZER TEST COMPLETED")
    print("=" * 60)