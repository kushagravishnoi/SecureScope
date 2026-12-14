from analyzer.domain_analyzer import analyze_domain

from analyzer.rule_engine import RuleEngine

from analyzer.risk_engine import analyze_risk

from database.domain_repository import save_domain_scan


# ==========================================
# SECURESCOPE DOMAIN SECURITY SCANNER
# ==========================================


def run_domain_scan(domain):

    print("=" * 65)

    print(
        "          SECURESCOPE DOMAIN SECURITY SCANNER"
    )

    print("=" * 65)

    print(
        f"Target: {domain}"
    )


    # ======================================
    # DOMAIN ANALYSIS
    # ======================================

    print(
        "\n[+] Performing domain analysis..."
    )

    domain_result = analyze_domain(
        domain
    )


    if not domain_result.get(
        "success",
        False
    ):

        print(
            "\n[!] Domain analysis failed."
        )

        return domain_result


    print(
        f"[+] Domain: "
        f"{domain_result.get('domain')}"
    )

    print(
        f"[+] IP Address: "
        f"{domain_result.get('ip_address')}"
    )


    # ======================================
    # GET HTTP DATA
    # ======================================

    http_result = domain_result.get(
        "http",
        {}
    )

    https_result = domain_result.get(
        "https",
        {}
    )


    # ======================================
    # GET HEADERS
    # ======================================

    security_headers = (
        domain_result.get(
            "security_headers",
            {}
        )
    )


    headers = security_headers.get("headers") if security_headers.get("success") else None

    # ======================================
    # GET TLS DATA
    # ======================================

    tls_result = domain_result.get(
        "ssl_tls",
        {}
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


    # ======================================
    # SECURITY ANALYSIS
    # ======================================

    print(
        "\n[+] Running dynamic security analysis..."
    )


    findings = rule_engine.analyze(headers=headers, tls_result=tls_result)
    if security_headers.get("protocol") == "http":
        findings = [f for f in findings if "strict-transport-security" not in str(f.get("evidence", "")).lower()]
    if tls_result.get("certificate_valid") is False:
        evidence = tls_result.get("verify_message", tls_result.get("error", "Certificate verification failed"))
        invalid_ids = {r.get("id") for r in rule_engine.get_enabled_rules() if r.get("condition", {}).get("type") == "tls_invalid"}
        matched = [f for f in findings if f.get("rule_id") in invalid_ids]
        for f in matched:
            f["evidence"] = evidence
        if not matched:
            findings.append({"rule_id": "WEB-TLS-VERIFY", "title": "TLS certificate verification failed", "severity": "HIGH", "category": "Transport Security", "description": "The certificate could not be verified.", "evidence": evidence, "recommendation": "Correct the certificate validity, hostname or trust chain."})
    domain_result["scan_warnings"] = [f"{p}: {r.get('error')}" for p,r in (("HTTP", http_result), ("HTTPS", https_result), ("TLS", tls_result)) if not r.get("success")]
    if headers is None:
        domain_result["scan_warnings"].append("No successful HTML response; header checks skipped.")

    print(
        f"[+] Findings generated: "
        f"{len(findings)}"
    )


    # ======================================
    # DISPLAY FINDINGS
    # ======================================

    if findings:

        print(
            "\nSecurity Findings:"
        )


        for index, finding in enumerate(
            findings,
            start=1
        ):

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

            print(
                f"        Recommendation: "
                f"{finding.get('recommendation', '-')}"
            )


    else:

        print(
            "\n    No security issues detected."
        )


    # ======================================
    # RISK ANALYSIS
    # ======================================

    print(
        "\n[+] Running risk analysis..."
    )


    risk_result = analyze_risk(
        findings
    )


    print(
        f"    Risk Score : "
        f"{risk_result['risk_score']}"
    )


    print(
        f"    Risk Level : "
        f"{risk_result['risk_level']}"
    )


    # ======================================
    # FINDING SUMMARY
    # ======================================

    finding_summary = {

        "total":
            len(findings),

        "critical":
            0,

        "high":
            0,

        "medium":
            0,

        "low":
            0,

        "info":
            0

    }


    for finding in findings:

        severity = (
            finding
            .get(
                "severity",
                "INFO"
            )
            .lower()
        )


        if severity in finding_summary:

            finding_summary[
                severity
            ] += 1


    # ======================================
    # ADD RESULTS
    # ======================================

    domain_result[
        "findings"
    ] = findings


    domain_result[
        "risk"
    ] = risk_result


    domain_result[
        "finding_summary"
    ] = finding_summary


    # ======================================
    # SAVE DOMAIN SCAN
    # ======================================

    try:

        scan_id = save_domain_scan(
            domain_result,
            risk_result,
            findings
        )


        domain_result["assessment_id"] = scan_id
        domain_result["scan_id"] = scan_id


        print(
            "\n[+] Domain scan saved."
        )


        print(
            f"[+] Scan ID: "
            f"{scan_id}"
        )


    except Exception as error:

        domain_result[
            "database_error"
        ] = str(error)


        print(
            "\n[!] Database save error:"
        )


        print(error)
        raise RuntimeError(f"Domain scan could not be saved: {error}") from error


    print(
        "\n" + "=" * 65
    )

    print(
        "          DOMAIN SCAN COMPLETED"
    )

    print(
        "=" * 65
    )


    return domain_result


# ==========================================
# DIRECT TEST
# ==========================================


if __name__ == "__main__":

    target_domain = "example.com"

    result = run_domain_scan(
        target_domain
    )


    print("\n")

    print("=" * 65)

    print(
        "DOMAIN SCAN SUMMARY"
    )

    print("=" * 65)


    if result.get(
        "success"
    ):

        print(
            f"Domain      : "
            f"{result.get('domain')}"
        )

        print(
            f"IP Address  : "
            f"{result.get('ip_address')}"
        )

        print(
            f"Findings    : "
            f"{len(result.get('findings', []))}"
        )

        print(
            f"Risk Score  : "
            f"{result.get('risk', {}).get('risk_score', 0)}"
        )

        print(
            f"Risk Level  : "
            f"{result.get('risk', {}).get('risk_level', 'LOW')}"
        )

    else:

        print(
            "Domain scan failed:"
        )

        print(
            result.get(
                "error",
                "Unknown error"
            )
        )


    print("=" * 65)