# ==========================================
# SECURESCOPE ADVANCED RISK ENGINE
# ==========================================

"""
Advanced risk calculation engine for SecureScope.

The engine considers:
    1. Finding severity
    2. Finding category
    3. Exposure/context
    4. Number of findings

The final score is normalized to 0-100.
"""


# ==========================================
# BASE SEVERITY SCORES
# ==========================================

SEVERITY_SCORES = {
    "CRITICAL": 40,
    "HIGH": 30,
    "MEDIUM": 18,
    "LOW": 8,
    "INFO": 0
}


# ==========================================
# CATEGORY MULTIPLIERS
# ==========================================

CATEGORY_MULTIPLIERS = {
    "Database Exposure": 1.30,
    "Remote Access": 1.20,
    "Network Service": 1.15,
    "Transport Security": 1.15,
    "TLS": 1.10,
    "HTTP Security": 1.00,
    "Web Service": 1.00,
    "Security Headers": 1.00,
    "General": 1.00
}


# ==========================================
# EXPOSURE MULTIPLIERS
# ==========================================

EXPOSURE_MULTIPLIERS = {
    "internet": 1.30,
    "external": 1.30,
    "public": 1.30,
    "network": 1.15,
    "internal": 1.00,
    "localhost": 0.80,
    "local": 0.80
}


# ==========================================
# NORMALIZE SEVERITY
# ==========================================

def normalize_severity(severity):

    if not severity:
        return "INFO"

    severity = str(
        severity
    ).upper()

    if severity not in SEVERITY_SCORES:
        return "INFO"

    return severity


# ==========================================
# GET CATEGORY MULTIPLIER
# ==========================================

def get_category_multiplier(category):

    if not category:
        return 1.00

    return CATEGORY_MULTIPLIERS.get(
        category,
        1.00
    )


# ==========================================
# GET EXPOSURE MULTIPLIER
# ==========================================

def get_exposure_multiplier(exposure):

    if not exposure:
        return 1.00

    exposure = str(
        exposure
    ).lower()

    return EXPOSURE_MULTIPLIERS.get(
        exposure,
        1.00
    )


# ==========================================
# CALCULATE INDIVIDUAL FINDING SCORE
# ==========================================

def calculate_finding_score(finding):

    severity = normalize_severity(
        finding.get(
            "severity"
        )
    )

    base_score = SEVERITY_SCORES[
        severity
    ]

    category = finding.get(
        "category",
        "General"
    )

    category_multiplier = (
        get_category_multiplier(
            category
        )
    )

    exposure = finding.get(
        "exposure",
        "internal"
    )

    exposure_multiplier = (
        get_exposure_multiplier(
            exposure
        )
    )

    score = (
        base_score
        * category_multiplier
        * exposure_multiplier
    )

    return round(
        score,
        2
    )


# ==========================================
# CALCULATE RISK SCORE
# ==========================================

def calculate_risk_score(findings):

    if not findings:
        return 0

    total_score = 0

    for finding in findings:

        total_score += (
            calculate_finding_score(
                finding
            )
        )

    # --------------------------------------
    # Finding count adjustment
    # --------------------------------------

    finding_count = len(
        findings
    )

    if finding_count >= 10:

        total_score *= 1.20

    elif finding_count >= 5:

        total_score *= 1.10

    # --------------------------------------
    # Normalize to 0-100
    # --------------------------------------

    if total_score > 100:

        total_score = 100

    return round(
        total_score,
        2
    )


# ==========================================
# COMPATIBILITY FUNCTION
# ==========================================

def calculate_risk(findings):

    return calculate_risk_score(
        findings
    )


# ==========================================
# RISK LEVEL
# ==========================================

def get_risk_level(score):

    if score >= 80:

        return "CRITICAL"

    elif score >= 60:

        return "HIGH"

    elif score >= 30:

        return "MEDIUM"

    elif score > 0:

        return "LOW"

    else:

        return "LOW"


# ==========================================
# COMPLETE RISK ANALYSIS
# ==========================================

def analyze_risk(findings):

    risk_score = calculate_risk_score(
        findings
    )

    risk_level = get_risk_level(
        risk_score
    )

    # --------------------------------------
    # Severity summary
    # --------------------------------------

    severity_summary = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "info": 0
    }

    for finding in findings:

        severity = normalize_severity(
            finding.get(
                "severity"
            )
        ).lower()

        if severity in severity_summary:

            severity_summary[
                severity
            ] += 1

    return {
        "risk_score": risk_score,
        "risk_level": risk_level,
        "finding_count": len(findings),
        "severity_summary": severity_summary
    }


# ==========================================
# TEST PROGRAM
# ==========================================

if __name__ == "__main__":

    sample_findings = [

        {
            "title": "Exposed Database",
            "severity": "HIGH",
            "category": "Database Exposure",
            "exposure": "external"
        },

        {
            "title": "FTP Service",
            "severity": "MEDIUM",
            "category": "Network Service",
            "exposure": "network"
        },

        {
            "title": "Missing CSP",
            "severity": "MEDIUM",
            "category": "HTTP Security",
            "exposure": "external"
        },

        {
            "title": "Missing Referrer Policy",
            "severity": "LOW",
            "category": "HTTP Security",
            "exposure": "external"
        }
    ]

    print("=" * 60)
    print("SECURESCOPE ADVANCED RISK ENGINE")
    print("=" * 60)

    print()

    for index, finding in enumerate(
        sample_findings,
        start=1
    ):

        score = calculate_finding_score(
            finding
        )

        print(
            f"{index}. "
            f"{finding['title']}"
        )

        print(
            f"   Severity : "
            f"{finding['severity']}"
        )

        print(
            f"   Category : "
            f"{finding['category']}"
        )

        print(
            f"   Exposure : "
            f"{finding['exposure']}"
        )

        print(
            f"   Score    : "
            f"{score}"
        )

        print()

    result = analyze_risk(
        sample_findings
    )

    print("-" * 60)

    print(
        f"Risk Score   : "
        f"{result['risk_score']}"
    )

    print(
        f"Risk Level   : "
        f"{result['risk_level']}"
    )

    print(
        f"Findings     : "
        f"{result['finding_count']}"
    )

    print(
        f"Severity     : "
        f"{result['severity_summary']}"
    )

    print("=" * 60)