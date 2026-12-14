import json
import os


# ==========================================
# SECURESCOPE DYNAMIC RULE ENGINE
# ==========================================

BASE_DIR = os.path.dirname(
    os.path.dirname(
        os.path.abspath(__file__)
    )
)

RULE_FILE = os.path.join(
    BASE_DIR,
    "rules",
    "security_rules.json"
)


class RuleEngine:

    def __init__(self, rule_file=RULE_FILE):

        self.rule_file = rule_file

        self.rules = []

        self.load_rules()


    # ======================================
    # LOAD RULES
    # ======================================

    def load_rules(self):

        try:

            with open(
                self.rule_file,
                "r",
                encoding="utf-8"
            ) as file:

                data = json.load(file)

            self.rules = data.get(
                "rules",
                []
            )

        except FileNotFoundError:

            print(
                f"[!] Rule file not found: "
                f"{self.rule_file}"
            )

            self.rules = []

        except json.JSONDecodeError as error:

            print(
                "[!] Invalid JSON rule file:"
            )

            print(error)

            self.rules = []


    # ======================================
    # RELOAD RULES
    # ======================================

    def reload_rules(self):

        self.load_rules()


    # ======================================
    # ENABLED RULES
    # ======================================

    def get_enabled_rules(self):

        return [

            rule

            for rule in self.rules

            if rule.get(
                "enabled",
                True
            )

        ]


    # ======================================
    # CREATE FINDING
    # ======================================

    def create_finding(self, rule, evidence):

        return {

            "rule_id":
                rule.get("id"),

            "title":
                rule.get("name"),

            "severity":
                rule.get(
                    "severity",
                    "INFO"
                ),

            "category":
                rule.get(
                    "category",
                    "General"
                ),

            "description":
                rule.get(
                    "description",
                    ""
                ),

            "evidence":
                evidence,

            "recommendation":
                rule.get(
                    "recommendation",
                    ""
                )

        }


    # ======================================
    # PORT RULES
    # ======================================

    def analyze_ports(self, ports):

        findings = []

        for port_data in ports:

            port_number = port_data.get(
                "port"
            )

            for rule in self.get_enabled_rules():

                condition = rule.get(
                    "condition",
                    {}
                )

                if condition.get(
                    "type"
                ) != "port":

                    continue


                expected_port = condition.get(
                    "port"
                )


                if port_number == expected_port:

                    service = port_data.get(
                        "service",
                        "Unknown"
                    )

                    evidence = (
                        f"TCP port "
                        f"{port_number} is open "
                        f"and associated with "
                        f"{service}."
                    )

                    findings.append(
                        self.create_finding(
                            rule,
                            evidence
                        )
                    )

        return findings


    # ======================================
    # HTTP HEADER RULES
    # ======================================

    def analyze_headers(self, headers):

        findings = []


        if not headers:

            headers = {}


        normalized_headers = {

            key.lower(): value

            for key, value
            in headers.items()

        }


        for rule in self.get_enabled_rules():

            condition = rule.get(
                "condition",
                {}
            )


            if condition.get(
                "type"
            ) != "missing_header":

                continue


            expected_header = condition.get(
                "header",
                ""
            )


            if expected_header.lower() \
                    not in normalized_headers:

                evidence = (
                    f"{expected_header} "
                    f"header was not detected."
                )

                findings.append(
                    self.create_finding(
                        rule,
                        evidence
                    )
                )


        return findings


    # ======================================
    # TLS RULES
    # ======================================

    def analyze_tls(self, tls_result):

        findings = []


        if not tls_result:

            return findings


        for rule in self.get_enabled_rules():

            condition = rule.get(
                "condition",
                {}
            )

            condition_type = condition.get(
                "type"
            )


            # ------------------------------
            # Invalid certificate
            # ------------------------------

            if condition_type == "tls_invalid":

                if (

                    tls_result.get(
                        "success"
                    )

                    and

                    tls_result.get("certificate_valid") is False

                ):

                    evidence = (
                        "TLS certificate "
                        "validation reported "
                        "an invalid certificate."
                    )

                    findings.append(
                        self.create_finding(
                            rule,
                            evidence
                        )
                    )


            # ------------------------------
            # Certificate expiry
            # ------------------------------

            elif condition_type == "tls_expiring":

                days_remaining = (
                    tls_result.get(
                        "days_remaining"
                    )
                )

                threshold = condition.get(
                    "days",
                    30
                )


                if (

                    days_remaining is not None

                    and

                    days_remaining >= 0

                    and

                    days_remaining < threshold

                ):

                    evidence = (

                        f"Certificate expires "
                        f"in {days_remaining} days."

                    )

                    findings.append(
                        self.create_finding(
                            rule,
                            evidence
                        )
                    )


        return findings


    # ======================================
    # COMPLETE ANALYSIS
    # ======================================

    def analyze(

        self,

        ports=None,

        headers=None,

        tls_result=None

    ):

        findings = []


        if ports:

            findings.extend(
                self.analyze_ports(
                    ports
                )
            )


        if headers is not None:

            findings.extend(
                self.analyze_headers(
                    headers
                )
            )


        if tls_result:

            findings.extend(
                self.analyze_tls(
                    tls_result
                )
            )


        return findings


# ==========================================
# TEST
# ==========================================

if __name__ == "__main__":

    print("=" * 60)

    print(
        "SECURESCOPE DYNAMIC RULE ENGINE"
    )

    print("=" * 60)


    engine = RuleEngine()


    print(
        f"\nTotal rules loaded: "
        f"{len(engine.rules)}"
    )


    print(
        f"Enabled rules: "
        f"{len(engine.get_enabled_rules())}"
    )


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

        "content-type":
            "text/html"

    }


    test_tls = {

        "success": True,

        "certificate_valid": True,

        "days_remaining": 60

    }


    findings = engine.analyze(

        ports=test_ports,

        headers=test_headers,

        tls_result=test_tls

    )


    print(
        f"\nFindings generated: "
        f"{len(findings)}"
    )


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
            f"    Rule ID: "
            f"{finding['rule_id']}"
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

    print(
        "RULE ENGINE TEST COMPLETED"
    )

    print("=" * 60)