# SecureScope 2.0

### Automated Network & Web Security Assessment Platform

![Python](https://img.shields.io/badge/Python-3-blue?logo=python)
![Flask](https://img.shields.io/badge/Flask-Web%20Framework-black?logo=flask)
![SQLite](https://img.shields.io/badge/Database-SQLite-blue?logo=sqlite)
![Status](https://img.shields.io/badge/Status-In%20Development-orange)

## Overview

SecureScope is a browser-based cybersecurity assessment platform designed for educational use and authorized laboratory assessments. It combines TCP port scanning, domain analysis, rule-based security findings, risk scoring, assessment history and PDF reporting in one interface.

## Features

- TCP scanning of predefined common ports and basic service identification.
- Domain resolution, HTTP/HTTPS response analysis and TLS certificate inspection.
- HTTP security header checks and rule-based findings.
- Risk scores and severity classification.
- Assessment dashboard, history and PDF reports.
- Local Flask application with a cybersecurity-themed interface.

## Technology Stack

| Component | Technology |
| --- | --- |
| Backend | Python, Flask |
| Frontend | HTML, CSS, JavaScript |
| Database | SQLite |
| Network checks | Python socket |
| Web checks | Requests, SSL |
| Reporting | ReportLab |

## Architecture

```mermaid
flowchart TD
    A[Browser interface] --> B[Flask routes]
    B --> C[Network scanner]
    B --> D[Domain scanner]
    C --> E[Rule-based analysis]
    D --> E
    E --> F[Risk engine]
    F --> G[(SQLite database)]
    G --> H[Dashboard and history]
    G --> I[PDF reports]
```

## Installation

Requires Python 3, Git and Python virtual environment support. Use the dependency versions specified by the project.

```bash
git clone https://github.com/kushagravishnoi/SecureScope.git
cd SecureScope
python3 -m venv venv
source venv/bin/activate
python -m pip install -r requirements.txt
python app.py
```

Open http://127.0.0.1:5000 in your browser. If the repository is private, authenticate with GitHub before cloning. Local configuration or database initialization may be required depending on the checked-out version.

## Usage

1. Start the application locally.
2. Select a network or domain assessment.
3. Enter a target you own or have explicit permission to assess.
4. Run the assessment and review the evidence and risk score.
5. Review saved assessments or export a report.

## Project Structure

```text
SecureScope/
├── analyzer/
├── database/
├── models/
├── routes/
├── scanner/
├── rules/
├── static/
├── templates/
├── utils/
├── tests/
├── app.py
├── config.py
└── requirements.txt
```

## Limitations

SecureScope is a preliminary assessment tool, not a comprehensive vulnerability scanner. Open ports and missing headers do not necessarily establish exploitable vulnerabilities. Network timeouts, redirects and certificate errors can affect results. Scanner accuracy and integration testing remain ongoing.

## Roadmap

- [ ] Improve network and domain scanner accuracy.
- [ ] Add Nmap-based service and version detection.
- [ ] Add evidence-based CVE correlation and CVSS scoring where applicable.
- [ ] Expand automated tests and reduce false positives.
- [ ] Improve reporting and remediation guidance.

## Ethical Use

Use SecureScope only on systems you own or have explicit authorization to assess. Do not use it for unauthorized scanning or exploitation. Keep credentials, private scan results and local databases out of version control.

## Developer

**Kushagra Vishnoi** — B.Tech Cybersecurity

[GitHub profile](https://github.com/kushagravishnoi)

## License

No license is specified in this README. Refer to the repository's LICENSE file if one is added.
