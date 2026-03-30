# Cloud Compliance Checker

![Python](https://img.shields.io/badge/Python-3.10+-3776AB?style=for-the-badge&logo=python&logoColor=white)
![AWS](https://img.shields.io/badge/AWS-Cloud-FF9900?style=for-the-badge&logo=amazonaws&logoColor=white)
![Security](https://img.shields.io/badge/Security-Compliance-critical?style=for-the-badge&logo=shield&logoColor=white)
![ISO 27001](https://img.shields.io/badge/ISO_27001-2022-blue?style=for-the-badge)
![NIST CSF](https://img.shields.io/badge/NIST-CSF_2.0-green?style=for-the-badge)
![License](https://img.shields.io/badge/License-MIT-yellow?style=for-the-badge)

**Automated cloud security compliance checker against ISO 27001 and NIST CSF controls.**

Scan your AWS environment for security misconfigurations, map findings to industry-standard compliance frameworks, and generate executive-ready reports — all from a single command.

---

## Features

- **15+ automated security checks** across IAM, S3, VPC, RDS, KMS, CloudTrail, and more
- **ISO 27001:2022 mapping** — every finding references the relevant Annex A control
- **NIST CSF mapping** — findings mapped to Identify, Protect, Detect, Respond, Recover functions
- **Multi-format reports** — JSON, HTML (executive-ready), and CSV export
- **Compliance scoring** — instant percentage-based compliance posture
- **Severity classification** — CRITICAL, HIGH, MEDIUM, LOW prioritization
- **Remediation guidance** — actionable fix instructions for every failing check
- **AWS-native** — uses boto3 with support for named profiles and multi-region scanning
- **Docker-ready** — ship as a container for CI/CD pipeline integration
- **Extensible** — add custom checks by implementing a simple function interface

## Supported Checks

| Category | Check | Severity | ISO 27001 | NIST CSF |
|----------|-------|----------|-----------|----------|
| **S3** | Bucket encryption enabled | HIGH | A.8.24 | PR.DS-1 |
| **S3** | No public bucket access | CRITICAL | A.8.3 | PR.AC-3 |
| **IAM** | MFA enabled for all users | CRITICAL | A.8.5 | PR.AC-7 |
| **IAM** | Password policy compliance | HIGH | A.8.5 | PR.AC-1 |
| **IAM** | Root account has no access keys | CRITICAL | A.8.2 | PR.AC-6 |
| **CloudTrail** | Enabled in all regions | HIGH | A.8.15 | DE.CM-3 |
| **CloudTrail** | Log file encryption | HIGH | A.8.24 | PR.DS-1 |
| **VPC** | Flow logs enabled | MEDIUM | A.8.16 | DE.CM-1 |
| **Security Groups** | No unrestricted ingress (0.0.0.0/0) | CRITICAL | A.8.20 | PR.AC-5 |
| **RDS** | Encryption at rest | HIGH | A.8.24 | PR.DS-1 |
| **RDS** | No public accessibility | CRITICAL | A.8.20 | PR.AC-3 |
| **EBS** | Volume encryption | HIGH | A.8.24 | PR.DS-1 |
| **KMS** | Automatic key rotation | MEDIUM | A.8.24 | PR.DS-1 |
| **GuardDuty** | Threat detection active | HIGH | A.8.16 | DE.CM-8 |
| **Config** | AWS Config enabled | MEDIUM | A.8.9 | DE.CM-7 |

## Architecture

```
┌─────────────┐     ┌──────────────────┐     ┌──────────────────┐
│   CLI / CI  │────▶│ ComplianceChecker │────▶│  Report Generator│
└─────────────┘     └────────┬─────────┘     └──────────────────┘
                             │                        │
                    ┌────────▼─────────┐     ┌───────▼────────┐
                    │   AWS Checks     │     │  JSON / HTML / │
                    │   (boto3 API)    │     │  CSV Output    │
                    └────────┬─────────┘     └────────────────┘
                             │
                    ┌────────▼─────────┐
                    │ Framework Maps   │
                    │ ISO 27001 / NIST │
                    └──────────────────┘
```

## Quick Start

### Prerequisites

- Python 3.10+
- AWS credentials configured (`aws configure` or environment variables)
- IAM permissions: ReadOnlyAccess (or equivalent for auditing)

### Installation

```bash
git clone https://github.com/jcolladon/cloud-compliance-checker.git
cd cloud-compliance-checker
pip install -r requirements.txt
```

### Usage

```bash
# Run all checks against both frameworks
python cli.py --framework all --output html --output-file report.html

# ISO 27001 audit, JSON output
python cli.py --framework iso27001 --output json --output-file audit.json

# NIST CSF scan, filter critical/high only
python cli.py --framework nist --severity-filter CRITICAL,HIGH --verbose

# Use specific AWS profile and region
python cli.py --profile production --region us-east-1 --framework all

# CSV export for spreadsheet analysis
python cli.py --framework all --output csv --output-file findings.csv
```

### Docker

```bash
docker build -t cloud-compliance-checker .
docker run -e AWS_ACCESS_KEY_ID -e AWS_SECRET_ACCESS_KEY \
    cloud-compliance-checker --framework all --output json
```

## Output Formats

### HTML Report
Executive-ready report with compliance score, risk heat map, detailed findings, and remediation steps. Suitable for management presentations and audit evidence.

### JSON Report
Machine-readable output for integration with SIEM, ticketing systems, or custom dashboards.

### CSV Report
Flat-file export for spreadsheet analysis and bulk remediation tracking.

## Project Structure

```
cloud-compliance-checker/
├── cli.py                          # Command-line interface
├── src/
│   ├── checker.py                  # Main compliance engine
│   ├── aws_checks.py               # AWS security checks (boto3)
│   ├── models.py                   # Data models (Pydantic)
│   ├── report_generator.py         # Multi-format report generation
│   └── frameworks/
│       ├── iso27001.json           # ISO 27001:2022 control mapping
│       └── nist_csf.json           # NIST CSF function mapping
├── tests/
│   └── test_checks.py             # Unit tests with mocked AWS APIs
├── requirements.txt
├── Dockerfile
└── .gitignore
```

## Extending with Custom Checks

Add a new check function to `src/aws_checks.py`:

```python
def check_my_custom_control(session: boto3.Session) -> CheckResult:
    client = session.client("my-service")
    # ... your logic ...
    return CheckResult(
        check_id="CUSTOM-001",
        title="My Custom Check",
        status=CheckStatus.PASS,
        severity=Severity.MEDIUM,
        description="Description of what this checks",
        remediation="How to fix if it fails",
        iso27001_control="A.8.x",
        nist_control="PR.XX-X",
        affected_resources=[],
    )
```

Then register it in the framework JSON files to include it in reports.

## Author

**Javier Colladon** — Security Consultant | ISO 27001 Lead Auditor | AWS & Azure Cloud Security

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE) for details.
