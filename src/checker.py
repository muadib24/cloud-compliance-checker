"""Main compliance checker engine.

Orchestrates loading frameworks, running AWS checks, and producing
a ComplianceReport with framework control mappings.
"""

from __future__ import annotations

import json
import logging
import uuid
from pathlib import Path
from typing import Optional

import boto3

from src.aws_checks import ALL_CHECKS, CHECK_NAME_MAP, CheckFunction
from src.models import (
    CheckResult,
    CheckStatus,
    ComplianceReport,
    FrameworkControl,
    NistFunction,
    Severity,
)
from src.report_generator import ReportGenerator, save_report

logger = logging.getLogger(__name__)

FRAMEWORKS_DIR = Path(__file__).resolve().parent / "frameworks"


class ComplianceChecker:
    """Runs compliance checks against an AWS account and maps results
    to ISO 27001 and/or NIST CSF controls."""

    def __init__(
        self,
        profile: Optional[str] = None,
        region: Optional[str] = None,
        frameworks: Optional[list[str]] = None,
        severity_filter: Optional[list[Severity]] = None,
    ) -> None:
        self.session = boto3.Session(profile_name=profile, region_name=region)
        self.frameworks = frameworks or ["iso27001", "nist"]
        self.severity_filter = severity_filter
        self._checks: list[CheckFunction] = []
        self._iso_controls: list[FrameworkControl] = []
        self._nist_functions: list[NistFunction] = []
        self._load_frameworks()

    # ------------------------------------------------------------------
    # Framework loading
    # ------------------------------------------------------------------

    def _load_frameworks(self) -> None:
        for fw in self.frameworks:
            self.load_framework(fw)

    def load_framework(self, framework_name: str) -> None:
        """Load a framework mapping and register the associated checks."""
        name = framework_name.lower().replace("-", "").replace("_", "").replace(" ", "")

        if name in ("iso27001", "iso"):
            self._load_iso27001()
        elif name in ("nist", "nistcsf"):
            self._load_nist_csf()
        elif name == "all":
            self._load_iso27001()
            self._load_nist_csf()
        else:
            raise ValueError(f"Unknown framework: {framework_name}")

        registered_names = {fn.__name__ for fn in self._checks}
        for fn in ALL_CHECKS:
            if fn.__name__ not in registered_names:
                self._checks.append(fn)
                registered_names.add(fn.__name__)

    def _load_iso27001(self) -> None:
        path = FRAMEWORKS_DIR / "iso27001.json"
        data = json.loads(path.read_text(encoding="utf-8"))
        for ctrl in data.get("controls", []):
            self._iso_controls.append(FrameworkControl(**ctrl))
            for check_name in ctrl.get("related_checks", []):
                fn = CHECK_NAME_MAP.get(check_name)
                if fn and fn not in self._checks:
                    self._checks.append(fn)

    def _load_nist_csf(self) -> None:
        path = FRAMEWORKS_DIR / "nist_csf.json"
        data = json.loads(path.read_text(encoding="utf-8"))
        for func in data.get("functions", []):
            self._nist_functions.append(NistFunction(**func))
            for check_name in func.get("related_checks", []):
                fn = CHECK_NAME_MAP.get(check_name)
                if fn and fn not in self._checks:
                    self._checks.append(fn)

    # ------------------------------------------------------------------
    # Running checks
    # ------------------------------------------------------------------

    def run_check(self, check_id: str) -> CheckResult:
        """Run a single check by function name."""
        fn = CHECK_NAME_MAP.get(check_id)
        if fn is None:
            raise ValueError(f"Unknown check: {check_id}")
        logger.info("Running check: %s", check_id)
        return fn(self.session)

    def run_all_checks(self) -> ComplianceReport:
        """Execute every registered check and return a ComplianceReport."""
        results: list[CheckResult] = []

        for fn in self._checks:
            logger.info("Running check: %s", fn.__name__)
            try:
                result = fn(self.session)
                if self.severity_filter and result.severity not in self.severity_filter:
                    continue
                results.append(result)
            except Exception as exc:
                logger.exception("Unhandled error in check %s", fn.__name__)
                results.append(CheckResult(
                    check_id=fn.__name__,
                    title=fn.__name__,
                    status=CheckStatus.ERROR,
                    severity=Severity.HIGH,
                    description=f"Unhandled error: {exc}",
                    remediation="Review logs and ensure proper AWS permissions.",
                ))

        try:
            sts = self.session.client("sts")
            identity = sts.get_caller_identity()
            account_id = identity.get("Account")
        except Exception:
            account_id = None

        report = ComplianceReport(
            report_id=str(uuid.uuid4()),
            aws_account_id=account_id,
            aws_region=self.session.region_name,
            frameworks=self.frameworks,
            results=results,
        )
        report.calculate_score()
        return report

    # ------------------------------------------------------------------
    # Report generation
    # ------------------------------------------------------------------

    def generate_report(
        self,
        report: Optional[ComplianceReport] = None,
        fmt: str = "json",
        output_file: Optional[str] = None,
    ) -> str:
        """Generate a report from the given (or freshly-run) ComplianceReport."""
        if report is None:
            report = self.run_all_checks()

        generator = ReportGenerator(report)
        content = generator.generate(fmt)

        if output_file:
            save_report(content, output_file)
            logger.info("Report saved to %s", output_file)

        return content
