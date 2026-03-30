"""Data models for the Cloud Compliance Checker."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field


class CheckStatus(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    ERROR = "ERROR"
    WARNING = "WARNING"


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class AffectedResource(BaseModel):
    resource_type: str
    resource_id: str
    resource_arn: Optional[str] = None
    region: Optional[str] = None
    detail: Optional[str] = None


class RemediationStep(BaseModel):
    step_number: int
    description: str
    cli_command: Optional[str] = None
    console_url: Optional[str] = None


class CheckResult(BaseModel):
    check_id: str
    title: str
    status: CheckStatus
    severity: Severity
    description: str
    remediation: str
    iso27001_control: Optional[str] = None
    nist_control: Optional[str] = None
    affected_resources: list[AffectedResource] = Field(default_factory=list)
    remediation_steps: list[RemediationStep] = Field(default_factory=list)
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class FrameworkControl(BaseModel):
    control_id: str
    control_name: str
    description: str
    category: str
    related_checks: list[str] = Field(default_factory=list)


class NistFunction(BaseModel):
    function: str
    category: str
    subcategory: str
    description: str
    related_checks: list[str] = Field(default_factory=list)


class ComplianceReport(BaseModel):
    report_id: str
    generated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    aws_account_id: Optional[str] = None
    aws_region: Optional[str] = None
    frameworks: list[str] = Field(default_factory=list)
    total_checks: int = 0
    passed_checks: int = 0
    failed_checks: int = 0
    error_checks: int = 0
    warning_checks: int = 0
    compliance_score: float = 0.0
    results: list[CheckResult] = Field(default_factory=list)

    def calculate_score(self) -> None:
        self.total_checks = len(self.results)
        self.passed_checks = sum(1 for r in self.results if r.status == CheckStatus.PASS)
        self.failed_checks = sum(1 for r in self.results if r.status == CheckStatus.FAIL)
        self.error_checks = sum(1 for r in self.results if r.status == CheckStatus.ERROR)
        self.warning_checks = sum(1 for r in self.results if r.status == CheckStatus.WARNING)
        if self.total_checks > 0:
            self.compliance_score = round(
                (self.passed_checks / self.total_checks) * 100, 1
            )
        else:
            self.compliance_score = 0.0

    @property
    def critical_failures(self) -> list[CheckResult]:
        return [
            r
            for r in self.results
            if r.status == CheckStatus.FAIL and r.severity == Severity.CRITICAL
        ]

    @property
    def high_failures(self) -> list[CheckResult]:
        return [
            r
            for r in self.results
            if r.status == CheckStatus.FAIL and r.severity == Severity.HIGH
        ]
