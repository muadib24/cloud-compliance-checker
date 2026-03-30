"""Unit tests for AWS compliance checks and report generation.

All boto3 calls are mocked — no AWS credentials required.
"""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

from src.aws_checks import (
    check_cloudtrail_enabled,
    check_cloudtrail_encryption,
    check_config_enabled,
    check_ebs_encryption,
    check_guardduty_enabled,
    check_iam_mfa,
    check_iam_password_policy,
    check_iam_root_access_keys,
    check_kms_key_rotation,
    check_rds_encryption,
    check_rds_public_access,
    check_s3_encryption,
    check_s3_public_access,
    check_security_groups,
    check_vpc_flow_logs,
)
from src.models import CheckStatus, ComplianceReport, Severity
from src.report_generator import ReportGenerator


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _mock_session() -> MagicMock:
    return MagicMock(spec_set=["client", "region_name"])


def _make_paginator(pages: list[dict]) -> MagicMock:
    paginator = MagicMock()
    paginator.paginate.return_value = pages
    return paginator


# ===========================================================================
# S3 checks
# ===========================================================================

class TestS3Encryption:
    def test_pass_all_encrypted(self):
        session = _mock_session()
        client = MagicMock()
        session.client.return_value = client
        client.list_buckets.return_value = {"Buckets": [{"Name": "my-bucket"}]}
        client.get_bucket_encryption.return_value = {
            "ServerSideEncryptionConfiguration": {"Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]}
        }

        result = check_s3_encryption(session)
        assert result.status == CheckStatus.PASS
        assert result.check_id == "S3-001"

    def test_fail_no_encryption(self):
        from botocore.exceptions import ClientError

        session = _mock_session()
        client = MagicMock()
        session.client.return_value = client
        client.list_buckets.return_value = {"Buckets": [{"Name": "open-bucket"}]}
        client.get_bucket_encryption.side_effect = ClientError(
            {"Error": {"Code": "ServerSideEncryptionConfigurationNotFoundError", "Message": ""}},
            "GetBucketEncryption",
        )

        result = check_s3_encryption(session)
        assert result.status == CheckStatus.FAIL
        assert len(result.affected_resources) == 1
        assert result.affected_resources[0].resource_id == "open-bucket"


class TestS3PublicAccess:
    def test_pass_all_blocked(self):
        session = _mock_session()
        client = MagicMock()
        session.client.return_value = client
        client.list_buckets.return_value = {"Buckets": [{"Name": "safe-bucket"}]}
        client.get_public_access_block.return_value = {
            "PublicAccessBlockConfiguration": {
                "BlockPublicAcls": True, "IgnorePublicAcls": True,
                "BlockPublicPolicy": True, "RestrictPublicBuckets": True,
            }
        }

        result = check_s3_public_access(session)
        assert result.status == CheckStatus.PASS

    def test_fail_public_bucket(self):
        session = _mock_session()
        client = MagicMock()
        session.client.return_value = client
        client.list_buckets.return_value = {"Buckets": [{"Name": "public-bucket"}]}
        client.get_public_access_block.return_value = {
            "PublicAccessBlockConfiguration": {
                "BlockPublicAcls": False, "IgnorePublicAcls": True,
                "BlockPublicPolicy": True, "RestrictPublicBuckets": True,
            }
        }

        result = check_s3_public_access(session)
        assert result.status == CheckStatus.FAIL
        assert result.severity == Severity.CRITICAL


# ===========================================================================
# IAM checks
# ===========================================================================

class TestIAMMfa:
    def test_pass_all_mfa(self):
        session = _mock_session()
        client = MagicMock()
        session.client.return_value = client
        paginator = _make_paginator([{"Users": [{"UserName": "alice", "Arn": "arn:aws:iam::123:user/alice"}]}])
        client.get_paginator.return_value = paginator
        client.list_mfa_devices.return_value = {"MFADevices": [{"SerialNumber": "arn:..."}]}

        result = check_iam_mfa(session)
        assert result.status == CheckStatus.PASS

    def test_fail_no_mfa(self):
        session = _mock_session()
        client = MagicMock()
        session.client.return_value = client
        paginator = _make_paginator([{"Users": [{"UserName": "bob", "Arn": "arn:aws:iam::123:user/bob"}]}])
        client.get_paginator.return_value = paginator
        client.list_mfa_devices.return_value = {"MFADevices": []}

        result = check_iam_mfa(session)
        assert result.status == CheckStatus.FAIL
        assert result.severity == Severity.CRITICAL


class TestIAMPasswordPolicy:
    def test_pass_strong_policy(self):
        session = _mock_session()
        client = MagicMock()
        session.client.return_value = client
        client.get_account_password_policy.return_value = {
            "PasswordPolicy": {
                "MinimumPasswordLength": 14,
                "RequireSymbols": True,
                "RequireNumbers": True,
                "RequireUppercaseCharacters": True,
                "RequireLowercaseCharacters": True,
                "MaxPasswordAge": 90,
                "PasswordReusePrevention": 12,
            }
        }

        result = check_iam_password_policy(session)
        assert result.status == CheckStatus.PASS

    def test_fail_weak_policy(self):
        session = _mock_session()
        client = MagicMock()
        session.client.return_value = client
        client.get_account_password_policy.return_value = {
            "PasswordPolicy": {
                "MinimumPasswordLength": 8,
                "RequireSymbols": False,
                "RequireNumbers": True,
                "RequireUppercaseCharacters": False,
                "RequireLowercaseCharacters": True,
                "MaxPasswordAge": 365,
                "PasswordReusePrevention": 3,
            }
        }

        result = check_iam_password_policy(session)
        assert result.status == CheckStatus.FAIL


class TestIAMRootAccessKeys:
    def test_pass_no_keys(self):
        session = _mock_session()
        client = MagicMock()
        session.client.return_value = client
        client.get_account_summary.return_value = {"SummaryMap": {"AccountAccessKeysPresent": 0}}

        result = check_iam_root_access_keys(session)
        assert result.status == CheckStatus.PASS

    def test_fail_keys_present(self):
        session = _mock_session()
        client = MagicMock()
        session.client.return_value = client
        client.get_account_summary.return_value = {"SummaryMap": {"AccountAccessKeysPresent": 1}}

        result = check_iam_root_access_keys(session)
        assert result.status == CheckStatus.FAIL
        assert result.severity == Severity.CRITICAL


# ===========================================================================
# CloudTrail checks
# ===========================================================================

class TestCloudTrailEnabled:
    def test_pass_multiregion(self):
        session = _mock_session()
        client = MagicMock()
        session.client.return_value = client
        client.describe_trails.return_value = {
            "trailList": [{"Name": "main", "TrailARN": "arn:...", "IsMultiRegionTrail": True}]
        }
        client.get_trail_status.return_value = {"IsLogging": True}

        result = check_cloudtrail_enabled(session)
        assert result.status == CheckStatus.PASS

    def test_fail_no_trails(self):
        session = _mock_session()
        client = MagicMock()
        session.client.return_value = client
        client.describe_trails.return_value = {"trailList": []}

        result = check_cloudtrail_enabled(session)
        assert result.status == CheckStatus.FAIL


class TestCloudTrailEncryption:
    def test_pass_kms(self):
        session = _mock_session()
        client = MagicMock()
        session.client.return_value = client
        client.describe_trails.return_value = {
            "trailList": [{"Name": "main", "TrailARN": "arn:...", "KmsKeyId": "arn:aws:kms:..."}]
        }

        result = check_cloudtrail_encryption(session)
        assert result.status == CheckStatus.PASS

    def test_fail_no_kms(self):
        session = _mock_session()
        client = MagicMock()
        session.client.return_value = client
        client.describe_trails.return_value = {
            "trailList": [{"Name": "main", "TrailARN": "arn:..."}]
        }

        result = check_cloudtrail_encryption(session)
        assert result.status == CheckStatus.FAIL


# ===========================================================================
# VPC checks
# ===========================================================================

class TestVPCFlowLogs:
    def test_pass_logs_enabled(self):
        session = _mock_session()
        client = MagicMock()
        session.client.return_value = client
        client.describe_vpcs.return_value = {"Vpcs": [{"VpcId": "vpc-123"}]}
        client.describe_flow_logs.return_value = {"FlowLogs": [{"ResourceId": "vpc-123"}]}

        result = check_vpc_flow_logs(session)
        assert result.status == CheckStatus.PASS

    def test_fail_no_logs(self):
        session = _mock_session()
        client = MagicMock()
        session.client.return_value = client
        client.describe_vpcs.return_value = {"Vpcs": [{"VpcId": "vpc-456"}]}
        client.describe_flow_logs.return_value = {"FlowLogs": []}

        result = check_vpc_flow_logs(session)
        assert result.status == CheckStatus.FAIL


# ===========================================================================
# Security Groups
# ===========================================================================

class TestSecurityGroups:
    def test_pass_restricted(self):
        session = _mock_session()
        client = MagicMock()
        session.client.return_value = client
        paginator = _make_paginator([{
            "SecurityGroups": [{
                "GroupId": "sg-1", "GroupName": "web",
                "IpPermissions": [{
                    "FromPort": 443, "ToPort": 443, "IpProtocol": "tcp",
                    "IpRanges": [{"CidrIp": "10.0.0.0/8"}], "Ipv6Ranges": [],
                }],
            }]
        }])
        client.get_paginator.return_value = paginator

        result = check_security_groups(session)
        assert result.status == CheckStatus.PASS

    def test_fail_open_ssh(self):
        session = _mock_session()
        session.region_name = "us-east-1"
        client = MagicMock()
        session.client.return_value = client
        paginator = _make_paginator([{
            "SecurityGroups": [{
                "GroupId": "sg-2", "GroupName": "open-ssh",
                "IpPermissions": [{
                    "FromPort": 22, "ToPort": 22, "IpProtocol": "tcp",
                    "IpRanges": [{"CidrIp": "0.0.0.0/0"}], "Ipv6Ranges": [],
                }],
            }]
        }])
        client.get_paginator.return_value = paginator

        result = check_security_groups(session)
        assert result.status == CheckStatus.FAIL
        assert result.severity == Severity.CRITICAL


# ===========================================================================
# RDS checks
# ===========================================================================

class TestRDSEncryption:
    def test_pass_encrypted(self):
        session = _mock_session()
        client = MagicMock()
        session.client.return_value = client
        paginator = _make_paginator([{
            "DBInstances": [{"DBInstanceIdentifier": "prod-db", "DBInstanceArn": "arn:...", "StorageEncrypted": True, "Engine": "postgres"}]
        }])
        client.get_paginator.return_value = paginator

        result = check_rds_encryption(session)
        assert result.status == CheckStatus.PASS

    def test_fail_unencrypted(self):
        session = _mock_session()
        client = MagicMock()
        session.client.return_value = client
        paginator = _make_paginator([{
            "DBInstances": [{"DBInstanceIdentifier": "dev-db", "DBInstanceArn": "arn:...", "StorageEncrypted": False, "Engine": "mysql"}]
        }])
        client.get_paginator.return_value = paginator

        result = check_rds_encryption(session)
        assert result.status == CheckStatus.FAIL


class TestRDSPublicAccess:
    def test_pass_private(self):
        session = _mock_session()
        client = MagicMock()
        session.client.return_value = client
        paginator = _make_paginator([{
            "DBInstances": [{"DBInstanceIdentifier": "prod-db", "DBInstanceArn": "arn:...", "PubliclyAccessible": False, "Engine": "postgres"}]
        }])
        client.get_paginator.return_value = paginator

        result = check_rds_public_access(session)
        assert result.status == CheckStatus.PASS

    def test_fail_public(self):
        session = _mock_session()
        client = MagicMock()
        session.client.return_value = client
        paginator = _make_paginator([{
            "DBInstances": [{"DBInstanceIdentifier": "public-db", "DBInstanceArn": "arn:...", "PubliclyAccessible": True, "Engine": "mysql"}]
        }])
        client.get_paginator.return_value = paginator

        result = check_rds_public_access(session)
        assert result.status == CheckStatus.FAIL
        assert result.severity == Severity.CRITICAL


# ===========================================================================
# EBS checks
# ===========================================================================

class TestEBSEncryption:
    def test_pass_encrypted(self):
        session = _mock_session()
        client = MagicMock()
        session.client.return_value = client
        paginator = _make_paginator([{
            "Volumes": [{"VolumeId": "vol-1", "Encrypted": True, "Size": 100, "Attachments": []}]
        }])
        client.get_paginator.return_value = paginator

        result = check_ebs_encryption(session)
        assert result.status == CheckStatus.PASS

    def test_fail_unencrypted(self):
        session = _mock_session()
        client = MagicMock()
        session.client.return_value = client
        paginator = _make_paginator([{
            "Volumes": [{"VolumeId": "vol-2", "Encrypted": False, "Size": 50, "Attachments": [{"InstanceId": "i-123"}]}]
        }])
        client.get_paginator.return_value = paginator

        result = check_ebs_encryption(session)
        assert result.status == CheckStatus.FAIL


# ===========================================================================
# KMS checks
# ===========================================================================

class TestKMSKeyRotation:
    def test_pass_rotation_enabled(self):
        session = _mock_session()
        client = MagicMock()
        session.client.return_value = client
        paginator = _make_paginator([{"Keys": [{"KeyId": "key-1"}]}])
        client.get_paginator.return_value = paginator
        client.describe_key.return_value = {"KeyMetadata": {"KeyManager": "CUSTOMER", "KeyState": "Enabled", "Arn": "arn:..."}}
        client.get_key_rotation_status.return_value = {"KeyRotationEnabled": True}

        result = check_kms_key_rotation(session)
        assert result.status == CheckStatus.PASS

    def test_fail_no_rotation(self):
        session = _mock_session()
        client = MagicMock()
        session.client.return_value = client
        paginator = _make_paginator([{"Keys": [{"KeyId": "key-2"}]}])
        client.get_paginator.return_value = paginator
        client.describe_key.return_value = {"KeyMetadata": {"KeyManager": "CUSTOMER", "KeyState": "Enabled", "Arn": "arn:...", "Description": "app-key"}}
        client.get_key_rotation_status.return_value = {"KeyRotationEnabled": False}

        result = check_kms_key_rotation(session)
        assert result.status == CheckStatus.FAIL


# ===========================================================================
# GuardDuty
# ===========================================================================

class TestGuardDuty:
    def test_pass_enabled(self):
        session = _mock_session()
        client = MagicMock()
        session.client.return_value = client
        client.list_detectors.return_value = {"DetectorIds": ["abc123"]}
        client.get_detector.return_value = {"Status": "ENABLED"}

        result = check_guardduty_enabled(session)
        assert result.status == CheckStatus.PASS

    def test_fail_no_detectors(self):
        session = _mock_session()
        client = MagicMock()
        session.client.return_value = client
        client.list_detectors.return_value = {"DetectorIds": []}

        result = check_guardduty_enabled(session)
        assert result.status == CheckStatus.FAIL


# ===========================================================================
# AWS Config
# ===========================================================================

class TestAWSConfig:
    def test_pass_recording(self):
        session = _mock_session()
        client = MagicMock()
        session.client.return_value = client
        client.describe_configuration_recorders.return_value = {
            "ConfigurationRecorders": [{"name": "default"}]
        }
        client.describe_configuration_recorder_status.return_value = {
            "ConfigurationRecordersStatus": [{"name": "default", "recording": True, "lastStatus": "SUCCESS"}]
        }

        result = check_config_enabled(session)
        assert result.status == CheckStatus.PASS

    def test_fail_no_recorder(self):
        session = _mock_session()
        client = MagicMock()
        session.client.return_value = client
        client.describe_configuration_recorders.return_value = {"ConfigurationRecorders": []}

        result = check_config_enabled(session)
        assert result.status == CheckStatus.FAIL


# ===========================================================================
# Report generation
# ===========================================================================

class TestReportGenerator:
    @pytest.fixture()
    def sample_report(self) -> ComplianceReport:
        from src.models import AffectedResource
        report = ComplianceReport(
            report_id="test-001",
            aws_account_id="123456789012",
            aws_region="us-east-1",
            frameworks=["iso27001", "nist"],
            results=[
                CheckResult(
                    check_id="S3-001", title="S3 Encryption",
                    status=CheckStatus.PASS, severity=Severity.HIGH,
                    description="All encrypted", remediation="None",
                    iso27001_control="A.8.24", nist_control="PR.DS-1",
                ),
                CheckResult(
                    check_id="IAM-001", title="IAM MFA",
                    status=CheckStatus.FAIL, severity=Severity.CRITICAL,
                    description="2 users missing MFA", remediation="Enable MFA",
                    iso27001_control="A.8.5", nist_control="PR.AC-7",
                    affected_resources=[
                        AffectedResource(resource_type="AWS::IAM::User", resource_id="alice"),
                        AffectedResource(resource_type="AWS::IAM::User", resource_id="bob"),
                    ],
                ),
            ],
        )
        report.calculate_score()
        return report

    def test_json_output(self, sample_report: ComplianceReport):
        import json
        gen = ReportGenerator(sample_report)
        output = gen.to_json()
        data = json.loads(output)
        assert data["report_id"] == "test-001"
        assert data["compliance_score"] == 50.0
        assert len(data["results"]) == 2

    def test_csv_output(self, sample_report: ComplianceReport):
        gen = ReportGenerator(sample_report)
        output = gen.to_csv()
        lines = output.strip().split("\n")
        assert len(lines) == 3  # header + 2 results
        assert "S3-001" in lines[1]

    def test_html_output(self, sample_report: ComplianceReport):
        gen = ReportGenerator(sample_report)
        output = gen.to_html()
        assert "<!DOCTYPE html>" in output
        assert "50.0%" in output
        assert "S3-001" in output
        assert "IAM-001" in output

    def test_invalid_format(self, sample_report: ComplianceReport):
        gen = ReportGenerator(sample_report)
        with pytest.raises(ValueError, match="Unsupported format"):
            gen.generate("xml")


# Bring CheckResult into scope for the sample_report fixture
from src.models import CheckResult  # noqa: E402
