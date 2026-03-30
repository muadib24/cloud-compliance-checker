"""AWS-specific compliance checks using boto3.

Each check function accepts a boto3.Session and returns a CheckResult
with status, severity, framework mappings, and affected resources.
"""

from __future__ import annotations

import logging
from typing import Callable

import boto3
from botocore.exceptions import ClientError

from src.models import AffectedResource, CheckResult, CheckStatus, RemediationStep, Severity

logger = logging.getLogger(__name__)

CheckFunction = Callable[[boto3.Session], CheckResult]


def _make_error_result(check_id: str, title: str, severity: Severity, error: Exception,
                       iso_control: str, nist_control: str) -> CheckResult:
    return CheckResult(
        check_id=check_id,
        title=title,
        status=CheckStatus.ERROR,
        severity=severity,
        description=f"Error executing check: {error}",
        remediation="Verify AWS credentials and permissions (ReadOnlyAccess recommended).",
        iso27001_control=iso_control,
        nist_control=nist_control,
    )


# ---------------------------------------------------------------------------
# S3 Checks
# ---------------------------------------------------------------------------

def check_s3_encryption(session: boto3.Session) -> CheckResult:
    """Verify all S3 buckets have default encryption enabled."""
    s3 = session.client("s3")
    check_id = "S3-001"
    title = "S3 Bucket Encryption"
    iso_control = "A.8.24"
    nist_control = "PR.DS-1"

    try:
        buckets = s3.list_buckets().get("Buckets", [])
        unencrypted: list[AffectedResource] = []

        for bucket in buckets:
            name = bucket["Name"]
            try:
                s3.get_bucket_encryption(Bucket=name)
            except ClientError as e:
                code = e.response["Error"]["Code"]
                if code == "ServerSideEncryptionConfigurationNotFoundError":
                    unencrypted.append(AffectedResource(
                        resource_type="AWS::S3::Bucket",
                        resource_id=name,
                        resource_arn=f"arn:aws:s3:::{name}",
                        detail="No default encryption configured",
                    ))
                else:
                    raise

        if unencrypted:
            return CheckResult(
                check_id=check_id, title=title, status=CheckStatus.FAIL,
                severity=Severity.HIGH,
                description=f"{len(unencrypted)} S3 bucket(s) do not have default encryption enabled.",
                remediation="Enable default encryption (AES-256 or aws:kms) on each bucket.",
                iso27001_control=iso_control, nist_control=nist_control,
                affected_resources=unencrypted,
                remediation_steps=[RemediationStep(
                    step_number=1,
                    description="Enable default encryption via CLI",
                    cli_command='aws s3api put-bucket-encryption --bucket BUCKET_NAME --server-side-encryption-configuration \'{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"AES256"}}]}\'',
                )],
            )

        return CheckResult(
            check_id=check_id, title=title, status=CheckStatus.PASS,
            severity=Severity.HIGH,
            description="All S3 buckets have default encryption enabled.",
            remediation="No action required.",
            iso27001_control=iso_control, nist_control=nist_control,
        )
    except Exception as e:
        logger.exception("Error in %s", check_id)
        return _make_error_result(check_id, title, Severity.HIGH, e, iso_control, nist_control)


def check_s3_public_access(session: boto3.Session) -> CheckResult:
    """Verify no S3 buckets allow public access."""
    s3 = session.client("s3")
    check_id = "S3-002"
    title = "S3 Public Access Block"
    iso_control = "A.8.3"
    nist_control = "PR.AC-3"

    try:
        buckets = s3.list_buckets().get("Buckets", [])
        public_buckets: list[AffectedResource] = []

        for bucket in buckets:
            name = bucket["Name"]
            try:
                pab = s3.get_public_access_block(Bucket=name)
                config = pab["PublicAccessBlockConfiguration"]
                if not all([
                    config.get("BlockPublicAcls", False),
                    config.get("IgnorePublicAcls", False),
                    config.get("BlockPublicPolicy", False),
                    config.get("RestrictPublicBuckets", False),
                ]):
                    public_buckets.append(AffectedResource(
                        resource_type="AWS::S3::Bucket",
                        resource_id=name,
                        resource_arn=f"arn:aws:s3:::{name}",
                        detail="Public access block is not fully enabled",
                    ))
            except ClientError as e:
                if e.response["Error"]["Code"] == "NoSuchPublicAccessBlockConfiguration":
                    public_buckets.append(AffectedResource(
                        resource_type="AWS::S3::Bucket",
                        resource_id=name,
                        resource_arn=f"arn:aws:s3:::{name}",
                        detail="No public access block configuration",
                    ))
                else:
                    raise

        if public_buckets:
            return CheckResult(
                check_id=check_id, title=title, status=CheckStatus.FAIL,
                severity=Severity.CRITICAL,
                description=f"{len(public_buckets)} S3 bucket(s) may allow public access.",
                remediation="Enable S3 Block Public Access on all buckets.",
                iso27001_control=iso_control, nist_control=nist_control,
                affected_resources=public_buckets,
                remediation_steps=[RemediationStep(
                    step_number=1,
                    description="Enable full public access block",
                    cli_command="aws s3api put-public-access-block --bucket BUCKET_NAME --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true",
                )],
            )

        return CheckResult(
            check_id=check_id, title=title, status=CheckStatus.PASS,
            severity=Severity.CRITICAL,
            description="All S3 buckets have public access blocked.",
            remediation="No action required.",
            iso27001_control=iso_control, nist_control=nist_control,
        )
    except Exception as e:
        logger.exception("Error in %s", check_id)
        return _make_error_result(check_id, title, Severity.CRITICAL, e, iso_control, nist_control)


# ---------------------------------------------------------------------------
# IAM Checks
# ---------------------------------------------------------------------------

def check_iam_mfa(session: boto3.Session) -> CheckResult:
    """Verify MFA is enabled for all IAM users."""
    iam = session.client("iam")
    check_id = "IAM-001"
    title = "IAM MFA Enabled"
    iso_control = "A.8.5"
    nist_control = "PR.AC-7"

    try:
        paginator = iam.get_paginator("list_users")
        no_mfa: list[AffectedResource] = []

        for page in paginator.paginate():
            for user in page["Users"]:
                username = user["UserName"]
                mfa_devices = iam.list_mfa_devices(UserName=username)
                if not mfa_devices.get("MFADevices"):
                    no_mfa.append(AffectedResource(
                        resource_type="AWS::IAM::User",
                        resource_id=username,
                        resource_arn=user["Arn"],
                        detail="No MFA device assigned",
                    ))

        if no_mfa:
            return CheckResult(
                check_id=check_id, title=title, status=CheckStatus.FAIL,
                severity=Severity.CRITICAL,
                description=f"{len(no_mfa)} IAM user(s) do not have MFA enabled.",
                remediation="Enable MFA (virtual or hardware) for every IAM user.",
                iso27001_control=iso_control, nist_control=nist_control,
                affected_resources=no_mfa,
                remediation_steps=[
                    RemediationStep(step_number=1, description="Create virtual MFA device",
                                    cli_command="aws iam create-virtual-mfa-device --virtual-mfa-device-name USERNAME --outfile /tmp/qr.png --bootstrap-method QRCodePNG"),
                    RemediationStep(step_number=2, description="Enable MFA for user",
                                    cli_command="aws iam enable-mfa-device --user-name USERNAME --serial-number arn:aws:iam::ACCOUNT:mfa/USERNAME --authentication-code1 CODE1 --authentication-code2 CODE2"),
                ],
            )

        return CheckResult(
            check_id=check_id, title=title, status=CheckStatus.PASS,
            severity=Severity.CRITICAL,
            description="All IAM users have MFA enabled.",
            remediation="No action required.",
            iso27001_control=iso_control, nist_control=nist_control,
        )
    except Exception as e:
        logger.exception("Error in %s", check_id)
        return _make_error_result(check_id, title, Severity.CRITICAL, e, iso_control, nist_control)


def check_iam_password_policy(session: boto3.Session) -> CheckResult:
    """Verify the account password policy meets security requirements."""
    iam = session.client("iam")
    check_id = "IAM-002"
    title = "IAM Password Policy"
    iso_control = "A.8.5"
    nist_control = "PR.AC-1"

    try:
        policy = iam.get_account_password_policy()["PasswordPolicy"]

        issues: list[str] = []
        if policy.get("MinimumPasswordLength", 0) < 14:
            issues.append(f"Minimum length {policy.get('MinimumPasswordLength', 0)} < 14")
        if not policy.get("RequireSymbols", False):
            issues.append("Symbols not required")
        if not policy.get("RequireNumbers", False):
            issues.append("Numbers not required")
        if not policy.get("RequireUppercaseCharacters", False):
            issues.append("Uppercase not required")
        if not policy.get("RequireLowercaseCharacters", False):
            issues.append("Lowercase not required")
        if policy.get("MaxPasswordAge", 999) > 90:
            issues.append(f"Max password age {policy.get('MaxPasswordAge', 'not set')} > 90 days")
        if policy.get("PasswordReusePrevention", 0) < 12:
            issues.append(f"Password reuse prevention {policy.get('PasswordReusePrevention', 0)} < 12")

        if issues:
            return CheckResult(
                check_id=check_id, title=title, status=CheckStatus.FAIL,
                severity=Severity.HIGH,
                description="Password policy does not meet security requirements: " + "; ".join(issues),
                remediation="Update the account password policy to enforce strong passwords.",
                iso27001_control=iso_control, nist_control=nist_control,
                affected_resources=[AffectedResource(
                    resource_type="AWS::IAM::AccountPasswordPolicy",
                    resource_id="password-policy",
                    detail="; ".join(issues),
                )],
                remediation_steps=[RemediationStep(
                    step_number=1,
                    description="Set compliant password policy",
                    cli_command="aws iam update-account-password-policy --minimum-password-length 14 --require-symbols --require-numbers --require-uppercase-characters --require-lowercase-characters --max-password-age 90 --password-reuse-prevention 12",
                )],
            )

        return CheckResult(
            check_id=check_id, title=title, status=CheckStatus.PASS,
            severity=Severity.HIGH,
            description="Account password policy meets security requirements.",
            remediation="No action required.",
            iso27001_control=iso_control, nist_control=nist_control,
        )
    except ClientError as e:
        if e.response["Error"]["Code"] == "NoSuchEntity":
            return CheckResult(
                check_id=check_id, title=title, status=CheckStatus.FAIL,
                severity=Severity.HIGH,
                description="No account password policy is configured.",
                remediation="Create a password policy that meets organizational requirements.",
                iso27001_control=iso_control, nist_control=nist_control,
            )
        logger.exception("Error in %s", check_id)
        return _make_error_result(check_id, title, Severity.HIGH, e, iso_control, nist_control)
    except Exception as e:
        logger.exception("Error in %s", check_id)
        return _make_error_result(check_id, title, Severity.HIGH, e, iso_control, nist_control)


def check_iam_root_access_keys(session: boto3.Session) -> CheckResult:
    """Verify the root account has no active access keys."""
    iam = session.client("iam")
    check_id = "IAM-003"
    title = "Root Account Access Keys"
    iso_control = "A.8.2"
    nist_control = "PR.AC-6"

    try:
        summary = iam.get_account_summary()["SummaryMap"]
        root_keys = summary.get("AccountAccessKeysPresent", 0)

        if root_keys > 0:
            return CheckResult(
                check_id=check_id, title=title, status=CheckStatus.FAIL,
                severity=Severity.CRITICAL,
                description="Root account has active access keys. This is a critical security risk.",
                remediation="Delete all root account access keys and use IAM users/roles instead.",
                iso27001_control=iso_control, nist_control=nist_control,
                affected_resources=[AffectedResource(
                    resource_type="AWS::IAM::RootAccount",
                    resource_id="root",
                    detail=f"{root_keys} active access key(s) found",
                )],
                remediation_steps=[
                    RemediationStep(step_number=1, description="Sign in as root and navigate to Security Credentials",
                                    console_url="https://console.aws.amazon.com/iam/home#/security_credentials"),
                    RemediationStep(step_number=2, description="Delete all access keys listed under Access keys"),
                ],
            )

        return CheckResult(
            check_id=check_id, title=title, status=CheckStatus.PASS,
            severity=Severity.CRITICAL,
            description="Root account has no active access keys.",
            remediation="No action required.",
            iso27001_control=iso_control, nist_control=nist_control,
        )
    except Exception as e:
        logger.exception("Error in %s", check_id)
        return _make_error_result(check_id, title, Severity.CRITICAL, e, iso_control, nist_control)


# ---------------------------------------------------------------------------
# CloudTrail Checks
# ---------------------------------------------------------------------------

def check_cloudtrail_enabled(session: boto3.Session) -> CheckResult:
    """Verify CloudTrail is enabled with multi-region logging."""
    ct = session.client("cloudtrail")
    check_id = "CT-001"
    title = "CloudTrail Enabled"
    iso_control = "A.8.15"
    nist_control = "DE.CM-3"

    try:
        trails = ct.describe_trails(includeShadowTrails=False).get("trailList", [])

        if not trails:
            return CheckResult(
                check_id=check_id, title=title, status=CheckStatus.FAIL,
                severity=Severity.HIGH,
                description="No CloudTrail trails are configured.",
                remediation="Create a CloudTrail trail with multi-region logging enabled.",
                iso27001_control=iso_control, nist_control=nist_control,
                remediation_steps=[RemediationStep(
                    step_number=1,
                    description="Create a multi-region trail",
                    cli_command="aws cloudtrail create-trail --name my-trail --s3-bucket-name my-trail-bucket --is-multi-region-trail",
                )],
            )

        multi_region = any(t.get("IsMultiRegionTrail", False) for t in trails)
        non_logging: list[AffectedResource] = []
        for trail in trails:
            status = ct.get_trail_status(Name=trail["TrailARN"])
            if not status.get("IsLogging", False):
                non_logging.append(AffectedResource(
                    resource_type="AWS::CloudTrail::Trail",
                    resource_id=trail["Name"],
                    resource_arn=trail["TrailARN"],
                    detail="Logging is not active",
                ))

        issues: list[str] = []
        if not multi_region:
            issues.append("No trail has multi-region logging enabled")
        if non_logging:
            issues.append(f"{len(non_logging)} trail(s) are not actively logging")

        if issues:
            return CheckResult(
                check_id=check_id, title=title, status=CheckStatus.FAIL,
                severity=Severity.HIGH,
                description="; ".join(issues) + ".",
                remediation="Enable multi-region logging and start all trails.",
                iso27001_control=iso_control, nist_control=nist_control,
                affected_resources=non_logging,
            )

        return CheckResult(
            check_id=check_id, title=title, status=CheckStatus.PASS,
            severity=Severity.HIGH,
            description="CloudTrail is enabled with multi-region logging.",
            remediation="No action required.",
            iso27001_control=iso_control, nist_control=nist_control,
        )
    except Exception as e:
        logger.exception("Error in %s", check_id)
        return _make_error_result(check_id, title, Severity.HIGH, e, iso_control, nist_control)


def check_cloudtrail_encryption(session: boto3.Session) -> CheckResult:
    """Verify CloudTrail logs are encrypted with KMS."""
    ct = session.client("cloudtrail")
    check_id = "CT-002"
    title = "CloudTrail Log Encryption"
    iso_control = "A.8.24"
    nist_control = "PR.DS-1"

    try:
        trails = ct.describe_trails(includeShadowTrails=False).get("trailList", [])
        unencrypted: list[AffectedResource] = []

        for trail in trails:
            if not trail.get("KmsKeyId"):
                unencrypted.append(AffectedResource(
                    resource_type="AWS::CloudTrail::Trail",
                    resource_id=trail["Name"],
                    resource_arn=trail["TrailARN"],
                    detail="No KMS encryption configured",
                ))

        if unencrypted:
            return CheckResult(
                check_id=check_id, title=title, status=CheckStatus.FAIL,
                severity=Severity.HIGH,
                description=f"{len(unencrypted)} CloudTrail trail(s) are not encrypted with KMS.",
                remediation="Enable KMS encryption on all CloudTrail trails.",
                iso27001_control=iso_control, nist_control=nist_control,
                affected_resources=unencrypted,
                remediation_steps=[RemediationStep(
                    step_number=1,
                    description="Enable KMS encryption on trail",
                    cli_command="aws cloudtrail update-trail --name TRAIL_NAME --kms-key-id KMS_KEY_ARN",
                )],
            )

        return CheckResult(
            check_id=check_id, title=title, status=CheckStatus.PASS,
            severity=Severity.HIGH,
            description="All CloudTrail trails are encrypted with KMS.",
            remediation="No action required.",
            iso27001_control=iso_control, nist_control=nist_control,
        )
    except Exception as e:
        logger.exception("Error in %s", check_id)
        return _make_error_result(check_id, title, Severity.HIGH, e, iso_control, nist_control)


# ---------------------------------------------------------------------------
# VPC Checks
# ---------------------------------------------------------------------------

def check_vpc_flow_logs(session: boto3.Session) -> CheckResult:
    """Verify VPC flow logs are enabled for all VPCs."""
    ec2 = session.client("ec2")
    check_id = "VPC-001"
    title = "VPC Flow Logs"
    iso_control = "A.8.16"
    nist_control = "DE.CM-1"

    try:
        vpcs = ec2.describe_vpcs().get("Vpcs", [])
        flow_logs = ec2.describe_flow_logs().get("FlowLogs", [])
        vpc_ids_with_logs = {fl["ResourceId"] for fl in flow_logs if fl.get("ResourceId")}

        missing: list[AffectedResource] = []
        for vpc in vpcs:
            vpc_id = vpc["VpcId"]
            if vpc_id not in vpc_ids_with_logs:
                missing.append(AffectedResource(
                    resource_type="AWS::EC2::VPC",
                    resource_id=vpc_id,
                    detail="No flow logs configured",
                ))

        if missing:
            return CheckResult(
                check_id=check_id, title=title, status=CheckStatus.FAIL,
                severity=Severity.MEDIUM,
                description=f"{len(missing)} VPC(s) do not have flow logs enabled.",
                remediation="Enable VPC flow logs for all VPCs, sending to CloudWatch Logs or S3.",
                iso27001_control=iso_control, nist_control=nist_control,
                affected_resources=missing,
                remediation_steps=[RemediationStep(
                    step_number=1,
                    description="Create VPC flow log",
                    cli_command="aws ec2 create-flow-logs --resource-ids VPC_ID --resource-type VPC --traffic-type ALL --log-destination-type cloud-watch-logs --log-group-name vpc-flow-logs --deliver-logs-permission-arn ROLE_ARN",
                )],
            )

        return CheckResult(
            check_id=check_id, title=title, status=CheckStatus.PASS,
            severity=Severity.MEDIUM,
            description="All VPCs have flow logs enabled.",
            remediation="No action required.",
            iso27001_control=iso_control, nist_control=nist_control,
        )
    except Exception as e:
        logger.exception("Error in %s", check_id)
        return _make_error_result(check_id, title, Severity.MEDIUM, e, iso_control, nist_control)


# ---------------------------------------------------------------------------
# Security Groups
# ---------------------------------------------------------------------------

def check_security_groups(session: boto3.Session) -> CheckResult:
    """Verify no security groups allow unrestricted ingress (0.0.0.0/0) on sensitive ports."""
    ec2 = session.client("ec2")
    check_id = "SG-001"
    title = "Security Group Unrestricted Ingress"
    iso_control = "A.8.20"
    nist_control = "PR.AC-5"
    sensitive_ports = {22, 3389, 3306, 5432, 1433, 6379, 27017, 9200}

    try:
        paginator = ec2.get_paginator("describe_security_groups")
        open_sgs: list[AffectedResource] = []

        for page in paginator.paginate():
            for sg in page["SecurityGroups"]:
                for rule in sg.get("IpPermissions", []):
                    from_port = rule.get("FromPort", 0)
                    to_port = rule.get("ToPort", 65535)
                    for ip_range in rule.get("IpRanges", []):
                        cidr = ip_range.get("CidrIp", "")
                        if cidr == "0.0.0.0/0":
                            port_overlap = any(from_port <= p <= to_port for p in sensitive_ports)
                            all_traffic = from_port == 0 and to_port == 65535
                            if port_overlap or all_traffic or rule.get("IpProtocol") == "-1":
                                open_sgs.append(AffectedResource(
                                    resource_type="AWS::EC2::SecurityGroup",
                                    resource_id=sg["GroupId"],
                                    region=session.region_name,
                                    detail=f"{sg['GroupName']}: 0.0.0.0/0 on ports {from_port}-{to_port}",
                                ))
                                break
                    for ip_range in rule.get("Ipv6Ranges", []):
                        cidr = ip_range.get("CidrIpv6", "")
                        if cidr == "::/0":
                            port_overlap = any(from_port <= p <= to_port for p in sensitive_ports)
                            all_traffic = from_port == 0 and to_port == 65535
                            if port_overlap or all_traffic or rule.get("IpProtocol") == "-1":
                                open_sgs.append(AffectedResource(
                                    resource_type="AWS::EC2::SecurityGroup",
                                    resource_id=sg["GroupId"],
                                    region=session.region_name,
                                    detail=f"{sg['GroupName']}: ::/0 on ports {from_port}-{to_port}",
                                ))
                                break

        if open_sgs:
            return CheckResult(
                check_id=check_id, title=title, status=CheckStatus.FAIL,
                severity=Severity.CRITICAL,
                description=f"{len(open_sgs)} security group(s) allow unrestricted ingress on sensitive ports.",
                remediation="Restrict security group rules to specific CIDR ranges. Remove 0.0.0.0/0 and ::/0 from sensitive ports.",
                iso27001_control=iso_control, nist_control=nist_control,
                affected_resources=open_sgs,
            )

        return CheckResult(
            check_id=check_id, title=title, status=CheckStatus.PASS,
            severity=Severity.CRITICAL,
            description="No security groups allow unrestricted ingress on sensitive ports.",
            remediation="No action required.",
            iso27001_control=iso_control, nist_control=nist_control,
        )
    except Exception as e:
        logger.exception("Error in %s", check_id)
        return _make_error_result(check_id, title, Severity.CRITICAL, e, iso_control, nist_control)


# ---------------------------------------------------------------------------
# RDS Checks
# ---------------------------------------------------------------------------

def check_rds_encryption(session: boto3.Session) -> CheckResult:
    """Verify all RDS instances have encryption at rest enabled."""
    rds = session.client("rds")
    check_id = "RDS-001"
    title = "RDS Encryption at Rest"
    iso_control = "A.8.24"
    nist_control = "PR.DS-1"

    try:
        paginator = rds.get_paginator("describe_db_instances")
        unencrypted: list[AffectedResource] = []

        for page in paginator.paginate():
            for db in page["DBInstances"]:
                if not db.get("StorageEncrypted", False):
                    unencrypted.append(AffectedResource(
                        resource_type="AWS::RDS::DBInstance",
                        resource_id=db["DBInstanceIdentifier"],
                        resource_arn=db["DBInstanceArn"],
                        detail=f"Engine: {db.get('Engine', 'unknown')}, storage not encrypted",
                    ))

        if unencrypted:
            return CheckResult(
                check_id=check_id, title=title, status=CheckStatus.FAIL,
                severity=Severity.HIGH,
                description=f"{len(unencrypted)} RDS instance(s) do not have encryption at rest enabled.",
                remediation="Enable encryption at rest. Note: existing instances must be migrated via snapshot-restore.",
                iso27001_control=iso_control, nist_control=nist_control,
                affected_resources=unencrypted,
                remediation_steps=[
                    RemediationStep(step_number=1, description="Create encrypted snapshot",
                                    cli_command="aws rds create-db-snapshot --db-instance-identifier DB_ID --db-snapshot-identifier DB_ID-snapshot"),
                    RemediationStep(step_number=2, description="Copy snapshot with encryption",
                                    cli_command="aws rds copy-db-snapshot --source-db-snapshot-identifier DB_ID-snapshot --target-db-snapshot-identifier DB_ID-encrypted --kms-key-id KMS_KEY"),
                    RemediationStep(step_number=3, description="Restore from encrypted snapshot",
                                    cli_command="aws rds restore-db-instance-from-db-snapshot --db-instance-identifier DB_ID-new --db-snapshot-identifier DB_ID-encrypted"),
                ],
            )

        return CheckResult(
            check_id=check_id, title=title, status=CheckStatus.PASS,
            severity=Severity.HIGH,
            description="All RDS instances have encryption at rest enabled.",
            remediation="No action required.",
            iso27001_control=iso_control, nist_control=nist_control,
        )
    except Exception as e:
        logger.exception("Error in %s", check_id)
        return _make_error_result(check_id, title, Severity.HIGH, e, iso_control, nist_control)


def check_rds_public_access(session: boto3.Session) -> CheckResult:
    """Verify no RDS instances are publicly accessible."""
    rds = session.client("rds")
    check_id = "RDS-002"
    title = "RDS Public Access"
    iso_control = "A.8.20"
    nist_control = "PR.AC-3"

    try:
        paginator = rds.get_paginator("describe_db_instances")
        public_dbs: list[AffectedResource] = []

        for page in paginator.paginate():
            for db in page["DBInstances"]:
                if db.get("PubliclyAccessible", False):
                    public_dbs.append(AffectedResource(
                        resource_type="AWS::RDS::DBInstance",
                        resource_id=db["DBInstanceIdentifier"],
                        resource_arn=db["DBInstanceArn"],
                        detail=f"Engine: {db.get('Engine', 'unknown')}, publicly accessible",
                    ))

        if public_dbs:
            return CheckResult(
                check_id=check_id, title=title, status=CheckStatus.FAIL,
                severity=Severity.CRITICAL,
                description=f"{len(public_dbs)} RDS instance(s) are publicly accessible.",
                remediation="Modify instances to disable public accessibility.",
                iso27001_control=iso_control, nist_control=nist_control,
                affected_resources=public_dbs,
                remediation_steps=[RemediationStep(
                    step_number=1,
                    description="Disable public access",
                    cli_command="aws rds modify-db-instance --db-instance-identifier DB_ID --no-publicly-accessible --apply-immediately",
                )],
            )

        return CheckResult(
            check_id=check_id, title=title, status=CheckStatus.PASS,
            severity=Severity.CRITICAL,
            description="No RDS instances are publicly accessible.",
            remediation="No action required.",
            iso27001_control=iso_control, nist_control=nist_control,
        )
    except Exception as e:
        logger.exception("Error in %s", check_id)
        return _make_error_result(check_id, title, Severity.CRITICAL, e, iso_control, nist_control)


# ---------------------------------------------------------------------------
# EBS Checks
# ---------------------------------------------------------------------------

def check_ebs_encryption(session: boto3.Session) -> CheckResult:
    """Verify all EBS volumes are encrypted."""
    ec2 = session.client("ec2")
    check_id = "EBS-001"
    title = "EBS Volume Encryption"
    iso_control = "A.8.24"
    nist_control = "PR.DS-1"

    try:
        paginator = ec2.get_paginator("describe_volumes")
        unencrypted: list[AffectedResource] = []

        for page in paginator.paginate():
            for vol in page["Volumes"]:
                if not vol.get("Encrypted", False):
                    attachments = vol.get("Attachments", [])
                    instance_id = attachments[0]["InstanceId"] if attachments else "unattached"
                    unencrypted.append(AffectedResource(
                        resource_type="AWS::EC2::Volume",
                        resource_id=vol["VolumeId"],
                        detail=f"Size: {vol.get('Size', '?')}GB, attached to {instance_id}",
                    ))

        if unencrypted:
            return CheckResult(
                check_id=check_id, title=title, status=CheckStatus.FAIL,
                severity=Severity.HIGH,
                description=f"{len(unencrypted)} EBS volume(s) are not encrypted.",
                remediation="Enable EBS encryption by default and migrate unencrypted volumes via snapshot copy.",
                iso27001_control=iso_control, nist_control=nist_control,
                affected_resources=unencrypted,
                remediation_steps=[
                    RemediationStep(step_number=1, description="Enable EBS encryption by default for the region",
                                    cli_command="aws ec2 enable-ebs-encryption-by-default"),
                    RemediationStep(step_number=2, description="Create snapshot of unencrypted volume",
                                    cli_command="aws ec2 create-snapshot --volume-id VOL_ID --description 'migration to encrypted'"),
                    RemediationStep(step_number=3, description="Copy snapshot with encryption",
                                    cli_command="aws ec2 copy-snapshot --source-snapshot-id SNAP_ID --source-region REGION --encrypted --kms-key-id KMS_KEY"),
                ],
            )

        return CheckResult(
            check_id=check_id, title=title, status=CheckStatus.PASS,
            severity=Severity.HIGH,
            description="All EBS volumes are encrypted.",
            remediation="No action required.",
            iso27001_control=iso_control, nist_control=nist_control,
        )
    except Exception as e:
        logger.exception("Error in %s", check_id)
        return _make_error_result(check_id, title, Severity.HIGH, e, iso_control, nist_control)


# ---------------------------------------------------------------------------
# KMS Checks
# ---------------------------------------------------------------------------

def check_kms_key_rotation(session: boto3.Session) -> CheckResult:
    """Verify automatic key rotation is enabled for customer-managed KMS keys."""
    kms = session.client("kms")
    check_id = "KMS-001"
    title = "KMS Key Rotation"
    iso_control = "A.8.24"
    nist_control = "PR.DS-1"

    try:
        paginator = kms.get_paginator("list_keys")
        no_rotation: list[AffectedResource] = []

        for page in paginator.paginate():
            for key_entry in page["Keys"]:
                key_id = key_entry["KeyId"]
                try:
                    key_meta = kms.describe_key(KeyId=key_id)["KeyMetadata"]
                    if key_meta["KeyManager"] != "CUSTOMER":
                        continue
                    if key_meta.get("KeyState") != "Enabled":
                        continue

                    rotation = kms.get_key_rotation_status(KeyId=key_id)
                    if not rotation.get("KeyRotationEnabled", False):
                        no_rotation.append(AffectedResource(
                            resource_type="AWS::KMS::Key",
                            resource_id=key_id,
                            resource_arn=key_meta["Arn"],
                            detail=f"Key alias: {key_meta.get('Description', 'N/A')}",
                        ))
                except ClientError:
                    continue

        if no_rotation:
            return CheckResult(
                check_id=check_id, title=title, status=CheckStatus.FAIL,
                severity=Severity.MEDIUM,
                description=f"{len(no_rotation)} customer-managed KMS key(s) do not have automatic rotation enabled.",
                remediation="Enable automatic key rotation for all customer-managed KMS keys.",
                iso27001_control=iso_control, nist_control=nist_control,
                affected_resources=no_rotation,
                remediation_steps=[RemediationStep(
                    step_number=1,
                    description="Enable key rotation",
                    cli_command="aws kms enable-key-rotation --key-id KEY_ID",
                )],
            )

        return CheckResult(
            check_id=check_id, title=title, status=CheckStatus.PASS,
            severity=Severity.MEDIUM,
            description="All customer-managed KMS keys have automatic rotation enabled.",
            remediation="No action required.",
            iso27001_control=iso_control, nist_control=nist_control,
        )
    except Exception as e:
        logger.exception("Error in %s", check_id)
        return _make_error_result(check_id, title, Severity.MEDIUM, e, iso_control, nist_control)


# ---------------------------------------------------------------------------
# GuardDuty
# ---------------------------------------------------------------------------

def check_guardduty_enabled(session: boto3.Session) -> CheckResult:
    """Verify Amazon GuardDuty is enabled."""
    gd = session.client("guardduty")
    check_id = "GD-001"
    title = "GuardDuty Enabled"
    iso_control = "A.8.16"
    nist_control = "DE.CM-8"

    try:
        detectors = gd.list_detectors().get("DetectorIds", [])

        if not detectors:
            return CheckResult(
                check_id=check_id, title=title, status=CheckStatus.FAIL,
                severity=Severity.HIGH,
                description="Amazon GuardDuty is not enabled in this region.",
                remediation="Enable GuardDuty for threat detection.",
                iso27001_control=iso_control, nist_control=nist_control,
                remediation_steps=[RemediationStep(
                    step_number=1,
                    description="Enable GuardDuty",
                    cli_command="aws guardduty create-detector --enable",
                )],
            )

        disabled: list[AffectedResource] = []
        for det_id in detectors:
            detector = gd.get_detector(DetectorId=det_id)
            if detector.get("Status") != "ENABLED":
                disabled.append(AffectedResource(
                    resource_type="AWS::GuardDuty::Detector",
                    resource_id=det_id,
                    detail=f"Status: {detector.get('Status', 'UNKNOWN')}",
                ))

        if disabled:
            return CheckResult(
                check_id=check_id, title=title, status=CheckStatus.FAIL,
                severity=Severity.HIGH,
                description=f"{len(disabled)} GuardDuty detector(s) are not in ENABLED status.",
                remediation="Re-enable disabled GuardDuty detectors.",
                iso27001_control=iso_control, nist_control=nist_control,
                affected_resources=disabled,
            )

        return CheckResult(
            check_id=check_id, title=title, status=CheckStatus.PASS,
            severity=Severity.HIGH,
            description="GuardDuty is enabled and active.",
            remediation="No action required.",
            iso27001_control=iso_control, nist_control=nist_control,
        )
    except Exception as e:
        logger.exception("Error in %s", check_id)
        return _make_error_result(check_id, title, Severity.HIGH, e, iso_control, nist_control)


# ---------------------------------------------------------------------------
# AWS Config
# ---------------------------------------------------------------------------

def check_config_enabled(session: boto3.Session) -> CheckResult:
    """Verify AWS Config is enabled and recording."""
    config = session.client("config")
    check_id = "CFG-001"
    title = "AWS Config Enabled"
    iso_control = "A.8.9"
    nist_control = "DE.CM-7"

    try:
        recorders = config.describe_configuration_recorders().get("ConfigurationRecorders", [])

        if not recorders:
            return CheckResult(
                check_id=check_id, title=title, status=CheckStatus.FAIL,
                severity=Severity.MEDIUM,
                description="AWS Config is not configured — no configuration recorders found.",
                remediation="Enable AWS Config with a configuration recorder and delivery channel.",
                iso27001_control=iso_control, nist_control=nist_control,
                remediation_steps=[RemediationStep(
                    step_number=1,
                    description="Create configuration recorder",
                    cli_command='aws configservice put-configuration-recorder --configuration-recorder name=default,roleARN=ROLE_ARN --recording-group allSupported=true,includeGlobalResourceTypes=true',
                )],
            )

        statuses = config.describe_configuration_recorder_status().get(
            "ConfigurationRecordersStatus", []
        )
        not_recording: list[AffectedResource] = []
        for status in statuses:
            if not status.get("recording", False):
                not_recording.append(AffectedResource(
                    resource_type="AWS::Config::ConfigurationRecorder",
                    resource_id=status.get("name", "unknown"),
                    detail=f"Recording: {status.get('recording', False)}, LastStatus: {status.get('lastStatus', 'N/A')}",
                ))

        if not_recording:
            return CheckResult(
                check_id=check_id, title=title, status=CheckStatus.FAIL,
                severity=Severity.MEDIUM,
                description=f"{len(not_recording)} configuration recorder(s) are not actively recording.",
                remediation="Start the configuration recorder.",
                iso27001_control=iso_control, nist_control=nist_control,
                affected_resources=not_recording,
                remediation_steps=[RemediationStep(
                    step_number=1,
                    description="Start recording",
                    cli_command="aws configservice start-configuration-recorder --configuration-recorder-name default",
                )],
            )

        return CheckResult(
            check_id=check_id, title=title, status=CheckStatus.PASS,
            severity=Severity.MEDIUM,
            description="AWS Config is enabled and recording.",
            remediation="No action required.",
            iso27001_control=iso_control, nist_control=nist_control,
        )
    except Exception as e:
        logger.exception("Error in %s", check_id)
        return _make_error_result(check_id, title, Severity.MEDIUM, e, iso_control, nist_control)


# ---------------------------------------------------------------------------
# Registry of all checks
# ---------------------------------------------------------------------------

ALL_CHECKS: list[CheckFunction] = [
    check_s3_encryption,
    check_s3_public_access,
    check_iam_mfa,
    check_iam_password_policy,
    check_iam_root_access_keys,
    check_cloudtrail_enabled,
    check_cloudtrail_encryption,
    check_vpc_flow_logs,
    check_security_groups,
    check_rds_encryption,
    check_rds_public_access,
    check_ebs_encryption,
    check_kms_key_rotation,
    check_guardduty_enabled,
    check_config_enabled,
]

CHECK_NAME_MAP: dict[str, CheckFunction] = {fn.__name__: fn for fn in ALL_CHECKS}
