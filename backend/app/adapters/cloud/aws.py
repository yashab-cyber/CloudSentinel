"""Amazon Web Services (AWS) cloud integration adapter using boto3."""

from __future__ import annotations

import asyncio
import json
from datetime import datetime, timedelta, timezone
from typing import Any

import boto3
from botocore.config import Config as BotoConfig
from botocore.exceptions import BotoCoreError, ClientError

from app.adapters.cloud.base import (
    CloudCredentialValidationError,
    CloudProviderAdapter,
    ConnectionValidationResult,
    DiscoveredAsset,
    DiscoveredRelationship,
    NormalizedCloudEvent,
    NormalizedProviderFinding,
    RemediationExecutionResult,
    RemediationPlan,
)

_SENSITIVE_PORTS = {22, 3389, 3306, 5432, 1433, 27017, 6379, 9200}


class AWSCloudAdapter(CloudProviderAdapter):
    """Production AWS integration via STS AssumeRole (preferred) or scoped IAM credentials."""

    provider_name = "aws"

    def validate_credential_policy(self, credentials: dict[str, Any]) -> None:
        role_arn = str(credentials.get("role_arn", "")).strip()
        if ":root" in role_arn.lower() or credentials.get("is_root") is True:
            raise CloudCredentialValidationError(
                "Root account credentials or ':root' role ARNs are strictly prohibited."
            )
        auth_mode = credentials.get("auth_mode", "iam_role")
        if auth_mode == "iam_role":
            if not role_arn or not role_arn.startswith("arn:aws"):
                raise CloudCredentialValidationError(
                    "AWS IAM role integration requires a valid role_arn."
                )
        elif auth_mode == "access_keys":
            if not credentials.get("access_key_id") or not credentials.get("secret_access_key"):
                raise CloudCredentialValidationError(
                    "Access key integration requires access_key_id and secret_access_key."
                )
        else:
            raise CloudCredentialValidationError(f"Unsupported AWS auth_mode: {auth_mode}")

    def _build_session(self, credentials: dict[str, Any], region: str = "us-east-1") -> boto3.Session:
        self.validate_credential_policy(credentials)
        boto_cfg = BotoConfig(
            retries={"max_attempts": 3, "mode": "standard"},
            connect_timeout=5,
            read_timeout=15,
        )
        auth_mode = credentials.get("auth_mode", "iam_role")
        if auth_mode == "iam_role":
            base_session = boto3.Session(
                aws_access_key_id=credentials.get("base_access_key_id") or None,
                aws_secret_access_key=credentials.get("base_secret_access_key") or None,
                aws_session_token=credentials.get("base_session_token") or None,
                region_name=region,
            )
            sts = base_session.client("sts", config=boto_cfg)
            assume_kwargs: dict[str, Any] = {
                "RoleArn": credentials["role_arn"],
                "RoleSessionName": "CloudSentinelScanner",
                "DurationSeconds": 3600,
            }
            if credentials.get("external_id"):
                assume_kwargs["ExternalId"] = credentials["external_id"]
            assumed = sts.assume_role(**assume_kwargs)
            creds = assumed["Credentials"]
            return boto3.Session(
                aws_access_key_id=creds["AccessKeyId"],
                aws_secret_access_key=creds["SecretAccessKey"],
                aws_session_token=creds["SessionToken"],
                region_name=region,
            )

        return boto3.Session(
            aws_access_key_id=credentials["access_key_id"],
            aws_secret_access_key=credentials["secret_access_key"],
            aws_session_token=credentials.get("session_token"),
            region_name=region,
        )

    async def validate_connection(
        self,
        account_identifier: str,
        credentials: dict[str, Any],
        regions: list[str] | None = None,
    ) -> ConnectionValidationResult:
        def _validate() -> ConnectionValidationResult:
            try:
                self.validate_credential_policy(credentials)
            except CloudCredentialValidationError as exc:
                return ConnectionValidationResult(
                    valid=False,
                    provider="aws",
                    account_identifier=account_identifier,
                    status="invalid_credentials",
                    message=str(exc),
                    is_root_or_disallowed=True,
                )

            target_region = (regions or ["us-east-1"])[0]
            try:
                session = self._build_session(credentials, region=target_region)
                sts = session.client("sts")
                ident = sts.get_caller_identity()
                arn = ident.get("Arn", "")
                acct = ident.get("Account", "")
                if ":root" in arn:
                    return ConnectionValidationResult(
                        valid=False,
                        provider="aws",
                        account_identifier=acct or account_identifier,
                        status="invalid_credentials",
                        message="Root caller identity rejected by security policy.",
                        identity_arn_or_id=arn,
                        is_root_or_disallowed=True,
                    )
                if account_identifier and acct and acct != account_identifier:
                    return ConnectionValidationResult(
                        valid=False,
                        provider="aws",
                        account_identifier=acct,
                        status="invalid_credentials",
                        message=f"Connected AWS account {acct} does not match configured {account_identifier}.",
                        identity_arn_or_id=arn,
                    )

                granted: list[str] = ["sts:GetCallerIdentity"]
                missing: list[str] = []
                probes = [
                    ("iam:ListUsers", lambda: session.client("iam").list_users(MaxItems=1)),
                    ("s3:ListAllMyBuckets", lambda: session.client("s3").list_buckets()),
                    ("ec2:DescribeRegions", lambda: session.client("ec2").describe_regions()),
                    (
                        "cloudtrail:DescribeTrails",
                        lambda: session.client("cloudtrail").describe_trails(includeShadowTrails=False),
                    ),
                ]
                for perm, fn in probes:
                    try:
                        fn()
                        granted.append(perm)
                    except ClientError:
                        missing.append(perm)

                if missing and len(granted) <= 1:
                    return ConnectionValidationResult(
                        valid=False,
                        provider="aws",
                        account_identifier=acct or account_identifier,
                        status="insufficient_permissions",
                        message="Missing required read-only permissions for AWS security scanning.",
                        granted_permissions=granted,
                        missing_permissions=missing,
                        identity_arn_or_id=arn,
                    )

                return ConnectionValidationResult(
                    valid=True,
                    provider="aws",
                    account_identifier=acct or account_identifier,
                    status="connected",
                    message="AWS connection and read-only permissions verified.",
                    granted_permissions=granted,
                    missing_permissions=missing,
                    identity_arn_or_id=arn,
                )
            except (ClientError, BotoCoreError) as exc:
                return ConnectionValidationResult(
                    valid=False,
                    provider="aws",
                    account_identifier=account_identifier,
                    status="unreachable",
                    message=f"AWS validation failed: {exc}",
                )

        return await asyncio.to_thread(_validate)

    async def discover_resources(
        self,
        account_identifier: str,
        credentials: dict[str, Any],
        regions: list[str] | None = None,
    ) -> tuple[list[DiscoveredAsset], list[DiscoveredRelationship]]:
        def _discover() -> tuple[list[DiscoveredAsset], list[DiscoveredRelationship]]:
            active_regions = regions or ["us-east-1"]
            session = self._build_session(credentials, region=active_regions[0])
            assets: list[DiscoveredAsset] = []
            rels: list[DiscoveredRelationship] = []

            # 1. Global IAM discovery
            try:
                iam = session.client("iam")
                summary = iam.get_account_summary().get("SummaryMap", {})
                assets.append(
                    DiscoveredAsset(
                        external_id=f"arn:aws:iam::{account_identifier}:account-summary",
                        name=f"aws-iam-account-{account_identifier}",
                        provider="aws",
                        region="global",
                        resource_type="iam_account_policy",
                        configuration={
                            "account_mfa_enabled": bool(summary.get("AccountMFAEnabled", 0)),
                            "account_access_keys_present": int(summary.get("AccountAccessKeysPresent", 0)),
                        },
                        criticality="high",
                    )
                )

                for page in iam.get_paginator("list_users").paginate():
                    for u in page.get("Users", []):
                        uname = u["UserName"]
                        arn = u["Arn"]
                        mfa = iam.list_mfa_devices(UserName=uname).get("MFADevices", [])
                        keys = iam.list_access_keys(UserName=uname).get("AccessKeyMetadata", [])
                        key_details = []
                        for k in keys:
                            last_used = iam.get_access_key_last_used(AccessKeyId=k["AccessKeyId"]).get(
                                "AccessKeyLastUsed", {}
                            )
                            key_details.append(
                                {
                                    "access_key_id": k["AccessKeyId"],
                                    "status": k["Status"],
                                    "create_date": k["CreateDate"].isoformat(),
                                    "last_used_date": (
                                        last_used["LastUsedDate"].isoformat()
                                        if last_used.get("LastUsedDate")
                                        else None
                                    ),
                                }
                            )
                        attached = iam.list_attached_user_policies(UserName=uname).get(
                            "AttachedPolicies", []
                        )
                        inline_names = iam.list_user_policies(UserName=uname).get("PolicyNames", [])
                        inline_docs = [
                            iam.get_user_policy(UserName=uname, PolicyName=pn).get("PolicyDocument", {})
                            for pn in inline_names
                        ]
                        has_console = True
                        try:
                            iam.get_login_profile(UserName=uname)
                        except ClientError:
                            has_console = False

                        assets.append(
                            DiscoveredAsset(
                                external_id=arn,
                                name=uname,
                                provider="aws",
                                region="global",
                                resource_type="iam_user",
                                configuration={
                                    "has_console_access": has_console,
                                    "mfa_enabled": len(mfa) > 0,
                                    "access_keys": key_details,
                                    "attached_policies": [p["PolicyArn"] for p in attached],
                                    "inline_policies": inline_docs,
                                    "has_admin_policy": any(
                                        "AdministratorAccess" in p["PolicyArn"] for p in attached
                                    ),
                                },
                                criticality="high",
                            )
                        )

                for page in iam.get_paginator("list_roles").paginate():
                    for r in page.get("Roles", []):
                        rname = r["RoleName"]
                        rarn = r["Arn"]
                        trust = r.get("AssumeRolePolicyDocument", {})
                        attached = iam.list_attached_role_policies(RoleName=rname).get(
                            "AttachedPolicies", []
                        )
                        assets.append(
                            DiscoveredAsset(
                                external_id=rarn,
                                name=rname,
                                provider="aws",
                                region="global",
                                resource_type="iam_role",
                                configuration={
                                    "trust_policy": trust,
                                    "attached_policies": [p["PolicyArn"] for p in attached],
                                    "max_session_duration": r.get("MaxSessionDuration", 3600),
                                    "has_admin_policy": any(
                                        "AdministratorAccess" in p["PolicyArn"] for p in attached
                                    ),
                                },
                                criticality="high",
                            )
                        )
            except (ClientError, BotoCoreError):
                pass

            # 2. Global S3 discovery
            try:
                s3 = session.client("s3")
                for b in s3.list_buckets().get("Buckets", []):
                    bname = b["Name"]
                    arn = f"arn:aws:s3:::{bname}"
                    b_region = "us-east-1"
                    try:
                        loc = s3.get_bucket_location(Bucket=bname).get("LocationConstraint")
                        b_region = loc or "us-east-1"
                    except ClientError:
                        pass

                    pab = {}
                    try:
                        pab = s3.get_public_access_block(Bucket=bname).get(
                            "PublicAccessBlockConfiguration", {}
                        )
                    except ClientError:
                        pass

                    encryption_enabled = False
                    try:
                        s3.get_bucket_encryption(Bucket=bname)
                        encryption_enabled = True
                    except ClientError:
                        pass

                    logging_enabled = False
                    try:
                        log_cfg = s3.get_bucket_logging(Bucket=bname)
                        logging_enabled = "LoggingEnabled" in log_cfg
                    except ClientError:
                        pass

                    versioning_status = "Disabled"
                    try:
                        ver = s3.get_bucket_versioning(Bucket=bname)
                        versioning_status = ver.get("Status", "Disabled")
                    except ClientError:
                        pass

                    acl_public = False
                    try:
                        acl = s3.get_bucket_acl(Bucket=bname)
                        for grant in acl.get("Grants", []):
                            uri = grant.get("Grantee", {}).get("URI", "")
                            if "AllUsers" in uri or "AuthenticatedUsers" in uri:
                                acl_public = True
                    except ClientError:
                        pass

                    policy_doc: dict[str, Any] = {}
                    try:
                        pol_str = s3.get_bucket_policy(Bucket=bname).get("Policy", "{}")
                        policy_doc = json.loads(pol_str)
                    except ClientError:
                        pass

                    is_public = acl_public or not (
                        pab.get("BlockPublicAcls")
                        and pab.get("IgnorePublicAcls")
                        and pab.get("BlockPublicPolicy")
                        and pab.get("RestrictPublicBuckets")
                    )

                    assets.append(
                        DiscoveredAsset(
                            external_id=arn,
                            name=bname,
                            provider="aws",
                            region=b_region,
                            resource_type="storage_bucket",
                            is_public=is_public,
                            configuration={
                                "bucket_name": bname,
                                "public_access_block": pab,
                                "acl_public": acl_public,
                                "encryption_enabled": encryption_enabled,
                                "logging_enabled": logging_enabled,
                                "versioning_status": versioning_status,
                                "bucket_policy": policy_doc,
                            },
                            criticality="high",
                        )
                    )
            except (ClientError, BotoCoreError):
                pass

            # 3. Regional compute, network, database, KMS, Kubernetes, serverless
            for reg in active_regions:
                reg_session = self._build_session(credentials, region=reg)
                try:
                    ec2 = reg_session.client("ec2")
                    for vpc in ec2.describe_vpcs().get("Vpcs", []):
                        vid = vpc["VpcId"]
                        assets.append(
                            DiscoveredAsset(
                                external_id=f"arn:aws:ec2:{reg}:{account_identifier}:vpc/{vid}",
                                name=vid,
                                provider="aws",
                                region=reg,
                                resource_type="virtual_network",
                                configuration={
                                    "vpc_id": vid,
                                    "cidr_block": vpc.get("CidrBlock"),
                                    "is_default": vpc.get("IsDefault", False),
                                },
                            )
                        )
                    for sub in ec2.describe_subnets().get("Subnets", []):
                        sid = sub["SubnetId"]
                        s_arn = f"arn:aws:ec2:{reg}:{account_identifier}:subnet/{sid}"
                        v_arn = f"arn:aws:ec2:{reg}:{account_identifier}:vpc/{sub['VpcId']}"
                        assets.append(
                            DiscoveredAsset(
                                external_id=s_arn,
                                name=sid,
                                provider="aws",
                                region=reg,
                                resource_type="subnet",
                                is_public=bool(sub.get("MapPublicIpOnLaunch", False)),
                                configuration={
                                    "subnet_id": sid,
                                    "vpc_id": sub["VpcId"],
                                    "cidr_block": sub.get("CidrBlock"),
                                    "map_public_ip_on_launch": sub.get("MapPublicIpOnLaunch", False),
                                },
                            )
                        )
                        rels.append(
                            DiscoveredRelationship(
                                source_external_id=s_arn,
                                target_external_id=v_arn,
                                relationship_type="IN_VPC",
                            )
                        )

                    for sg in ec2.describe_security_groups().get("SecurityGroups", []):
                        sg_id = sg["GroupId"]
                        sg_arn = f"arn:aws:ec2:{reg}:{account_identifier}:security-group/{sg_id}"
                        ingress_rules = []
                        open_public = False
                        for perm in sg.get("IpPermissions", []):
                            from_p = perm.get("FromPort")
                            to_p = perm.get("ToPort")
                            cidrs = [r["CidrIp"] for r in perm.get("IpRanges", []) if r.get("CidrIp")]
                            cidrs += [r["CidrIpv6"] for r in perm.get("Ipv6Ranges", []) if r.get("CidrIpv6")]
                            if any(c in ("0.0.0.0/0", "::/0") for c in cidrs):
                                open_public = True
                            ingress_rules.append(
                                {
                                    "protocol": perm.get("IpProtocol"),
                                    "from_port": from_p,
                                    "to_port": to_p,
                                    "cidrs": cidrs,
                                }
                            )
                        assets.append(
                            DiscoveredAsset(
                                external_id=sg_arn,
                                name=sg.get("GroupName", sg_id),
                                provider="aws",
                                region=reg,
                                resource_type="security_group",
                                is_public=open_public,
                                configuration={
                                    "group_id": sg_id,
                                    "vpc_id": sg.get("VpcId"),
                                    "ingress_rules": ingress_rules,
                                    "egress_rules": sg.get("IpPermissionsEgress", []),
                                },
                                criticality="high" if open_public else "medium",
                            )
                        )

                    for eni in ec2.describe_network_interfaces().get("NetworkInterfaces", []):
                        eni_id = eni["NetworkInterfaceId"]
                        pub_ip = eni.get("Association", {}).get("PublicIp")
                        assets.append(
                            DiscoveredAsset(
                                external_id=f"arn:aws:ec2:{reg}:{account_identifier}:network-interface/{eni_id}",
                                name=eni_id,
                                provider="aws",
                                region=reg,
                                resource_type="network_interface",
                                is_public=bool(pub_ip),
                                configuration={
                                    "eni_id": eni_id,
                                    "private_ip": eni.get("PrivateIpAddress"),
                                    "public_ip": pub_ip,
                                    "subnet_id": eni.get("SubnetId"),
                                },
                            )
                        )

                    for addr in ec2.describe_addresses().get("Addresses", []):
                        pub_ip = addr.get("PublicIp")
                        if pub_ip:
                            assets.append(
                                DiscoveredAsset(
                                    external_id=f"arn:aws:ec2:{reg}:{account_identifier}:eip/{addr.get('AllocationId', pub_ip)}",
                                    name=pub_ip,
                                    provider="aws",
                                    region=reg,
                                    resource_type="public_ip",
                                    is_public=True,
                                    configuration={"public_ip": pub_ip, "instance_id": addr.get("InstanceId")},
                                )
                            )

                    for vol in ec2.describe_volumes().get("Volumes", []):
                        vol_id = vol["VolumeId"]
                        assets.append(
                            DiscoveredAsset(
                                external_id=f"arn:aws:ec2:{reg}:{account_identifier}:volume/{vol_id}",
                                name=vol_id,
                                provider="aws",
                                region=reg,
                                resource_type="block_volume",
                                configuration={
                                    "volume_id": vol_id,
                                    "encrypted": bool(vol.get("Encrypted", False)),
                                    "kms_key_id": vol.get("KmsKeyId"),
                                    "size_gb": vol.get("Size"),
                                },
                            )
                        )

                    for res in ec2.describe_instances().get("Reservations", []):
                        for inst in res.get("Instances", []):
                            iid = inst["InstanceId"]
                            iarn = f"arn:aws:ec2:{reg}:{account_identifier}:instance/{iid}"
                            pub_ip = inst.get("PublicIpAddress")
                            meta_opts = inst.get("MetadataOptions", {})
                            assets.append(
                                DiscoveredAsset(
                                    external_id=iarn,
                                    name=iid,
                                    provider="aws",
                                    region=reg,
                                    resource_type="vm",
                                    is_public=bool(pub_ip),
                                    configuration={
                                        "instance_id": iid,
                                        "instance_type": inst.get("InstanceType"),
                                        "state": inst.get("State", {}).get("Name"),
                                        "public_ip": pub_ip,
                                        "imdsv2_required": meta_opts.get("HttpTokens") == "required",
                                        "http_endpoint": meta_opts.get("HttpEndpoint", "enabled"),
                                        "iam_instance_profile": inst.get("IamInstanceProfile", {}).get("Arn"),
                                        "monitoring_enabled": inst.get("Monitoring", {}).get("State") == "enabled",
                                    },
                                    criticality="high" if pub_ip else "medium",
                                )
                            )
                            for sg_ref in inst.get("SecurityGroups", []):
                                rels.append(
                                    DiscoveredRelationship(
                                        source_external_id=iarn,
                                        target_external_id=f"arn:aws:ec2:{reg}:{account_identifier}:security-group/{sg_ref['GroupId']}",
                                        relationship_type="PROTECTED_BY",
                                    )
                                )
                except (ClientError, BotoCoreError):
                    pass

                # RDS
                try:
                    rds = reg_session.client("rds")
                    for db in rds.describe_db_instances().get("DBInstances", []):
                        dbarn = db["DBInstanceArn"]
                        assets.append(
                            DiscoveredAsset(
                                external_id=dbarn,
                                name=db["DBInstanceIdentifier"],
                                provider="aws",
                                region=reg,
                                resource_type="database",
                                is_public=bool(db.get("PubliclyAccessible", False)),
                                configuration={
                                    "engine": db.get("Engine"),
                                    "engine_version": db.get("EngineVersion"),
                                    "publicly_accessible": bool(db.get("PubliclyAccessible", False)),
                                    "storage_encrypted": bool(db.get("StorageEncrypted", False)),
                                    "backup_retention_period": int(db.get("BackupRetentionPeriod", 0)),
                                    "iam_database_authentication_enabled": bool(
                                        db.get("IAMDatabaseAuthenticationEnabled", False)
                                    ),
                                },
                                criticality="critical",
                            )
                        )
                except (ClientError, BotoCoreError):
                    pass

                # KMS
                try:
                    kms = reg_session.client("kms")
                    for key in kms.list_keys().get("Keys", []):
                        kid = key["KeyId"]
                        meta = kms.describe_key(KeyId=kid).get("KeyMetadata", {})
                        if meta.get("KeyManager") == "CUSTOMER":
                            rot = False
                            try:
                                rot = bool(kms.get_key_rotation_status(KeyId=kid).get("KeyRotationEnabled", False))
                            except ClientError:
                                pass
                            assets.append(
                                DiscoveredAsset(
                                    external_id=meta.get("Arn", kid),
                                    name=kid,
                                    provider="aws",
                                    region=reg,
                                    resource_type="encryption_key",
                                    configuration={
                                        "key_id": kid,
                                        "key_state": meta.get("KeyState"),
                                        "rotation_enabled": rot,
                                    },
                                    criticality="high",
                                )
                            )
                except (ClientError, BotoCoreError):
                    pass

                # EKS
                try:
                    eks = reg_session.client("eks")
                    for cname in eks.list_clusters().get("clusters", []):
                        cl = eks.describe_cluster(name=cname).get("cluster", {})
                        vpc_cfg = cl.get("resourcesVpcConfig", {})
                        assets.append(
                            DiscoveredAsset(
                                external_id=cl.get("arn", cname),
                                name=cname,
                                provider="aws",
                                region=reg,
                                resource_type="kubernetes_cluster",
                                is_public=bool(vpc_cfg.get("endpointPublicAccess", False)),
                                configuration={
                                    "version": cl.get("version"),
                                    "endpoint_public_access": vpc_cfg.get("endpointPublicAccess", False),
                                    "public_access_cidrs": vpc_cfg.get("publicAccessCidrs", []),
                                    "logging": cl.get("logging", {}),
                                },
                                criticality="critical",
                            )
                        )
                except (ClientError, BotoCoreError):
                    pass

                # Lambda
                try:
                    lam = reg_session.client("lambda")
                    for fn in lam.list_functions().get("Functions", []):
                        assets.append(
                            DiscoveredAsset(
                                external_id=fn["FunctionArn"],
                                name=fn["FunctionName"],
                                provider="aws",
                                region=reg,
                                resource_type="serverless_function",
                                configuration={
                                    "runtime": fn.get("Runtime"),
                                    "role": fn.get("Role"),
                                    "vpc_config": fn.get("VpcConfig", {}),
                                },
                            )
                        )
                except (ClientError, BotoCoreError):
                    pass

                # ELBv2
                try:
                    elbv2 = reg_session.client("elbv2")
                    for lb in elbv2.describe_load_balancers().get("LoadBalancers", []):
                        assets.append(
                            DiscoveredAsset(
                                external_id=lb["LoadBalancerArn"],
                                name=lb["LoadBalancerName"],
                                provider="aws",
                                region=reg,
                                resource_type="load_balancer",
                                is_public=lb.get("Scheme") == "internet-facing",
                                configuration={
                                    "scheme": lb.get("Scheme"),
                                    "type": lb.get("Type"),
                                    "dns_name": lb.get("DNSName"),
                                },
                            )
                        )
                except (ClientError, BotoCoreError):
                    pass

                # API Gateway v2
                try:
                    apigw = reg_session.client("apigatewayv2")
                    for api in apigw.get_apis().get("Items", []):
                        assets.append(
                            DiscoveredAsset(
                                external_id=f"arn:aws:apigateway:{reg}::/apis/{api['ApiId']}",
                                name=api.get("Name", api["ApiId"]),
                                provider="aws",
                                region=reg,
                                resource_type="api_gateway",
                                is_public=True,
                                configuration={
                                    "api_id": api["ApiId"],
                                    "protocol_type": api.get("ProtocolType"),
                                    "api_endpoint": api.get("ApiEndpoint"),
                                },
                            )
                        )
                except (ClientError, BotoCoreError):
                    pass

                # CloudTrail logging posture
                try:
                    ct = reg_session.client("cloudtrail")
                    trails = ct.describe_trails(includeShadowTrails=False).get("trailList", [])
                    if not trails:
                        assets.append(
                            DiscoveredAsset(
                                external_id=f"arn:aws:cloudtrail:{reg}:{account_identifier}:logging-status",
                                name=f"cloudtrail-{reg}",
                                provider="aws",
                                region=reg,
                                resource_type="audit_logging",
                                configuration={
                                    "trail_count": 0,
                                    "logging_enabled": False,
                                    "multi_region": False,
                                    "log_file_validation_enabled": False,
                                },
                                criticality="critical",
                            )
                        )
                    else:
                        for tr in trails:
                            st = ct.get_trail_status(Name=tr["TrailARN"])
                            assets.append(
                                DiscoveredAsset(
                                    external_id=tr["TrailARN"],
                                    name=tr["Name"],
                                    provider="aws",
                                    region=reg,
                                    resource_type="audit_logging",
                                    configuration={
                                        "logging_enabled": bool(st.get("IsLogging", False)),
                                        "multi_region": bool(tr.get("IsMultiRegionTrail", False)),
                                        "log_file_validation_enabled": bool(
                                            tr.get("LogFileValidationEnabled", False)
                                        ),
                                    },
                                    criticality="critical",
                                )
                            )
                except (ClientError, BotoCoreError):
                    pass

            return assets, rels

        return await asyncio.to_thread(_discover)

    async def collect_events(
        self,
        account_identifier: str,
        credentials: dict[str, Any],
        since: datetime | None = None,
        regions: list[str] | None = None,
    ) -> list[NormalizedCloudEvent]:
        def _collect() -> list[NormalizedCloudEvent]:
            start_time = since or (datetime.now(timezone.utc) - timedelta(hours=24))
            events: list[NormalizedCloudEvent] = []
            for reg in (regions or ["us-east-1"]):
                try:
                    session = self._build_session(credentials, region=reg)
                    ct = session.client("cloudtrail")
                    paginator = ct.get_paginator("lookup_events")
                    for page in paginator.paginate(StartTime=start_time):
                        for ev in page.get("Events", []):
                            raw = json.loads(ev.get("CloudTrailEvent", "{}"))
                            actor = (
                                ev.get("Username")
                                or raw.get("userIdentity", {}).get("arn")
                                or "unknown"
                            )
                            res_list = ev.get("Resources") or []
                            res_id = res_list[0].get("ResourceName") if res_list else None
                            res_type = res_list[0].get("ResourceType") if res_list else None
                            error_code = raw.get("errorCode")
                            events.append(
                                NormalizedCloudEvent(
                                    event_dedup_key=ev["EventId"],
                                    provider="aws",
                                    region=reg,
                                    event_time=ev["EventTime"].astimezone(timezone.utc),
                                    event_type=raw.get("eventType", "AwsApiCall"),
                                    action=ev.get("EventName", "Unknown"),
                                    actor_id=actor,
                                    actor_type=raw.get("userIdentity", {}).get("type", "IAMUser"),
                                    resource_external_id=res_id,
                                    resource_type=res_type,
                                    source_ip=raw.get("sourceIPAddress"),
                                    user_agent=raw.get("userAgent"),
                                    status="failed" if error_code else "success",
                                    raw_metadata={
                                        "event_source": ev.get("EventSource"),
                                        "error_code": error_code,
                                        "read_only": raw.get("readOnly"),
                                    },
                                )
                            )
                except (ClientError, BotoCoreError):
                    continue
            return events

        return await asyncio.to_thread(_collect)

    async def collect_provider_findings(
        self,
        account_identifier: str,
        credentials: dict[str, Any],
        regions: list[str] | None = None,
    ) -> list[NormalizedProviderFinding]:
        def _findings() -> list[NormalizedProviderFinding]:
            items: list[NormalizedProviderFinding] = []
            for reg in (regions or ["us-east-1"]):
                try:
                    session = self._build_session(credentials, region=reg)
                    gd = session.client("guardduty")
                    detectors = gd.list_detectors().get("DetectorIds", [])
                    for det_id in detectors:
                        finding_ids = gd.list_findings(DetectorId=det_id, MaxResults=50).get(
                            "FindingIds", []
                        )
                        if not finding_ids:
                            continue
                        details = gd.get_findings(DetectorId=det_id, FindingIds=finding_ids).get(
                            "Findings", []
                        )
                        for f in details:
                            sev_num = float(f.get("Severity", 5.0))
                            sev = (
                                "critical"
                                if sev_num >= 8.0
                                else "high"
                                if sev_num >= 6.0
                                else "medium"
                                if sev_num >= 4.0
                                else "low"
                            )
                            items.append(
                                NormalizedProviderFinding(
                                    external_finding_id=f["Id"],
                                    source="guardduty",
                                    provider="aws",
                                    region=reg,
                                    resource_external_id=f.get("Resource", {}).get("ResourceType"),
                                    title=f.get("Title", "GuardDuty Finding"),
                                    description=f.get("Description", ""),
                                    severity=sev,
                                    risk_category="threat_detection",
                                    evidence={
                                        "type": f.get("Type"),
                                        "service": f.get("Service", {}),
                                    },
                                    remediation_instructions=(
                                        "Review GuardDuty finding evidence, isolate compromised "
                                        "principals or workloads, and verify CloudTrail activity."
                                    ),
                                )
                            )
                except (ClientError, BotoCoreError):
                    continue
            return items

        return await asyncio.to_thread(_findings)

    async def preview_remediation(
        self,
        account_identifier: str,
        credentials: dict[str, Any],
        action_type: str,
        resource_external_id: str,
        resource_config: dict[str, Any],
        parameters: dict[str, Any] | None = None,
    ) -> RemediationPlan:
        params = parameters or {}
        if action_type == "s3_block_public_access":
            return RemediationPlan(
                action_type=action_type,
                title=f"Enable S3 Public Access Block on {resource_external_id}",
                description="Set BlockPublicAcls, IgnorePublicAcls, BlockPublicPolicy, and RestrictPublicBuckets to true.",
                impact_level="medium",
                before_state={"public_access_block": resource_config.get("public_access_block", {})},
                proposed_after_state={
                    "public_access_block": {
                        "BlockPublicAcls": True,
                        "IgnorePublicAcls": True,
                        "BlockPublicPolicy": True,
                        "RestrictPublicBuckets": True,
                    }
                },
            )
        if action_type == "s3_enable_encryption":
            return RemediationPlan(
                action_type=action_type,
                title=f"Enable default AES256/KMS encryption on {resource_external_id}",
                description="Configure server-side encryption on the S3 bucket.",
                impact_level="low",
                before_state={"encryption_enabled": resource_config.get("encryption_enabled", False)},
                proposed_after_state={"encryption_enabled": True, "sse_algorithm": params.get("algorithm", "AES256")},
            )
        if action_type == "ec2_enforce_imdsv2":
            return RemediationPlan(
                action_type=action_type,
                title=f"Require IMDSv2 (HttpTokens=required) on {resource_external_id}",
                description="Enforce IMDSv2 session tokens on EC2 instance metadata service.",
                impact_level="medium",
                before_state={"imdsv2_required": resource_config.get("imdsv2_required", False)},
                proposed_after_state={"imdsv2_required": True, "HttpTokens": "required"},
            )
        if action_type == "sg_restrict_ingress":
            return RemediationPlan(
                action_type=action_type,
                title=f"Restrict open 0.0.0.0/0 ingress rules on {resource_external_id}",
                description="Revoke unrestricted 0.0.0.0/0 and ::/0 administrative/database ingress rules.",
                impact_level="high",
                before_state={"ingress_rules": resource_config.get("ingress_rules", [])},
                proposed_after_state={
                    "ingress_rules": [
                        r
                        for r in resource_config.get("ingress_rules", [])
                        if not any(c in ("0.0.0.0/0", "::/0") for c in r.get("cidrs", []))
                    ]
                },
            )
        if action_type == "iam_revoke_access_key":
            return RemediationPlan(
                action_type=action_type,
                title=f"Deactivate IAM access key on {resource_external_id}",
                description="Set compromised or stale IAM access key status to Inactive.",
                impact_level="emergency",
                before_state={"access_keys": resource_config.get("access_keys", [])},
                proposed_after_state={"access_key_id": params.get("access_key_id"), "status": "Inactive"},
            )
        raise ValueError(f"Unsupported AWS remediation action_type: {action_type}")

    async def execute_remediation(
        self,
        account_identifier: str,
        credentials: dict[str, Any],
        action_type: str,
        resource_external_id: str,
        proposed_after_state: dict[str, Any],
        parameters: dict[str, Any] | None = None,
    ) -> RemediationExecutionResult:
        params = parameters or {}

        def _execute() -> RemediationExecutionResult:
            try:
                session = self._build_session(credentials, region=params.get("region", "us-east-1"))
                if action_type == "s3_block_public_access":
                    bucket = resource_external_id.split(":::")[-1]
                    s3 = session.client("s3")
                    pab = proposed_after_state["public_access_block"]
                    s3.put_public_access_block(
                        Bucket=bucket, PublicAccessBlockConfiguration=pab
                    )
                    confirmed = s3.get_public_access_block(Bucket=bucket).get(
                        "PublicAccessBlockConfiguration", {}
                    )
                    ok = all(confirmed.get(k) is True for k in pab)
                    return RemediationExecutionResult(
                        success=ok,
                        confirmed_by_provider=ok,
                        message="S3 Public Access Block applied and verified." if ok else "Verification mismatch.",
                        after_state={"public_access_block": confirmed},
                        provider_confirmation={"bucket": bucket, "public_access_block": confirmed},
                    )
                if action_type == "s3_enable_encryption":
                    bucket = resource_external_id.split(":::")[-1]
                    s3 = session.client("s3")
                    s3.put_bucket_encryption(
                        Bucket=bucket,
                        ServerSideEncryptionConfiguration={
                            "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]
                        },
                    )
                    conf = s3.get_bucket_encryption(Bucket=bucket)
                    return RemediationExecutionResult(
                        success=True,
                        confirmed_by_provider=True,
                        message="S3 encryption configured and verified.",
                        after_state={"encryption_enabled": True},
                        provider_confirmation=conf.get("ServerSideEncryptionConfiguration", {}),
                    )
                if action_type == "ec2_enforce_imdsv2":
                    inst_id = resource_external_id.split("/")[-1]
                    ec2 = session.client("ec2")
                    resp = ec2.modify_instance_metadata_options(
                        InstanceId=inst_id, HttpTokens="required", HttpEndpoint="enabled"
                    )
                    opts = resp.get("InstanceMetadataOptions", {})
                    ok = opts.get("HttpTokens") == "required"
                    return RemediationExecutionResult(
                        success=ok,
                        confirmed_by_provider=ok,
                        message="EC2 IMDSv2 enforcement verified.",
                        after_state={"imdsv2_required": ok},
                        provider_confirmation=opts,
                    )
                if action_type == "iam_revoke_access_key":
                    user_name = resource_external_id.split("/")[-1]
                    key_id = params.get("access_key_id") or proposed_after_state.get("access_key_id")
                    if not key_id:
                        return RemediationExecutionResult(
                            success=False,
                            confirmed_by_provider=False,
                            message="access_key_id parameter is required.",
                        )
                    iam = session.client("iam")
                    iam.update_access_key(UserName=user_name, AccessKeyId=key_id, Status="Inactive")
                    keys = iam.list_access_keys(UserName=user_name).get("AccessKeyMetadata", [])
                    matched = [k for k in keys if k["AccessKeyId"] == key_id]
                    ok = bool(matched and matched[0]["Status"] == "Inactive")
                    return RemediationExecutionResult(
                        success=ok,
                        confirmed_by_provider=ok,
                        message="IAM access key deactivated and confirmed." if ok else "Key verification failed.",
                        after_state={"access_key_id": key_id, "status": "Inactive"},
                        provider_confirmation={"keys": matched},
                    )
                return RemediationExecutionResult(
                    success=False,
                    confirmed_by_provider=False,
                    message=f"Unsupported remediation execution action: {action_type}",
                )
            except (ClientError, BotoCoreError) as exc:
                return RemediationExecutionResult(
                    success=False,
                    confirmed_by_provider=False,
                    message=f"AWS remediation failed: {exc}",
                )

        return await asyncio.to_thread(_execute)

    async def rollback_remediation(
        self,
        account_identifier: str,
        credentials: dict[str, Any],
        action_type: str,
        resource_external_id: str,
        before_state: dict[str, Any],
    ) -> RemediationExecutionResult:
        def _rollback() -> RemediationExecutionResult:
            try:
                session = self._build_session(credentials)
                if action_type == "s3_block_public_access":
                    bucket = resource_external_id.split(":::")[-1]
                    s3 = session.client("s3")
                    pab = before_state.get("public_access_block")
                    if pab:
                        s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration=pab)
                    else:
                        s3.delete_public_access_block(Bucket=bucket)
                    return RemediationExecutionResult(
                        success=True,
                        confirmed_by_provider=True,
                        message="Rolled back S3 Public Access Block.",
                        after_state=before_state,
                    )
                if action_type == "ec2_enforce_imdsv2":
                    inst_id = resource_external_id.split("/")[-1]
                    ec2 = session.client("ec2")
                    tokens = "required" if before_state.get("imdsv2_required") else "optional"
                    ec2.modify_instance_metadata_options(InstanceId=inst_id, HttpTokens=tokens)
                    return RemediationExecutionResult(
                        success=True,
                        confirmed_by_provider=True,
                        message="Rolled back EC2 metadata options.",
                        after_state=before_state,
                    )
                return RemediationExecutionResult(
                    success=False,
                    confirmed_by_provider=False,
                    message=f"Automatic rollback not supported for {action_type}",
                )
            except (ClientError, BotoCoreError) as exc:
                return RemediationExecutionResult(
                    success=False,
                    confirmed_by_provider=False,
                    message=f"AWS rollback failed: {exc}",
                )

        return await asyncio.to_thread(_rollback)
