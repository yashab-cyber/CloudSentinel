"""Integration tests for AWS, Azure, and GCP cloud adapters with mocked provider APIs."""

from __future__ import annotations

from datetime import datetime, timezone
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from app.adapters.cloud.aws import AWSCloudAdapter
from app.adapters.cloud.azure import AzureCloudAdapter
from app.adapters.cloud.base import CloudCredentialValidationError
from app.adapters.cloud.gcp import GCPCloudAdapter


def test_aws_rejects_root_role_credentials():
    adapter = AWSCloudAdapter()
    with pytest.raises(CloudCredentialValidationError):
        adapter.validate_credential_policy(
            {"auth_mode": "iam_role", "role_arn": "arn:aws:iam::123456789012:root"}
        )


@pytest.mark.asyncio
async def test_aws_adapter_validate_discover_events_and_remediation():
    adapter = AWSCloudAdapter()

    mock_sts = MagicMock()
    mock_sts.get_caller_identity.return_value = {
        "Account": "123456789012",
        "Arn": "arn:aws:sts::123456789012:assumed-role/CloudSentinelReadOnly/CloudSentinelScanner",
    }
    mock_iam = MagicMock()
    mock_iam.list_users.return_value = {"Users": []}
    mock_iam.get_account_summary.return_value = {"SummaryMap": {"AccountMFAEnabled": 1}}
    mock_iam.get_paginator.return_value.paginate.return_value = []

    mock_s3 = MagicMock()
    mock_s3.list_buckets.return_value = {"Buckets": [{"Name": "public-logs-bucket"}]}
    mock_s3.get_bucket_location.return_value = {"LocationConstraint": "us-east-1"}
    mock_s3.get_public_access_block.return_value = {
        "PublicAccessBlockConfiguration": {
            "BlockPublicAcls": False,
            "IgnorePublicAcls": False,
            "BlockPublicPolicy": False,
            "RestrictPublicBuckets": False,
        }
    }
    mock_s3.get_bucket_logging.return_value = {}
    mock_s3.get_bucket_versioning.return_value = {"Status": "Suspended"}
    mock_s3.get_bucket_acl.return_value = {"Grants": []}
    mock_s3.get_bucket_policy.return_value = {"Policy": "{}"}

    mock_ec2 = MagicMock()
    mock_ec2.describe_regions.return_value = {"Regions": [{"RegionName": "us-east-1"}]}
    mock_ec2.describe_vpcs.return_value = {"Vpcs": [{"VpcId": "vpc-1", "CidrBlock": "10.0.0.0/16", "IsDefault": False}]}
    mock_ec2.describe_subnets.return_value = {"Subnets": []}
    mock_ec2.describe_security_groups.return_value = {"SecurityGroups": []}
    mock_ec2.describe_network_interfaces.return_value = {"NetworkInterfaces": []}
    mock_ec2.describe_addresses.return_value = {"Addresses": []}
    mock_ec2.describe_volumes.return_value = {"Volumes": []}
    mock_ec2.describe_instances.return_value = {"Reservations": []}

    mock_ct = MagicMock()
    mock_ct.describe_trails.return_value = {"trailList": []}
    mock_ct.get_paginator.return_value.paginate.return_value = [
        {
            "Events": [
                {
                    "EventId": "ct-ev-1",
                    "EventTime": datetime.now(timezone.utc),
                    "EventName": "GetBucketAcl",
                    "Username": "scanner",
                    "CloudTrailEvent": '{"sourceIPAddress":"198.51.100.5","userAgent":"aws-cli"}',
                }
            ]
        }
    ]

    mock_session = MagicMock()
    mock_session.client.side_effect = lambda svc, **kw: {
        "sts": mock_sts,
        "iam": mock_iam,
        "s3": mock_s3,
        "ec2": mock_ec2,
        "cloudtrail": mock_ct,
        "rds": MagicMock(describe_db_instances=lambda: {"DBInstances": []}),
        "kms": MagicMock(list_keys=lambda: {"Keys": []}),
        "eks": MagicMock(list_clusters=lambda: {"clusters": []}),
        "lambda": MagicMock(list_functions=lambda: {"Functions": []}),
        "elbv2": MagicMock(describe_load_balancers=lambda: {"LoadBalancers": []}),
        "apigatewayv2": MagicMock(get_apis=lambda: {"Items": []}),
        "guardduty": MagicMock(list_detectors=lambda: {"DetectorIds": []}),
    }[svc]

    creds = {"auth_mode": "iam_role", "role_arn": "arn:aws:iam::123456789012:role/CloudSentinelReadOnly"}
    with patch.object(adapter, "_build_session", return_value=mock_session):
        val = await adapter.validate_connection("123456789012", creds, regions=["us-east-1"])
        assert val.valid is True
        assert val.status == "connected"

        assets, _ = await adapter.discover_resources("123456789012", creds, regions=["us-east-1"])
        assert any(a.resource_type == "storage_bucket" and a.is_public for a in assets)

        events = await adapter.collect_events("123456789012", creds, regions=["us-east-1"])
        assert len(events) == 1
        assert events[0].event_dedup_key == "ct-ev-1"

        # Remediation confirmation verification
        mock_s3.get_public_access_block.return_value = {
            "PublicAccessBlockConfiguration": {
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True,
            }
        }
        exec_res = await adapter.execute_remediation(
            "123456789012",
            creds,
            "s3_block_public_access",
            "arn:aws:s3:::public-logs-bucket",
            {
                "public_access_block": {
                    "BlockPublicAcls": True,
                    "IgnorePublicAcls": True,
                    "BlockPublicPolicy": True,
                    "RestrictPublicBuckets": True,
                }
            },
        )
        assert exec_res.success is True
        assert exec_res.confirmed_by_provider is True


@pytest.mark.asyncio
async def test_azure_and_gcp_adapters_discovery():
    az = AzureCloudAdapter()
    az_creds = {
        "auth_mode": "service_principal",
        "tenant_id": "t-1",
        "client_id": "c-1",
        "client_secret": "s-1",
    }
    with (
        patch.object(az, "_acquire_token", new=AsyncMock(return_value="az-tok")),
        patch.object(
            az,
            "_arm_get",
            new=AsyncMock(
                return_value={
                    "value": [
                        {
                            "id": "/subscriptions/sub1/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/st1",
                            "name": "st1",
                            "type": "Microsoft.Storage/storageAccounts",
                            "location": "eastus",
                            "properties": {"allowBlobPublicAccess": True, "supportsHttpsTrafficOnly": False},
                        }
                    ]
                }
            ),
        ),
    ):
        assets, _ = await az.discover_resources("sub1", az_creds)
        assert len(assets) == 1
        assert assets[0].provider == "azure"
        assert assets[0].is_public is True

    gcp = GCPCloudAdapter()
    gcp_creds = {"auth_mode": "workload_identity", "project_id": "proj-1"}
    with (
        patch.object(gcp, "_acquire_token", new=AsyncMock(return_value="gcp-tok")),
        patch.object(
            gcp,
            "_gcp_request",
            new=AsyncMock(
                side_effect=[
                    {"items": [{"name": "gcs-pub", "location": "US", "iamConfiguration": {"uniformBucketLevelAccess": {"enabled": False}}}]},
                    {"bindings": [{"role": "roles/storage.objectViewer", "members": ["allUsers"]}]},
                    {"items": []},
                    {"accounts": []},
                    {"items": {}},
                ]
            ),
        ),
    ):
        g_assets, _ = await gcp.discover_resources("proj-1", gcp_creds)
        assert len(g_assets) == 1
        assert g_assets[0].provider == "gcp"
        assert g_assets[0].is_public is True
