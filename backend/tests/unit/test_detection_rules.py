"""Unit tests for all built-in rules, declarative AST custom rules, and Rego fallback evaluation."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from app.engines.detection.ast_eval import evaluate_ast
from app.engines.detection.catalog import BUILTIN_RULES_BY_CODE
from app.engines.detection.opa_client import OPAClient


@pytest.mark.parametrize(
    ("rule_code", "vulnerable_doc", "compliant_doc"),
    [
        (
            "CS-AWS-S3-001",
            {"is_public": True, "configuration": {"public_access_block": {"BlockPublicAcls": False}}},
            {
                "is_public": False,
                "configuration": {
                    "acl_public": False,
                    "public_access_block": {
                        "BlockPublicAcls": True,
                        "IgnorePublicAcls": True,
                        "BlockPublicPolicy": True,
                        "RestrictPublicBuckets": True,
                    },
                },
            },
        ),
        (
            "CS-MULTI-STR-002",
            {"configuration": {"encryption_enabled": False}},
            {"configuration": {"encryption_enabled": True}},
        ),
        (
            "CS-MULTI-STR-003",
            {"configuration": {"logging_enabled": False}},
            {"configuration": {"logging_enabled": True}},
        ),
        (
            "CS-AWS-S3-004",
            {"configuration": {"versioning_status": "Suspended"}},
            {"configuration": {"versioning_status": "Enabled"}},
        ),
        (
            "CS-AZURE-STR-001",
            {"configuration": {"allowBlobPublicAccess": True}},
            {"configuration": {"allowBlobPublicAccess": False}},
        ),
        (
            "CS-AZURE-STR-002",
            {"configuration": {"https_only": False}},
            {"configuration": {"https_only": True}},
        ),
        (
            "CS-GCP-GCS-001",
            {"is_public": True, "configuration": {"iam_bindings": [{"members": ["allUsers"]}]}},
            {"is_public": False, "configuration": {"iam_bindings": [{"members": ["serviceAccount:app@proj.iam"]}]}},
        ),
        (
            "CS-GCP-GCS-002",
            {"configuration": {"uniform_bucket_level_access": False}},
            {"configuration": {"uniform_bucket_level_access": True}},
        ),
        (
            "CS-AWS-IAM-001",
            {"configuration": {"has_admin_policy": True}},
            {"configuration": {"has_admin_policy": False}},
        ),
        (
            "CS-AWS-IAM-002",
            {"configuration": {"inline_policies": [{"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}]}},
            {"configuration": {"inline_policies": [{"Statement": [{"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "arn:aws:s3:::b/*"}]}]}},
        ),
        (
            "CS-AWS-IAM-003",
            {"configuration": {"trust_policy": {"Statement": [{"Effect": "Allow", "Principal": "*"}]}}},
            {"configuration": {"trust_policy": {"Statement": [{"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::111122223333:role/ci"}, "Condition": {"StringEquals": {"sts:ExternalId": "abc"}}}]}}},
        ),
        (
            "CS-AWS-IAM-004",
            {
                "configuration": {
                    "access_keys": [
                        {
                            "access_key_id": "AKIAOLD",
                            "status": "Active",
                            "create_date": (datetime.now(timezone.utc) - timedelta(days=120)).isoformat(),
                        }
                    ]
                }
            },
            {
                "configuration": {
                    "access_keys": [
                        {
                            "access_key_id": "AKIANEW",
                            "status": "Active",
                            "last_used_date": (datetime.now(timezone.utc) - timedelta(days=5)).isoformat(),
                        }
                    ]
                }
            },
        ),
        (
            "CS-AWS-IAM-005",
            {"configuration": {"has_console_access": True, "mfa_enabled": False}},
            {"configuration": {"has_console_access": True, "mfa_enabled": True}},
        ),
        (
            "CS-MULTI-NET-001",
            {"configuration": {"ingress_rules": [{"protocol": "tcp", "from_port": 22, "to_port": 22, "cidrs": ["0.0.0.0/0"]}]}},
            {"configuration": {"ingress_rules": [{"protocol": "tcp", "from_port": 22, "to_port": 22, "cidrs": ["10.0.0.0/8"]}]}},
        ),
        (
            "CS-MULTI-NET-002",
            {"configuration": {"ingress_rules": [{"protocol": "tcp", "from_port": 3389, "to_port": 3389, "cidrs": ["::/0"]}]}},
            {"configuration": {"ingress_rules": [{"protocol": "tcp", "from_port": 3389, "to_port": 3389, "cidrs": ["10.1.0.0/16"]}]}},
        ),
        (
            "CS-MULTI-NET-003",
            {"configuration": {"ingress_rules": [{"protocol": "tcp", "from_port": 5432, "to_port": 5432, "cidrs": ["0.0.0.0/0"]}]}},
            {"configuration": {"ingress_rules": [{"protocol": "tcp", "from_port": 5432, "to_port": 5432, "cidrs": ["10.2.0.0/16"]}]}},
        ),
        (
            "CS-MULTI-CMP-001",
            {"configuration": {"encrypted": False}},
            {"configuration": {"encrypted": True}},
        ),
        (
            "CS-AWS-CMP-003",
            {"configuration": {"imdsv2_required": False}},
            {"configuration": {"imdsv2_required": True}},
        ),
        (
            "CS-MULTI-DB-001",
            {"configuration": {"publicly_accessible": True}},
            {"configuration": {"publicly_accessible": False}},
        ),
        (
            "CS-MULTI-DB-002",
            {"configuration": {"storage_encrypted": False}},
            {"configuration": {"storage_encrypted": True}},
        ),
        (
            "CS-MULTI-LOG-001",
            {"configuration": {"logging_enabled": False}},
            {"configuration": {"logging_enabled": True}},
        ),
        (
            "CS-MULTI-LOG-004",
            {"configuration": {"rotation_enabled": False}},
            {"configuration": {"rotation_enabled": True}},
        ),
    ],
)
def test_builtin_rules_positive_and_negative(rule_code: str, vulnerable_doc: dict, compliant_doc: dict):
    spec = BUILTIN_RULES_BY_CODE[rule_code]
    vuln_hit, _ = spec.evaluator(vulnerable_doc)
    comp_hit, _ = spec.evaluator(compliant_doc)
    assert vuln_hit is True, f"{rule_code} should trigger on vulnerable config"
    assert comp_hit is False, f"{rule_code} should pass on compliant config"


def test_safe_custom_ast_rule_evaluator():
    ast = {
        "all": [
            {"field": "provider", "op": "eq", "value": "aws"},
            {"field": "configuration.tags.env", "op": "neq", "value": "prod"},
            {"field": "configuration.cidrs", "op": "cidr_public"},
        ]
    }
    assert evaluate_ast(ast, {"provider": "aws", "configuration": {"tags": {"env": "dev"}, "cidrs": ["0.0.0.0/0"]}}) is True
    assert evaluate_ast(ast, {"provider": "aws", "configuration": {"tags": {"env": "prod"}, "cidrs": ["0.0.0.0/0"]}}) is False


@pytest.mark.asyncio
async def test_opa_rego_embedded_fallback():
    client = OPAClient(opa_url="http://127.0.0.1:59999", timeout=0.1)
    violated, msgs, mode = await client.evaluate_package(
        "cloudsentinel.storage",
        {"resource_type": "storage_bucket", "name": "leaky-bucket", "is_public": True, "configuration": {"encryption_enabled": False}},
    )
    assert violated is True
    assert mode == "embedded_rego_fallback"
    assert len(msgs) >= 2
