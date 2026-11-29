"""Root v1 APIRouter combining all CloudSentinel domain routers."""

from fastapi import APIRouter

from app.api.v1.assets import router as assets_router
from app.api.v1.auth import router as auth_router
from app.api.v1.cloud_accounts import router as cloud_accounts_router
from app.api.v1.dashboard import router as dashboard_router
from app.api.v1.findings_and_rules import findings_router, rules_router
from app.api.v1.investigations_and_intel import intel_router, investigations_router
from app.api.v1.operations import ops_router
from app.api.v1.organizations import router as organizations_router
from app.api.v1.remediation_and_compliance import (
    compliance_router,
    remediation_router,
)
from app.api.v1.threats_and_incidents import incidents_router, threats_router

api_v1_router = APIRouter()
api_v1_router.include_router(auth_router)
api_v1_router.include_router(organizations_router)
api_v1_router.include_router(dashboard_router)
api_v1_router.include_router(cloud_accounts_router)
api_v1_router.include_router(assets_router)
api_v1_router.include_router(findings_router)
api_v1_router.include_router(rules_router)
api_v1_router.include_router(threats_router)
api_v1_router.include_router(incidents_router)
api_v1_router.include_router(investigations_router)
api_v1_router.include_router(intel_router)
api_v1_router.include_router(remediation_router)
api_v1_router.include_router(compliance_router)
api_v1_router.include_router(ops_router)
