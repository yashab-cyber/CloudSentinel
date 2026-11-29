"""Role-based access control (RBAC) permission catalog and database seeding."""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import Permission, Role, RolePermission

ROLE_OWNER = "Organization Owner"
ROLE_SEC_ADMIN = "Security Administrator"
ROLE_SEC_ANALYST = "Security Analyst"
ROLE_AUDITOR = "Auditor"
ROLE_VIEWER = "Viewer"

ALL_PERMISSIONS: list[tuple[str, str, str]] = [
    ("org:manage", "Manage organization members, roles, and settings", "organization"),
    ("org:read", "Read organization profile and members", "organization"),
    ("cloud:write", "Connect, update, validate, rotate, and delete cloud accounts", "cloud"),
    ("cloud:read", "View cloud accounts and connection health", "cloud"),
    ("cloud:scan", "Trigger cloud discovery and security posture scans", "cloud"),
    ("assets:read", "View cloud asset inventory, relationships, and history", "assets"),
    ("rules:write", "Create, edit, and toggle custom detection rules", "rules"),
    ("rules:read", "View detection rules and rule executions", "rules"),
    ("findings:write", "Update finding status, suppressions, and false positives", "findings"),
    ("findings:read", "View security findings and evidence", "findings"),
    ("threats:read", "View cloud events, threat anomalies, and threat intelligence", "threats"),
    ("threats:write", "Manage threat feeds, indicators, and false-positive rules", "threats"),
    ("incidents:write", "Assign incidents, update status, link, and add investigation notes", "incidents"),
    ("incidents:read", "View security incidents and timelines", "incidents"),
    ("investigations:run", "Invoke AI security investigations", "investigations"),
    ("remediations:propose", "Propose remediation plans and dry-runs", "remediation"),
    ("remediations:approve", "Approve or reject remediation requests", "remediation"),
    ("remediations:execute", "Execute approved remediations or rollbacks", "remediation"),
    ("remediations:read", "View remediation plans and approval history", "remediation"),
    ("compliance:assess", "Run compliance posture assessments", "compliance"),
    ("compliance:read", "View compliance frameworks and control results", "compliance"),
    ("notifications:write", "Configure notification channels and routing rules", "notifications"),
    ("notifications:read", "View notification channels and delivery history", "notifications"),
    ("reports:write", "Generate and schedule security reports", "reports"),
    ("reports:read", "View and download generated security reports", "reports"),
    ("audit:read", "Read immutable organization audit logs", "audit"),
    ("integrations:write", "Configure external integrations and schedules", "integrations"),
    ("integrations:read", "View external integrations and schedules", "integrations"),
]

ROLE_PERMISSION_MAP: dict[str, set[str]] = {
    ROLE_OWNER: {code for code, _, _ in ALL_PERMISSIONS},
    ROLE_SEC_ADMIN: {
        "org:read",
        "cloud:write", "cloud:read", "cloud:scan",
        "assets:read",
        "rules:write", "rules:read",
        "findings:write", "findings:read",
        "threats:read", "threats:write",
        "incidents:write", "incidents:read",
        "investigations:run",
        "remediations:propose", "remediations:approve", "remediations:execute", "remediations:read",
        "compliance:assess", "compliance:read",
        "notifications:write", "notifications:read",
        "reports:write", "reports:read",
        "audit:read",
        "integrations:write", "integrations:read",
    },
    ROLE_SEC_ANALYST: {
        "org:read",
        "cloud:read", "cloud:scan",
        "assets:read",
        "rules:read",
        "findings:write", "findings:read",
        "threats:read", "threats:write",
        "incidents:write", "incidents:read",
        "investigations:run",
        "remediations:propose", "remediations:read",
        "compliance:assess", "compliance:read",
        "notifications:read",
        "reports:write", "reports:read",
        "integrations:read",
    },
    ROLE_AUDITOR: {
        "org:read",
        "cloud:read",
        "assets:read",
        "rules:read",
        "findings:read",
        "threats:read",
        "incidents:read",
        "remediations:read",
        "compliance:read",
        "notifications:read",
        "reports:read",
        "audit:read",
        "integrations:read",
    },
    ROLE_VIEWER: {
        "org:read",
        "cloud:read",
        "assets:read",
        "rules:read",
        "findings:read",
        "threats:read",
        "incidents:read",
        "compliance:read",
        "reports:read",
    },
}


def role_has_permission(role_name: str, permission_code: str) -> bool:
    return permission_code in ROLE_PERMISSION_MAP.get(role_name, set())


async def ensure_rbac_seeded(db: AsyncSession) -> dict[str, Role]:
    """Seed normalized roles, permissions, and role_permissions tables idempotently."""
    existing_perms = {
        p.code: p for p in (await db.execute(select(Permission))).scalars().all()
    }
    for code, desc, cat in ALL_PERMISSIONS:
        if code not in existing_perms:
            p = Permission(code=code, description=desc, category=cat)
            db.add(p)
            existing_perms[code] = p
    await db.flush()

    existing_roles = {
        r.name: r for r in (await db.execute(select(Role))).scalars().all()
    }
    existing_rp = {
        (rp.role_id, rp.permission_id)
        for rp in (await db.execute(select(RolePermission))).scalars().all()
    }

    for role_name, perm_codes in ROLE_PERMISSION_MAP.items():
        role = existing_roles.get(role_name)
        if role is None:
            role = Role(
                name=role_name,
                description=f"System role: {role_name}",
                is_system=True,
            )
            db.add(role)
            await db.flush()
            existing_roles[role_name] = role

        for code in perm_codes:
            perm = existing_perms[code]
            key = (role.id, perm.id)
            if key not in existing_rp:
                db.add(RolePermission(role_id=role.id, permission_id=perm.id))
                existing_rp.add(key)

    await db.flush()
    return existing_roles
