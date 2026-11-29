"""Initial CloudSentinel schema with PostgreSQL GIN full-text search indexes and triggers.

Revision ID: 20261130_0001
Revises:
Create Date: 2026-11-30 00:00:00
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

from app.db import models  # noqa: F401
from app.db.base import Base

revision: str = "20261130_0001"
down_revision: Union[str, Sequence[str], None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    Base.metadata.create_all(bind=bind, checkfirst=True)

    if bind.dialect.name == "postgresql":
        # Full-text search GIN indexes for investigation queries
        op.execute(
            "CREATE INDEX IF NOT EXISTS ix_cloud_resources_fts "
            "ON cloud_resources USING GIN (search_vector)"
        )
        op.execute(
            "CREATE INDEX IF NOT EXISTS ix_findings_fts "
            "ON findings USING GIN (search_vector)"
        )
        op.execute(
            "CREATE INDEX IF NOT EXISTS ix_cloud_events_fts "
            "ON cloud_events USING GIN (search_vector)"
        )
        op.execute(
            "CREATE INDEX IF NOT EXISTS ix_incidents_fts "
            "ON incidents USING GIN (search_vector)"
        )

        # Trigger functions to automatically maintain tsvector search columns
        op.execute(
            """
            CREATE OR REPLACE FUNCTION cloudsentinel_update_resource_tsv() RETURNS trigger AS $$
            BEGIN
                NEW.search_vector := to_tsvector('english',
                    coalesce(NEW.external_id, '') || ' ' ||
                    coalesce(NEW.name, '') || ' ' ||
                    coalesce(NEW.provider, '') || ' ' ||
                    coalesce(NEW.region, '') || ' ' ||
                    coalesce(NEW.resource_type, '')
                );
                RETURN NEW;
            END
            $$ LANGUAGE plpgsql;
            DROP TRIGGER IF EXISTS trg_cloud_resources_tsv ON cloud_resources;
            CREATE TRIGGER trg_cloud_resources_tsv
            BEFORE INSERT OR UPDATE ON cloud_resources
            FOR EACH ROW EXECUTE FUNCTION cloudsentinel_update_resource_tsv();
            """
        )
        op.execute(
            """
            CREATE OR REPLACE FUNCTION cloudsentinel_update_finding_tsv() RETURNS trigger AS $$
            BEGIN
                NEW.search_vector := to_tsvector('english',
                    coalesce(NEW.rule_code, '') || ' ' ||
                    coalesce(NEW.title, '') || ' ' ||
                    coalesce(NEW.description, '') || ' ' ||
                    coalesce(NEW.provider, '') || ' ' ||
                    coalesce(NEW.region, '') || ' ' ||
                    coalesce(NEW.severity, '')
                );
                RETURN NEW;
            END
            $$ LANGUAGE plpgsql;
            DROP TRIGGER IF EXISTS trg_findings_tsv ON findings;
            CREATE TRIGGER trg_findings_tsv
            BEFORE INSERT OR UPDATE ON findings
            FOR EACH ROW EXECUTE FUNCTION cloudsentinel_update_finding_tsv();
            """
        )
        op.execute(
            """
            CREATE OR REPLACE FUNCTION cloudsentinel_update_event_tsv() RETURNS trigger AS $$
            BEGIN
                NEW.search_vector := to_tsvector('english',
                    coalesce(NEW.event_type, '') || ' ' ||
                    coalesce(NEW.action, '') || ' ' ||
                    coalesce(NEW.actor_id, '') || ' ' ||
                    coalesce(NEW.resource_external_id, '') || ' ' ||
                    coalesce(NEW.source_ip, '') || ' ' ||
                    coalesce(NEW.region, '') || ' ' ||
                    coalesce(NEW.provider, '')
                );
                RETURN NEW;
            END
            $$ LANGUAGE plpgsql;
            DROP TRIGGER IF EXISTS trg_cloud_events_tsv ON cloud_events;
            CREATE TRIGGER trg_cloud_events_tsv
            BEFORE INSERT OR UPDATE ON cloud_events
            FOR EACH ROW EXECUTE FUNCTION cloudsentinel_update_event_tsv();
            """
        )
        op.execute(
            """
            CREATE OR REPLACE FUNCTION cloudsentinel_update_incident_tsv() RETURNS trigger AS $$
            BEGIN
                NEW.search_vector := to_tsvector('english',
                    coalesce(NEW.title, '') || ' ' ||
                    coalesce(NEW.description, '') || ' ' ||
                    coalesce(NEW.severity, '') || ' ' ||
                    coalesce(NEW.status, '')
                );
                RETURN NEW;
            END
            $$ LANGUAGE plpgsql;
            DROP TRIGGER IF EXISTS trg_incidents_tsv ON incidents;
            CREATE TRIGGER trg_incidents_tsv
            BEFORE INSERT OR UPDATE ON incidents
            FOR EACH ROW EXECUTE FUNCTION cloudsentinel_update_incident_tsv();
            """
        )


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        for trg, tbl, fn in (
            ("trg_incidents_tsv", "incidents", "cloudsentinel_update_incident_tsv"),
            ("trg_cloud_events_tsv", "cloud_events", "cloudsentinel_update_event_tsv"),
            ("trg_findings_tsv", "findings", "cloudsentinel_update_finding_tsv"),
            ("trg_cloud_resources_tsv", "cloud_resources", "cloudsentinel_update_resource_tsv"),
        ):
            op.execute(f"DROP TRIGGER IF EXISTS {trg} ON {tbl}")
            op.execute(f"DROP FUNCTION IF EXISTS {fn}()")
    Base.metadata.drop_all(bind=bind, checkfirst=True)
