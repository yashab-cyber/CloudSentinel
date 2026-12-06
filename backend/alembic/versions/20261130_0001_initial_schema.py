"""Initial CloudSentinel SQLite schema.

Revision ID: 20261130_0001
Revises:
Create Date: 2026-11-30 00:00:00
"""

from typing import Sequence, Union

from alembic import op

from app.db import models  # noqa: F401
from app.db.base import Base

revision: str = "20261130_0001"
down_revision: Union[str, Sequence[str], None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    Base.metadata.create_all(bind=bind, checkfirst=True)


def downgrade() -> None:
    bind = op.get_bind()
    Base.metadata.drop_all(bind=bind, checkfirst=True)
