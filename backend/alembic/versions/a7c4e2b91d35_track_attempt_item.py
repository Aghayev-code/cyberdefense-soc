"""learning: track attempt item (networking v2 lessons, Packet Tracer tasks)

Revision ID: a7c4e2b91d35
Revises: f1a6d3c92e58
Create Date: 2026-12-14 21:00:00

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = 'a7c4e2b91d35'
down_revision: Union[str, Sequence[str], None] = 'f1a6d3c92e58'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table('track_attempts', schema=None) as batch_op:
        batch_op.add_column(sa.Column('item', sa.String(length=48), nullable=False, server_default=''))


def downgrade() -> None:
    with op.batch_alter_table('track_attempts', schema=None) as batch_op:
        batch_op.drop_column('item')
