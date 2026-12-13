"""workspace: decision simulator answers

Revision ID: c91e0d27f4a6
Revises: b4d81f6e2a90
Create Date: 2026-12-13 16:00:00

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = 'c91e0d27f4a6'
down_revision: Union[str, Sequence[str], None] = 'b4d81f6e2a90'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table('investigations', schema=None) as batch_op:
        batch_op.add_column(sa.Column('decisions', sa.JSON(), server_default='{}', nullable=False))


def downgrade() -> None:
    with op.batch_alter_table('investigations', schema=None) as batch_op:
        batch_op.drop_column('decisions')
