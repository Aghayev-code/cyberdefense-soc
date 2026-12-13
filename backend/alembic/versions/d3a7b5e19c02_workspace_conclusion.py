"""workspace: structured conclusion

Revision ID: d3a7b5e19c02
Revises: c91e0d27f4a6
Create Date: 2026-12-13 17:00:00

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = 'd3a7b5e19c02'
down_revision: Union[str, Sequence[str], None] = 'c91e0d27f4a6'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table('investigations', schema=None) as batch_op:
        batch_op.add_column(sa.Column('conclusion', sa.JSON(), server_default='{}', nullable=False))


def downgrade() -> None:
    with op.batch_alter_table('investigations', schema=None) as batch_op:
        batch_op.drop_column('conclusion')
