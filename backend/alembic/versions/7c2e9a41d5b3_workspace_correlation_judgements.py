"""workspace: analyst judgements of correlated events

Revision ID: 7c2e9a41d5b3
Revises: 621a43c1c2e1
Create Date: 2026-12-13 12:30:00

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = '7c2e9a41d5b3'
down_revision: Union[str, Sequence[str], None] = '621a43c1c2e1'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table('investigations', schema=None) as batch_op:
        batch_op.add_column(sa.Column('correlation_judgements', sa.JSON(), server_default='{}', nullable=False))


def downgrade() -> None:
    with op.batch_alter_table('investigations', schema=None) as batch_op:
        batch_op.drop_column('correlation_judgements')
