"""workspace: evidence relevance, notes, findings links

Revision ID: b4d81f6e2a90
Revises: 7c2e9a41d5b3
Create Date: 2026-12-13 15:00:00

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = 'b4d81f6e2a90'
down_revision: Union[str, Sequence[str], None] = '7c2e9a41d5b3'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table('evidence_items', schema=None) as batch_op:
        batch_op.add_column(sa.Column('relevance', sa.String(length=16), nullable=True))
        batch_op.add_column(sa.Column('important', sa.Boolean(), server_default=sa.false(), nullable=False))
        batch_op.add_column(sa.Column('analyst_notes', sa.Text(), server_default='', nullable=False))
        batch_op.add_column(sa.Column('finding_ids', sa.JSON(), server_default='[]', nullable=False))
    with op.batch_alter_table('investigations', schema=None) as batch_op:
        batch_op.add_column(sa.Column('findings', sa.JSON(), server_default='[]', nullable=False))


def downgrade() -> None:
    with op.batch_alter_table('investigations', schema=None) as batch_op:
        batch_op.drop_column('findings')
    with op.batch_alter_table('evidence_items', schema=None) as batch_op:
        batch_op.drop_column('finding_ids')
        batch_op.drop_column('analyst_notes')
        batch_op.drop_column('important')
        batch_op.drop_column('relevance')
