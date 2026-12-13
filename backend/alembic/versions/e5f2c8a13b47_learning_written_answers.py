"""learning: saved written answers

Revision ID: e5f2c8a13b47
Revises: d3a7b5e19c02
Create Date: 2026-12-13 19:00:00

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
import app.db.types


revision: str = 'e5f2c8a13b47'
down_revision: Union[str, Sequence[str], None] = 'd3a7b5e19c02'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        'written_answers',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('user_id', sa.Integer(), nullable=False),
        sa.Column('topic_key', sa.String(length=32), nullable=False),
        sa.Column('question_id', sa.String(length=16), nullable=False),
        sa.Column('answer', sa.Text(), nullable=False),
        sa.Column('covered', sa.JSON(), nullable=False),
        sa.Column('updated_at', app.db.types.UTCDateTime(), nullable=False),
        sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('user_id', 'topic_key', 'question_id', name='uq_written_answer'),
    )
    with op.batch_alter_table('written_answers', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_written_answers_user_id'), ['user_id'], unique=False)


def downgrade() -> None:
    with op.batch_alter_table('written_answers', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_written_answers_user_id'))
    op.drop_table('written_answers')
