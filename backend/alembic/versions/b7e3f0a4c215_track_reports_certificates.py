"""learning: capstone track reports and stored certificates

Revision ID: b7e3f0a4c215
Revises: aa771a11993c
Create Date: 2026-12-16 10:00:00

Additive only: two new tables, nothing existing is changed.
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
import app.db.types


revision: str = 'b7e3f0a4c215'
down_revision: Union[str, Sequence[str], None] = 'aa771a11993c'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        'track_reports',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('user_id', sa.Integer(), nullable=False),
        sa.Column('track', sa.String(length=32), nullable=False),
        sa.Column('module', sa.String(length=32), nullable=False),
        sa.Column('sections', sa.JSON(), nullable=False),
        sa.Column('status', sa.String(length=16), nullable=False),
        sa.Column('score', sa.Integer(), nullable=True),
        sa.Column('best_score', sa.Integer(), nullable=True),
        sa.Column('rubric', sa.JSON(), nullable=True),
        sa.Column('submissions', sa.Integer(), server_default='0', nullable=False),
        sa.Column('created_at', app.db.types.UTCDateTime(), nullable=False),
        sa.Column('updated_at', app.db.types.UTCDateTime(), nullable=False),
        sa.Column('submitted_at', app.db.types.UTCDateTime(), nullable=True),
        sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('user_id', 'track', 'module', name='uq_track_report'),
    )
    with op.batch_alter_table('track_reports', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_track_reports_user_id'), ['user_id'], unique=False)

    op.create_table(
        'certificates',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('cert_id', sa.String(length=24), nullable=False),
        sa.Column('user_id', sa.Integer(), nullable=False),
        sa.Column('track', sa.String(length=32), nullable=False),
        sa.Column('full_name', sa.String(length=120), nullable=False),
        sa.Column('completed_at', app.db.types.UTCDateTime(), nullable=False),
        sa.Column('issued_at', app.db.types.UTCDateTime(), nullable=False),
        sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('user_id', 'track', name='uq_certificate_user_track'),
    )
    with op.batch_alter_table('certificates', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_certificates_cert_id'), ['cert_id'], unique=True)
        batch_op.create_index(batch_op.f('ix_certificates_user_id'), ['user_id'], unique=False)


def downgrade() -> None:
    with op.batch_alter_table('certificates', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_certificates_user_id'))
        batch_op.drop_index(batch_op.f('ix_certificates_cert_id'))
    op.drop_table('certificates')
    with op.batch_alter_table('track_reports', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_track_reports_user_id'))
    op.drop_table('track_reports')
