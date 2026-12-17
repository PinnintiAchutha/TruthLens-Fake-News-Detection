"""phase38_factcheck_references

Revision ID: a1f4c2e9b810
Revises: 85965d64f023
Create Date: 2026-12-17 17:50:00.000000
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "a1f4c2e9b810"
down_revision = "85965d64f023"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "fact_check_references",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("claim_text", sa.Text(), nullable=False),
        sa.Column("claim_fingerprint", sa.String(length=64), nullable=False),
        sa.Column("normalized_verdict", sa.String(length=32), nullable=False),
        sa.Column("raw_rating", sa.String(length=80), nullable=False),
        sa.Column("publisher_name", sa.String(length=140), nullable=False),
        sa.Column("publisher_domain", sa.String(length=255), nullable=False),
        sa.Column("reference_url", sa.String(length=2048), nullable=False),
        sa.Column("language", sa.String(length=16), nullable=False),
        sa.Column("severity_weight", sa.Float(), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False),
        sa.Column("added_by_id", sa.Integer(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["added_by_id"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    with op.batch_alter_table("fact_check_references", schema=None) as batch_op:
        batch_op.create_index(
            "ix_fact_check_references_claim_fingerprint",
            ["claim_fingerprint"],
            unique=False,
        )
        batch_op.create_index(
            "ix_fact_check_references_is_active",
            ["is_active"],
            unique=False,
        )
        batch_op.create_index(
            "ix_fact_check_references_normalized_verdict",
            ["normalized_verdict"],
            unique=False,
        )
        batch_op.create_index(
            "ix_fact_check_references_publisher_domain",
            ["publisher_domain"],
            unique=False,
        )
        batch_op.create_index(
            "ix_fact_check_references_publisher_name",
            ["publisher_name"],
            unique=False,
        )


def downgrade() -> None:
    op.drop_table("fact_check_references")
