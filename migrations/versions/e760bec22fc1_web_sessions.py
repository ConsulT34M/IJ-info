"""IJ 앱 서버가 공유하는 세션 테이블과 만료 시각 인덱스."""

from alembic import op
import sqlalchemy as sa

revision = "e760bec22fc1"
down_revision = "b17c40e9d2a5"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "web_sessions",
        sa.Column("session_id", sa.String(255), primary_key=True),
        sa.Column("data", sa.LargeBinary, nullable=False),
        sa.Column("expiry", sa.DateTime(), nullable=False),
    )
    op.create_index("ix_web_sessions_expiry", "web_sessions", ["expiry"])


def downgrade():
    op.drop_table("web_sessions")
