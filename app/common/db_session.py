"""Flask-Session의 쿠키·직렬화 동작은 유지하고 저장만 앱 DB에서 처리한다.

Flask-Session 0.8의 기본 SQLAlchemy 구현은 기동 중 테이블을 생성한다.
여기서는 스키마를 Alembic으로만 관리하고 세션 쓰기는 업무 트랜잭션과 분리한다.
"""

from datetime import timedelta

import sqlalchemy as sa
from flask_session.base import ServerSideSession, ServerSideSessionInterface
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert

from app.common.timeutil import now_utc
from app.models import db, web_sessions


class DatabaseSessionInterface(ServerSideSessionInterface):
    ttl = False  # 만료 행 정리용 flask session_cleanup 명령을 등록한다.

    def _retrieve_session_data(self, store_id: str) -> dict | None:
        stmt = sa.select(web_sessions.c.data).where(
            web_sessions.c.session_id == store_id, web_sessions.c.expiry > now_utc()
        )
        with db.engine.connect() as conn:
            data = conn.scalar(stmt)
        return self.serializer.decode(data) if data is not None else None

    def _upsert_session(
        self, session_lifetime: timedelta, session: ServerSideSession, store_id: str
    ) -> None:
        # 여러 서버의 동시 저장에도 한 세션에 한 행만 유지한다.
        insert = sqlite_insert if db.engine.dialect.name == "sqlite" else pg_insert
        values = {"data": self.serializer.encode(session), "expiry": now_utc() + session_lifetime}
        stmt = insert(web_sessions).values(session_id=store_id, **values)
        with db.engine.begin() as conn:
            conn.execute(stmt.on_conflict_do_update(index_elements=["session_id"], set_=values))

    def _delete_session(self, store_id: str) -> None:
        with db.engine.begin() as conn:
            conn.execute(web_sessions.delete().where(web_sessions.c.session_id == store_id))

    def _delete_expired_sessions(self) -> None:
        with db.engine.begin() as conn:
            conn.execute(web_sessions.delete().where(web_sessions.c.expiry <= now_utc()))
