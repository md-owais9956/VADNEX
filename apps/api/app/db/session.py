"""Database engine and session management.

The database URL is the only thing that differs between SQLite (local default)
and PostgreSQL (future), so nothing else in the code base should depend on the
dialect.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from pathlib import Path

from sqlalchemy import Engine, create_engine, event, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

log = logging.getLogger("netscope.db")


def _sqlite_pragmas(dbapi_connection, _record) -> None:  # pragma: no cover - driver callback
    cursor = dbapi_connection.cursor()
    try:
        # WAL lets the batched writer and API readers work concurrently.
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.execute("PRAGMA synchronous=NORMAL")
    finally:
        cursor.close()


def create_db_engine(database_url: str) -> Engine:
    url = make_url(database_url)
    connect_args: dict[str, object] = {}

    if url.get_backend_name() == "sqlite":
        connect_args["check_same_thread"] = False
        connect_args["timeout"] = 30  # seconds to wait for the writer lock
        if url.database and url.database != ":memory:":
            Path(url.database).parent.mkdir(parents=True, exist_ok=True)

    engine = create_engine(url, connect_args=connect_args, pool_pre_ping=True)
    if url.get_backend_name() == "sqlite":
        event.listen(engine, "connect", _sqlite_pragmas)
    return engine


def create_session_factory(engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


@dataclass(frozen=True)
class DatabaseStatus:
    ok: bool
    dialect: str
    detail: str | None = None


def check_database(engine: Engine) -> DatabaseStatus:
    """Run a trivial query; never raises."""
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        return DatabaseStatus(ok=True, dialect=engine.dialect.name)
    except SQLAlchemyError as exc:
        log.error("database health check failed: %s", exc)
        return DatabaseStatus(ok=False, dialect=engine.dialect.name, detail=type(exc).__name__)
